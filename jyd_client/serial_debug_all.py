from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import socket
import time
import urllib.request
import uuid

from .errors import JydClientError, RemoteCommandError, require_module
from .models import Board
from .remote import RemoteSession, ps_quote, win_join
from .serial_debug import inspect_pktmon, _require_available_pktmon
from .serial_reader import _TelnetPayloadDecoder


REMOTE_CHUNK_SIZE_MB = 16
MAX_FILTERS = 32
ETL2PCAPNG_URL = (
    "https://github.com/microsoft/etl2pcapng/releases/download/"
    "v1.11.0/etl2pcapng.exe"
)
ETL2PCAPNG_SHA256 = "c2d03aac43ea0f5626fc8d909e6688393feaf71bd6facd39aaf8a637382d9043"
NDISCAP_PACKET_BYTES = 65535
WINDUMP_URL = (
    "https://www.winpcap.org/windump/install/bin/windump_3_9_5/WinDump.exe"
)
WINDUMP_SHA256 = "2525041dca2bd37240cca59eb83fa1ec10a4a43716d324dc104dd39db98d358f"


@dataclass(frozen=True)
class RemoteCaptureFile:
    path: str
    length: int
    modified: str


@dataclass(frozen=True)
class DownloadedChunk:
    host: str
    remote_etl: str
    remote_pcap: str
    local_pcap: Path


@dataclass
class FlowState:
    next_sequence: int | None = None
    decoder: _TelnetPayloadDecoder = field(default_factory=_TelnetPayloadDecoder)


@dataclass(frozen=True)
class BoardPayload:
    payload: bytes
    packets: int
    gaps: tuple[dict, ...]
    first_timestamp: float | None
    last_timestamp: float | None


@dataclass(frozen=True)
class AllCaptureResult:
    session_dir: Path
    rounds: int
    interrupted: bool
    total_payload_bytes: int
    summary_path: Path


class MultiBoardStreamAssembler:
    def __init__(self, boards: list[Board]):
        self._boards = {(board.ip, board.serial_tcp_port): board for board in boards}
        self._flows: dict[tuple[bytes, bytes, int, int], FlowState] = {}

    def consume(self, pcapng_path: Path) -> dict[str, BoardPayload]:
        dpkt = require_module("dpkt", "pip install -r requirements.txt")
        segments: dict[
            tuple[bytes, bytes, int, int], dict[int, tuple[float, bytes, int]]
        ] = {}
        flow_boards: dict[tuple[bytes, bytes, int, int], Board] = {}
        packet_counts: dict[str, int] = {}
        closing: set[tuple[bytes, bytes, int, int]] = set()

        with pcapng_path.open("rb") as stream:
            for timestamp, frame in _packet_reader(stream, dpkt):
                try:
                    ethernet = dpkt.ethernet.Ethernet(frame)
                    ip = ethernet.data
                    tcp = ip.data
                except (
                    AttributeError,
                    ValueError,
                    dpkt.dpkt.NeedData,
                    dpkt.dpkt.UnpackError,
                ):
                    continue
                if not isinstance(tcp, dpkt.tcp.TCP):
                    continue
                try:
                    source_ip = socket.inet_ntop(
                        socket.AF_INET6 if len(ip.src) == 16 else socket.AF_INET,
                        bytes(ip.src),
                    )
                except (OSError, ValueError):
                    continue
                board = self._boards.get((source_ip, int(tcp.sport)))
                if board is None:
                    continue
                key = (bytes(ip.src), bytes(ip.dst), int(tcp.sport), int(tcp.dport))
                flow_boards[key] = board
                if tcp.flags & dpkt.tcp.TH_SYN:
                    self._flows[key] = FlowState()
                if tcp.data:
                    packet_counts[board.fpga_name] = packet_counts.get(board.fpga_name, 0) + 1
                    by_sequence = segments.setdefault(key, {})
                    old = by_sequence.get(int(tcp.seq))
                    if old is None or len(tcp.data) > len(old[1]):
                        by_sequence[int(tcp.seq)] = (
                            float(timestamp), bytes(tcp.data), int(tcp.flags)
                        )
                if tcp.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
                    closing.add(key)

        events: dict[str, list[tuple[float, bytes]]] = {}
        gaps: dict[str, list[dict]] = {}
        for key, by_sequence in segments.items():
            board = flow_boards[key]
            state = self._flows.setdefault(key, FlowState())
            for sequence, (timestamp, data, _flags) in sorted(by_sequence.items()):
                segment_end = sequence + len(data)
                if state.next_sequence is not None:
                    overlap = state.next_sequence - sequence
                    if overlap >= len(data):
                        continue
                    if overlap > 0:
                        data = data[overlap:]
                        sequence += overlap
                    elif overlap < 0:
                        gaps.setdefault(board.fpga_name, []).append(
                            {
                                "connection": _flow_label(key),
                                "expected_sequence": state.next_sequence,
                                "received_sequence": sequence,
                                "missing_bytes": sequence - state.next_sequence,
                            }
                        )
                        state.decoder = _TelnetPayloadDecoder()
                payload, _responses = state.decoder.feed(data)
                state.next_sequence = max(state.next_sequence or segment_end, segment_end)
                if payload:
                    events.setdefault(board.fpga_name, []).append((timestamp, payload))

        for key in closing:
            self._flows.pop(key, None)

        result: dict[str, BoardPayload] = {}
        names = set(packet_counts) | set(events) | set(gaps)
        for name in names:
            chunks = sorted(events.get(name, []))
            result[name] = BoardPayload(
                payload=b"".join(payload for _timestamp, payload in chunks),
                packets=packet_counts.get(name, 0),
                gaps=tuple(gaps.get(name, [])),
                first_timestamp=chunks[0][0] if chunks else None,
                last_timestamp=chunks[-1][0] if chunks else None,
            )
        return result


class ContinuousHostCapture:
    rotate_each_round = False
    def __init__(
        self,
        host: str,
        boards: list[Board],
        ssh_cfg: dict,
        remote_cfg: dict,
        local_pcap_dir: Path,
        *,
        remote_factory=RemoteSession,
    ):
        if len(boards) > MAX_FILTERS:
            raise JydClientError(
                f"{host} has {len(boards)} FPGA serial ports; PktMon supports at most "
                f"{MAX_FILTERS} filters"
            )
        self.host = host
        self.boards = boards
        self.ssh_cfg = ssh_cfg
        self.remote_cfg = remote_cfg
        self.local_pcap_dir = local_pcap_dir
        self.remote_factory = remote_factory
        self.capture_id = uuid.uuid4().hex
        self.remote_dir = remote_cfg.get("temp_dir", "C:/Temp")
        self.stem = f"jyd_all_serial_{self.capture_id}"
        self.remote_base = win_join(self.remote_dir, f"{self.stem}.etl")
        self.filter_names = [
            f"JydAll{self.capture_id[:8]}_{index:02d}"
            for index in range(len(boards))
        ]
        self.remote: RemoteSession | None = None
        self.running = False
        self.owns_filters = False
        self._download_index = 0

    def open(self) -> None:
        self.remote = self.remote_factory(self.host, self.ssh_cfg, self.remote_cfg)
        self.remote.__enter__()

    def preflight(self) -> None:
        if self.remote is None:
            self.open()
        _require_available_pktmon(inspect_pktmon(self.remote))

    def start(self) -> None:
        self.preflight()
        script = _continuous_start_script(
            self.boards, self.filter_names, self.remote_base
        )
        self.owns_filters = True
        status, out, err = self.remote.exec_powershell(script, check=False, timeout=60)
        if status != 0:
            raise RemoteCommandError(
                f"failed to start continuous PktMon on {self.host} ({status})\n"
                f"STDOUT:\n{out}\nSTDERR:\n{err}"
            )
        self.running = True

    def list_capture_files(self) -> list[RemoteCaptureFile]:
        script = _list_capture_files_script(self.remote_dir, self.stem)
        status, out, err = self.remote.exec_powershell(script, check=False, timeout=30)
        if status != 0:
            raise RemoteCommandError(
                f"failed to list PktMon files on {self.host}: {out}{err}"
            )
        text = out.strip()
        if not text:
            return []
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            RemoteCaptureFile(
                path=str(item["FullName"]),
                length=int(item["Length"]),
                modified=str(item["LastWriteTimeUtc"]),
            )
            for item in parsed
        ]

    def download_ready(self, *, final: bool = False) -> list[DownloadedChunk]:
        files = sorted(
            self.list_capture_files(), key=lambda item: (item.modified, item.path)
        )
        if not final and files:
            files = files[:-1]
        chunks: list[DownloadedChunk] = []
        self.local_pcap_dir.mkdir(parents=True, exist_ok=True)
        for item in files:
            self._download_index += 1
            remote_pcap = win_join(
                self.remote_dir,
                f"{self.stem}_{self._download_index:06d}.pcapng",
            )
            status, out, err = self.remote.exec_powershell(
                f"& pktmon etl2pcap {ps_quote(item.path)} --out "
                f"{ps_quote(remote_pcap)}",
                check=False,
                timeout=120,
            )
            if status != 0:
                raise RemoteCommandError(
                    f"failed to convert {item.path} on {self.host}: {out}{err}"
                )
            local = self.local_pcap_dir / f"{self._download_index:06d}.pcapng"
            part = local.with_suffix(".pcapng.part")
            self.remote.get_file(remote_pcap, part)
            _validate_pcapng(part)
            part.replace(local)
            chunks.append(DownloadedChunk(self.host, item.path, remote_pcap, local))
        return chunks

    def acknowledge(self, chunk: DownloadedChunk) -> None:
        self.remote.remove_files(chunk.remote_etl, chunk.remote_pcap)

    def stop(self) -> None:
        if self.remote is None or not self.running:
            return
        status, out, err = self.remote.exec("cmd /c pktmon stop", check=False, timeout=30)
        self.running = False
        if status != 0:
            raise RemoteCommandError(
                f"failed to stop PktMon on {self.host}: {out}{err}"
            )

    def cleanup(self) -> None:
        if self.remote is None:
            return
        if self.running or self.owns_filters:
            self.remote.exec("cmd /c pktmon stop", check=False, timeout=30)
            self.running = False
        if self.owns_filters:
            self.remote.exec("cmd /c pktmon filter remove", check=False, timeout=30)
            self.owns_filters = False

    def close(self) -> None:
        if self.remote is not None:
            self.remote.__exit__(None, None, None)
            self.remote = None


class NdiscapHostCapture:
    rotate_each_round = True

    def __init__(
        self,
        host: str,
        boards: list[Board],
        ssh_cfg: dict,
        remote_cfg: dict,
        local_pcap_dir: Path,
        *,
        remote_factory=RemoteSession,
    ):
        self.host = host
        self.boards = boards
        self.ssh_cfg = ssh_cfg
        self.remote_cfg = remote_cfg
        self.local_pcap_dir = local_pcap_dir
        self.remote_factory = remote_factory
        self.capture_id = uuid.uuid4().hex
        self.remote_dir = remote_cfg.get("temp_dir", "C:/Temp")
        self.remote_tool = win_join(
            self.remote_dir, f"jyd_etl2pcapng_{self.capture_id}.exe"
        )
        self.remote: RemoteSession | None = None
        self.running = False
        self.owns_trace = False
        self.interface_guid: str | None = None
        self._capture_index = 0
        self._download_index = 0
        self._active_etl: str | None = None
        self._completed_etls: list[str] = []

    def open(self) -> None:
        self.remote = self.remote_factory(self.host, self.ssh_cfg, self.remote_cfg)
        self.remote.__enter__()

    def preflight(self) -> None:
        if self.remote is None:
            self.open()
        status, out, err = self.remote.exec(
            "cmd /c netsh trace show status", check=False, timeout=30
        )
        no_session = (
            "no trace session" in out.lower()
            or "没有正在进行" in out
        )
        if status != 0 and not no_session:
            raise RemoteCommandError(
                f"failed to query netsh trace status on {self.host}: {out}{err}"
            )
        if not no_session:
            raise JydClientError(
                f"a netsh trace session is already running on {self.host}; "
                "refusing to interfere"
            )
        self.interface_guid = self._resolve_interface_guid()

    def start(self) -> None:
        if self.remote is None or self.interface_guid is None:
            self.preflight()
        self._capture_index += 1
        self._active_etl = win_join(
            self.remote_dir,
            f"jyd_ndiscap_{self.capture_id}_{self._capture_index:04d}.etl",
        )
        command = (
            "cmd /c netsh trace start capture=yes report=disabled persistent=no "
            f"tracefile={self._active_etl} maxSize=256 fileMode=circular "
            f"CaptureInterface={{{self.interface_guid}}} Ethernet.Type=IPv4 "
            f"Protocol=TCP IPv4.SourceAddress={self.host} CaptureMultiLayer=yes "
            f"PacketTruncateBytes={NDISCAP_PACKET_BYTES}"
        )
        self.owns_trace = True
        status, out, err = self.remote.exec(command, check=False, timeout=60)
        if status != 0:
            raise RemoteCommandError(
                f"failed to start NDISCAP on {self.host}: {out}{err}"
            )
        self.running = True

    def stop(self) -> None:
        if self.remote is None or not self.running:
            return
        status, out, err = self.remote.exec(
            "cmd /c netsh trace stop", check=False, timeout=180
        )
        self.running = False
        if status != 0:
            raise RemoteCommandError(
                f"failed to stop NDISCAP on {self.host}: {out}{err}"
            )
        self.owns_trace = False
        if self._active_etl is not None:
            self._completed_etls.append(self._active_etl)
            self._active_etl = None

    def download_ready(self, *, final: bool = False) -> list[DownloadedChunk]:
        del final
        if not self._completed_etls:
            return []
        self.local_pcap_dir.mkdir(parents=True, exist_ok=True)
        self._ensure_remote_converter()
        chunks: list[DownloadedChunk] = []
        for remote_etl in list(self._completed_etls):
            self._download_index += 1
            remote_pcap = win_join(
                self.remote_dir,
                f"jyd_ndiscap_{self.capture_id}_{self._download_index:04d}.pcapng",
            )
            status, out, err = self.remote.exec(
                f"cmd /c {self.remote_tool} {remote_etl} {remote_pcap}",
                check=False,
                timeout=180,
            )
            if status != 0:
                raise RemoteCommandError(
                    f"failed to convert NDISCAP trace {remote_etl} on "
                    f"{self.host}: {out}{err}"
                )
            local = self.local_pcap_dir / f"{self._download_index:06d}.pcapng"
            part = local.with_suffix(".pcapng.part")
            self.remote.get_file(remote_pcap, part)
            _validate_pcapng(part)
            part.replace(local)
            chunks.append(
                DownloadedChunk(self.host, remote_etl, remote_pcap, local)
            )
        return chunks

    def acknowledge(self, chunk: DownloadedChunk) -> None:
        self.remote.remove_files(chunk.remote_etl, chunk.remote_pcap)
        if chunk.remote_etl in self._completed_etls:
            self._completed_etls.remove(chunk.remote_etl)

    def cleanup(self) -> None:
        if self.remote is None:
            return
        if self.running or self.owns_trace:
            self.remote.exec("cmd /c netsh trace stop", check=False, timeout=180)
            self.running = False
            self.owns_trace = False
        self.remote.remove_files(self.remote_tool)

    def close(self) -> None:
        if self.remote is not None:
            self.remote.__exit__(None, None, None)
            self.remote = None

    def _resolve_interface_guid(self) -> str:
        script = (
            "$ProgressPreference='SilentlyContinue'; "
            f"$ip=Get-NetIPAddress -IPAddress {ps_quote(self.host)} "
            "-AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1; "
            "$adapter=Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex "
            "-ErrorAction Stop; $adapter.InterfaceGuid.ToString()"
        )
        status, out, err = self.remote.exec_powershell(
            script, check=False, timeout=30
        )
        guid = out.strip().strip("{}")
        if status != 0 or not guid:
            raise RemoteCommandError(
                f"failed to resolve capture interface for {self.host}: {out}{err}"
            )
        return guid

    def _ensure_remote_converter(self) -> None:
        status, _out, _err = self.remote.exec_powershell(
            f"if (Test-Path -LiteralPath {ps_quote(self.remote_tool)}) "
            "{ exit 0 } else { exit 1 }",
            check=False,
            timeout=30,
        )
        if status == 0:
            return
        self.remote.put_file(ensure_etl2pcapng(), self.remote_tool)


class WinDumpHostCapture:
    """Passive full-packet capture through the server's existing WinPcap driver."""

    rotate_each_round = True

    def __init__(
        self, host: str, boards: list[Board], ssh_cfg: dict, remote_cfg: dict,
        local_pcap_dir: Path, *, remote_factory=RemoteSession,
    ):
        self.host = host
        self.boards = boards
        self.ssh_cfg = ssh_cfg
        self.remote_cfg = remote_cfg
        self.local_pcap_dir = local_pcap_dir
        self.remote_factory = remote_factory
        self.capture_id = uuid.uuid4().hex
        self.remote_dir = remote_cfg.get("temp_dir", "C:/Temp")
        self.remote_tool = win_join(
            self.remote_dir, f"jyd_windump_{self.capture_id}.exe"
        )
        self.remote_log = win_join(
            self.remote_dir, f"jyd_windump_{self.capture_id}.log"
        )
        self.remote: RemoteSession | None = None
        self.interface_number: int | None = None
        self.pid: int | None = None
        self._capture_index = 0
        self._download_index = 0
        self._active_pcap: str | None = None
        self._completed_pcaps: list[str] = []

    def open(self) -> None:
        self.remote = self.remote_factory(self.host, self.ssh_cfg, self.remote_cfg)
        self.remote.__enter__()

    def preflight(self) -> None:
        if self.remote is None:
            self.open()
        self.remote.put_file(ensure_windump(), self.remote_tool)
        guid = NdiscapHostCapture(
            self.host, self.boards, self.ssh_cfg, self.remote_cfg,
            self.local_pcap_dir, remote_factory=self.remote_factory,
        )
        guid.remote = self.remote
        interface_guid = guid._resolve_interface_guid()
        status, out, err = self.remote.exec(
            f"cmd /c {self.remote_tool} -D", check=False, timeout=30
        )
        match = re.search(
            rf"(?mi)^\s*(\d+)\.\\Device\\NPF_\{{{re.escape(interface_guid)}\}}",
            out,
        )
        if status != 0 or match is None:
            raise RemoteCommandError(
                f"failed to resolve WinPcap interface for {self.host}: {out}{err}"
            )
        self.interface_number = int(match.group(1))

    def start(self) -> None:
        if self.remote is None or self.interface_number is None:
            self.preflight()
        self._capture_index += 1
        self._active_pcap = win_join(
            self.remote_dir,
            f"jyd_windump_{self.capture_id}_{self._capture_index:04d}.pcap",
        )
        command_line = (
            f'cmd.exe /d /c ""{self.remote_tool}" -i {self.interface_number} '
            f'-n -s 0 -U -w "{self._active_pcap}" '
            f'src host {self.host} and tcp 2>"{self.remote_log}""'
        )
        script = (
            "$r=Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
            f"-Arguments @{{CommandLine={ps_quote(command_line)}}}; "
            "if ($r.ReturnValue -ne 0) { throw "
            "('Win32_Process.Create failed: ' + $r.ReturnValue) }; "
            "Start-Sleep -Seconds 2; "
            "$p=Get-Process -Id $r.ProcessId -ErrorAction SilentlyContinue; "
            f"if ($null -eq $p) {{ Get-Content -LiteralPath {ps_quote(self.remote_log)} "
            "-Raw -ErrorAction SilentlyContinue; exit 1 }; $r.ProcessId"
        )
        status, out, err = self.remote.exec_powershell(
            script, check=False, timeout=30
        )
        try:
            self.pid = int(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            self.pid = None
        if status != 0 or self.pid is None:
            raise RemoteCommandError(
                f"failed to start WinDump on {self.host}: {out}{err}"
            )

    def stop(self) -> None:
        if self.remote is None or self.pid is None:
            return
        self.remote.exec(
            f"cmd /c taskkill /PID {self.pid} /T /F", check=False, timeout=30
        )
        self.pid = None
        if self._active_pcap is not None:
            self._completed_pcaps.append(self._active_pcap)
            self._active_pcap = None

    def download_ready(self, *, final: bool = False) -> list[DownloadedChunk]:
        del final
        self.local_pcap_dir.mkdir(parents=True, exist_ok=True)
        chunks = []
        for remote_pcap in list(self._completed_pcaps):
            self._download_index += 1
            local = self.local_pcap_dir / f"{self._download_index:06d}.pcap"
            part = local.with_suffix(".pcap.part")
            status, _out, _err = self.remote.exec_powershell(
                f"if (Test-Path -LiteralPath {ps_quote(remote_pcap)}) "
                "{ exit 0 } else { exit 1 }", check=False, timeout=30,
            )
            if status == 0:
                self.remote.get_file(remote_pcap, part)
            else:
                dpkt = require_module("dpkt", "pip install -r requirements.txt")
                with part.open("wb") as stream:
                    dpkt.pcap.Writer(stream)
            _validate_packet_capture(part)
            part.replace(local)
            chunks.append(DownloadedChunk(self.host, remote_pcap, remote_pcap, local))
        return chunks

    def acknowledge(self, chunk: DownloadedChunk) -> None:
        self.remote.remove_files(chunk.remote_pcap)
        if chunk.remote_pcap in self._completed_pcaps:
            self._completed_pcaps.remove(chunk.remote_pcap)

    def cleanup(self) -> None:
        if self.remote is None:
            return
        self.stop()
        self.remote.remove_files(self.remote_tool, self.remote_log)

    def close(self) -> None:
        if self.remote is not None:
            self.remote.__exit__(None, None, None)
            self.remote = None


def group_boards_by_host(boards: list[Board]) -> dict[str, list[Board]]:
    grouped: dict[str, list[Board]] = {}
    for board in boards:
        if not board.ip:
            raise JydClientError(f"FPGA {board.fpga_name} has no server IP")
        grouped.setdefault(board.ip, []).append(board)
    for group in grouped.values():
        group.sort(key=lambda board: board.fpga_name)
    return grouped


def enforce_pcap_limit(root: Path, limit_bytes: int) -> list[Path]:
    if limit_bytes <= 0:
        raise JydClientError("--pcap-limit-gib must be positive")
    files = sorted(
        [*root.glob("**/*.pcapng"), *root.glob("**/*.pcap")],
        key=lambda path: (path.stat().st_mtime, str(path)),
    )
    total = sum(path.stat().st_size for path in files)
    removed: list[Path] = []
    for path in files:
        if total <= limit_bytes:
            break
        size = path.stat().st_size
        path.unlink()
        total -= size
        removed.append(path)
    return removed


def append_board_payload(
    serial_dir: Path, board_name: str, payload: bytes
) -> tuple[int, int, Path]:
    serial_dir.mkdir(parents=True, exist_ok=True)
    path = serial_dir / f"{_safe_name(board_name)}.bin"
    offset = path.stat().st_size if path.exists() else 0
    if payload:
        with path.open("ab") as stream:
            stream.write(payload)
    return offset, offset + len(payload), path


def run_all_capture(
    boards: list[Board],
    ssh_cfg: dict,
    remote_cfg: dict,
    *,
    output_dir: str | Path,
    round_duration: float,
    rounds: int | None,
    total_duration: float | None,
    pcap_limit_bytes: int,
    status_provider=None,
    summary_callback=None,
    remote_factory=RemoteSession,
    host_capture_factory=ContinuousHostCapture,
    sleep=time.sleep,
    monotonic=time.monotonic,
) -> AllCaptureResult:
    if round_duration <= 0:
        raise JydClientError("--round-duration must be positive")
    if rounds is not None and rounds <= 0:
        raise JydClientError("--rounds must be positive")
    if total_duration is not None and total_duration <= 0:
        raise JydClientError("--total-duration must be positive")
    if rounds is not None and total_duration is not None:
        raise JydClientError("--rounds and --total-duration are mutually exclusive")
    if rounds is None and total_duration is None:
        rounds = 1
    if pcap_limit_bytes <= 0:
        raise JydClientError("--pcap-limit-gib must be positive")

    session_dir = create_session_dir(output_dir)
    pcap_root = session_dir / "pcap"
    serial_dir = session_dir / "serial"
    rounds_path = session_dir / "rounds.jsonl"
    summary_path = session_dir / "summary.json"
    assembler = MultiBoardStreamAssembler(boards)
    grouped = group_boards_by_host(boards)
    controllers = [
        host_capture_factory(
            host,
            host_boards,
            ssh_cfg,
            remote_cfg,
            pcap_root / _safe_name(host),
            remote_factory=remote_factory,
        )
        for host, host_boards in sorted(grouped.items())
    ]
    started_at = utc_now()
    started_monotonic = monotonic()
    round_number = 0
    interrupted = False
    total_payload = 0
    completed = False
    failure: str | None = None

    try:
        _parallel(controllers, "open")
        _parallel(controllers, "preflight")
        _parallel(controllers, "start")
        while True:
            round_number += 1
            if total_duration is not None:
                remaining = total_duration - (monotonic() - started_monotonic)
                wait_seconds = min(round_duration, max(0.0, remaining))
            else:
                wait_seconds = round_duration
            try:
                if wait_seconds:
                    sleep(wait_seconds)
            except KeyboardInterrupt:
                interrupted = True

            if total_duration is not None:
                final_round = interrupted or monotonic() - started_monotonic >= total_duration
            else:
                final_round = interrupted or round_number >= int(rounds)
            rotate_each_round = any(
                controller.rotate_each_round for controller in controllers
            )
            if final_round or rotate_each_round:
                _parallel(controllers, "stop")

            if rotate_each_round and not final_round:
                _parallel(controllers, "start")

            downloaded = _parallel_download(
                controllers, final=final_round or rotate_each_round
            )
            board_stats: dict[str, dict] = {}
            for controller, chunks in downloaded:
                for chunk in chunks:
                    parsed = assembler.consume(chunk.local_pcap)
                    for board_name, payload in parsed.items():
                        stats = board_stats.setdefault(
                            board_name,
                            {
                                "payload_bytes": 0,
                                "tcp_packets": 0,
                                "gaps": [],
                                "first_timestamp": None,
                                "last_timestamp": None,
                            },
                        )
                        offset_start, offset_end, output_path = append_board_payload(
                            serial_dir, board_name, payload.payload
                        )
                        stats["payload_bytes"] += len(payload.payload)
                        stats["tcp_packets"] += payload.packets
                        stats["gaps"].extend(payload.gaps)
                        if payload.payload:
                            stats.setdefault("segments", []).append(
                                {
                                    "path": str(output_path.relative_to(session_dir)),
                                    "offset_start": offset_start,
                                    "offset_end": offset_end,
                                }
                            )
                        stats["first_timestamp"] = _minimum_timestamp(
                            stats["first_timestamp"], payload.first_timestamp
                        )
                        stats["last_timestamp"] = _maximum_timestamp(
                            stats["last_timestamp"], payload.last_timestamp
                        )
                        total_payload += len(payload.payload)
                    controller.acknowledge(chunk)

            statuses = {board.fpga_name: board.status for board in boards}
            status_error = None
            if status_provider is not None:
                try:
                    statuses = {
                        board.fpga_name: board.status for board in status_provider()
                    }
                except Exception as exc:
                    status_error = str(exc)
            for board in boards:
                stats = board_stats.setdefault(
                    board.fpga_name,
                    {
                        "payload_bytes": 0,
                        "tcp_packets": 0,
                        "gaps": [],
                        "first_timestamp": None,
                        "last_timestamp": None,
                        "segments": [],
                    },
                )
                stats.setdefault("segments", [])
                stats["status"] = statuses.get(board.fpga_name)

            removed = enforce_pcap_limit(pcap_root, pcap_limit_bytes)
            record = {
                "round": round_number,
                "recorded_at": utc_now(),
                "final": final_round,
                "interrupted": interrupted,
                "downloaded_pcap_files": sum(len(chunks) for _, chunks in downloaded),
                "pcap_files": [
                    str(chunk.local_pcap.relative_to(session_dir))
                    for _, chunks in downloaded
                    for chunk in chunks
                ],
                "evicted_pcap_files": [
                    str(path.relative_to(session_dir)) for path in removed
                ],
                "status_error": status_error,
                "boards": board_stats,
            }
            with rounds_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
            if summary_callback is not None:
                summary_callback(record)
            if final_round:
                break
        completed = True
    except Exception as exc:
        failure = str(exc)
        raise
    finally:
        for controller in controllers:
            try:
                controller.cleanup()
            except Exception:
                pass
        for controller in controllers:
            controller.close()
        summary = {
            "started_at": started_at,
            "ended_at": utc_now(),
            "completed": completed,
            "interrupted": interrupted,
            "rounds": round_number,
            "fpga_count": len(boards),
            "server_count": len(grouped),
            "total_payload_bytes": total_payload,
            "pcap_limit_bytes": pcap_limit_bytes,
            "error": failure,
        }
        summary_path.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return AllCaptureResult(
        session_dir, round_number, interrupted, total_payload, summary_path
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_etl2pcapng(cache_dir: str | Path | None = None) -> Path:
    root = (
        Path(cache_dir).expanduser()
        if cache_dir is not None
        else Path.home() / ".cache" / "jyd-client"
    )
    path = root / "etl2pcapng-v1.11.0.exe"
    if path.exists() and _sha256(path) == ETL2PCAPNG_SHA256:
        return path
    root.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".exe.part")
    try:
        with urllib.request.urlopen(ETL2PCAPNG_URL, timeout=60) as response:
            with part.open("wb") as stream:
                while chunk := response.read(1024 * 1024):
                    stream.write(chunk)
        digest = _sha256(part)
        if digest != ETL2PCAPNG_SHA256:
            raise JydClientError(
                "Microsoft etl2pcapng download checksum mismatch: "
                f"expected {ETL2PCAPNG_SHA256}, got {digest}"
            )
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)
    return path


def ensure_windump(cache_dir: str | Path | None = None) -> Path:
    root = (
        Path(cache_dir).expanduser()
        if cache_dir is not None
        else Path.home() / ".cache" / "jyd-client"
    )
    path = root / "WinDump-3.9.5.exe"
    if path.exists() and _sha256(path) == WINDUMP_SHA256:
        return path
    root.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".exe.part")
    try:
        with urllib.request.urlopen(WINDUMP_URL, timeout=60) as response:
            with part.open("wb") as stream:
                while chunk := response.read(1024 * 1024):
                    stream.write(chunk)
        digest = _sha256(part)
        if digest != WINDUMP_SHA256:
            raise JydClientError(
                "WinDump download checksum mismatch: "
                f"expected {WINDUMP_SHA256}, got {digest}"
            )
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)
    return path


def _continuous_start_script(
    boards: list[Board], filter_names: list[str], remote_base: str
) -> str:
    additions = "\n".join(
        f"  & pktmon filter add {ps_quote(name)} -t TCP -p "
        f"{board.serial_tcp_port} | Out-Null\n"
        "  if ($LASTEXITCODE -ne 0) { throw 'failed to add PktMon filter' }"
        for board, name in zip(boards, filter_names)
    )
    return f"""
$ErrorActionPreference = 'Stop'
try {{
{additions}
  & pktmon start --capture --comp all --pkt-size 65535 --file-name {ps_quote(remote_base)} --file-size {REMOTE_CHUNK_SIZE_MB} --log-mode multi-file | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'failed to start PktMon' }}
}}
catch {{
  & pktmon stop | Out-Null
  & pktmon filter remove | Out-Null
  throw
}}
""".strip()


def _list_capture_files_script(remote_dir: str, stem: str) -> str:
    return (
        f"Get-ChildItem -LiteralPath {ps_quote(remote_dir)} -Filter "
        f"{ps_quote(stem + '*.etl')} -File | "
        "Select-Object FullName,Length,LastWriteTimeUtc | "
        "ConvertTo-Json -Compress"
    )


def _validate_pcapng(path: Path) -> None:
    dpkt = require_module("dpkt", "pip install -r requirements.txt")
    try:
        with path.open("rb") as stream:
            reader = dpkt.pcapng.Reader(stream)
            next(iter(reader), None)
    except (ValueError, dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError) as exc:
        raise JydClientError(f"invalid downloaded pcapng {path}: {exc}") from exc


def _packet_reader(stream, dpkt):
    magic = stream.read(4)
    stream.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return dpkt.pcapng.Reader(stream)
    return dpkt.pcap.Reader(stream)


def _validate_packet_capture(path: Path) -> None:
    dpkt = require_module("dpkt", "pip install -r requirements.txt")
    try:
        with path.open("rb") as stream:
            next(iter(_packet_reader(stream, dpkt)), None)
    except (ValueError, dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError) as exc:
        raise JydClientError(f"invalid downloaded packet capture {path}: {exc}") from exc


def _flow_label(key: tuple[bytes, bytes, int, int]) -> str:
    family = socket.AF_INET6 if len(key[0]) == 16 else socket.AF_INET
    return (
        f"{socket.inet_ntop(family, key[0])}:{key[2]}->"
        f"{socket.inet_ntop(family, key[1])}:{key[3]}"
    )


def _safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in value)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def create_session_dir(output_dir: str | Path) -> Path:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    path = Path(output_dir).expanduser() / f"all_{stamp}_{uuid.uuid4().hex[:8]}"
    path.mkdir(parents=True, exist_ok=False)
    return path


def _parallel(controllers: list[ContinuousHostCapture], method: str) -> None:
    with ThreadPoolExecutor(max_workers=len(controllers) or 1) as executor:
        futures = [executor.submit(getattr(controller, method)) for controller in controllers]
        for future in futures:
            future.result()


def _parallel_download(
    controllers: list[ContinuousHostCapture], *, final: bool
) -> list[tuple[ContinuousHostCapture, list[DownloadedChunk]]]:
    with ThreadPoolExecutor(max_workers=len(controllers) or 1) as executor:
        futures = [
            (controller, executor.submit(controller.download_ready, final=final))
            for controller in controllers
        ]
        return [(controller, future.result()) for controller, future in futures]


def _minimum_timestamp(current: float | None, candidate: float | None) -> float | None:
    if current is None:
        return candidate
    if candidate is None:
        return current
    return min(current, candidate)


def _maximum_timestamp(current: float | None, candidate: float | None) -> float | None:
    if current is None:
        return candidate
    if candidate is None:
        return current
    return max(current, candidate)
