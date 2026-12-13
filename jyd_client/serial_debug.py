from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import socket
import tempfile
import time
import uuid

from .errors import JydClientError, RemoteCommandError, require_module
from .models import Board
from .remote import RemoteSession, ps_quote, win_join
from .serial_reader import _TelnetPayloadDecoder


@dataclass(frozen=True)
class PktMonState:
    running: bool
    has_filters: bool
    status_text: str
    filters_text: str


@dataclass(frozen=True)
class DebugCaptureResult:
    payload: bytes
    captured_packets: int
    output_path: Path | None
    pcap_output_path: Path | None = None


def find_board(boards: list[Board], fpga_name: str) -> Board:
    for board in boards:
        if board.fpga_name == fpga_name:
            return board
    raise JydClientError(f"FPGA board not found: {fpga_name}")


def inspect_pktmon(remote: RemoteSession) -> PktMonState:
    status, status_out, status_err = remote.exec(
        "cmd /c pktmon status", check=False, timeout=30
    )
    if status != 0:
        raise RemoteCommandError(
            f"failed to query PktMon status ({status}): {status_out}{status_err}"
        )
    filter_status, filters_out, filters_err = remote.exec(
        "cmd /c pktmon filter list", check=False, timeout=30
    )
    if filter_status != 0:
        raise RemoteCommandError(
            f"failed to query PktMon filters ({filter_status}): "
            f"{filters_out}{filters_err}"
        )
    status_text = (status_out + status_err).strip()
    filters_text = (filters_out + filters_err).strip()
    stopped_markers = ("not running", "没有运行", "未运行")
    empty_markers = ("none", "无")
    running = not any(marker in status_text.lower() for marker in stopped_markers)
    has_filters = not any(marker in filters_text.lower() for marker in empty_markers)
    return PktMonState(running, has_filters, status_text, filters_text)


def capture_board_serial(
    board: Board,
    ssh_cfg: dict,
    remote_cfg: dict,
    *,
    first_byte_timeout: float,
    duration: float,
    output_path: Path | None,
    pcap_output_path: Path | None = None,
    remote_factory=RemoteSession,
) -> DebugCaptureResult:
    if first_byte_timeout <= 0:
        raise JydClientError("--first-byte-timeout must be positive")
    if duration <= 0:
        raise JydClientError("--duration must be positive")

    capture_seconds = first_byte_timeout + duration
    capture_id = uuid.uuid4().hex
    temp_dir = remote_cfg.get("temp_dir", "C:/Temp")
    remote_etl = win_join(temp_dir, f"jyd_serial_{capture_id}.etl")
    remote_pcap = win_join(temp_dir, f"jyd_serial_{capture_id}.pcapng")
    filter_name = f"JydSerial{capture_id[:12]}"

    with tempfile.TemporaryDirectory(prefix="jyd-serial-debug-") as local_temp:
        local_pcap = Path(local_temp) / "capture.pcapng"
        with remote_factory(board.ip, ssh_cfg, remote_cfg) as remote:
            state = inspect_pktmon(remote)
            _require_available_pktmon(state)
            script = _pktmon_capture_script(
                board.serial_tcp_port,
                capture_seconds,
                filter_name,
                remote_etl,
                remote_pcap,
            )
            try:
                status, out, err = remote.exec_powershell(
                    script,
                    check=False,
                    timeout=max(60, int(capture_seconds) + 60),
                )
                if status != 0:
                    raise RemoteCommandError(
                        f"PktMon serial capture failed ({status})\nSTDOUT:\n{out}"
                        f"\nSTDERR:\n{err}"
                    )
                started_at = _capture_start_timestamp(out)
                remote.get_file(remote_pcap, local_pcap)
            finally:
                remote.remove_files(remote_etl, remote_pcap)

        if pcap_output_path is not None:
            pcap_output_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(local_pcap, pcap_output_path)
        payload, packet_count = extract_serial_payload(
            local_pcap,
            server_ip=board.ip,
            server_port=board.serial_tcp_port,
            capture_started_at=started_at,
            first_byte_timeout=first_byte_timeout,
            duration=duration,
        )
        if not payload:
            raise JydClientError(
                f"timeout waiting {first_byte_timeout:g}s for first serial byte; "
                f"captured {packet_count} server-to-client TCP data packet(s)"
            )
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(payload)
        return DebugCaptureResult(payload, packet_count, output_path, pcap_output_path)


def extract_serial_payload(
    pcapng_path: Path,
    *,
    server_ip: str,
    server_port: int,
    capture_started_at: float,
    first_byte_timeout: float,
    duration: float,
) -> tuple[bytes, int]:
    dpkt = require_module("dpkt", "pip install -r requirements.txt")
    packets: list[tuple[float, bytes]] = []
    with pcapng_path.open("rb") as stream:
        reader = dpkt.pcapng.Reader(stream)
        for timestamp, frame in reader:
            packets.append((float(timestamp), frame))
    return extract_serial_payload_from_packets(
        packets,
        server_ip=server_ip,
        server_port=server_port,
        capture_started_at=capture_started_at,
        first_byte_timeout=first_byte_timeout,
        duration=duration,
    )


def extract_serial_payload_from_packets(
    packets: list[tuple[float, bytes]],
    *,
    server_ip: str,
    server_port: int,
    capture_started_at: float,
    first_byte_timeout: float,
    duration: float,
) -> tuple[bytes, int]:
    dpkt = require_module("dpkt", "pip install -r requirements.txt")
    try:
        server_address = socket.inet_pton(socket.AF_INET, server_ip)
    except OSError:
        server_address = socket.inet_pton(socket.AF_INET6, server_ip)
    flows: dict[tuple[bytes, bytes, int], dict[int, tuple[float, bytes]]] = {}
    packet_count = 0
    for timestamp, frame in packets:
        try:
            ethernet = dpkt.ethernet.Ethernet(frame)
            ip = ethernet.data
            tcp = ip.data
        except (AttributeError, ValueError, dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
            continue
        if (
            not isinstance(tcp, dpkt.tcp.TCP)
            or bytes(ip.src) != server_address
            or tcp.sport != server_port
            or not tcp.data
        ):
            continue
        packet_count += 1
        flow_key = (bytes(ip.src), bytes(ip.dst), int(tcp.dport))
        segments = flows.setdefault(flow_key, {})
        previous = segments.get(int(tcp.seq))
        if previous is None or len(tcp.data) > len(previous[1]):
            segments[int(tcp.seq)] = (timestamp, bytes(tcp.data))

    decoded_chunks: list[tuple[float, bytes]] = []
    for segments in flows.values():
        decoder = _TelnetPayloadDecoder()
        next_sequence: int | None = None
        for sequence, (timestamp, data) in sorted(segments.items()):
            segment_end = sequence + len(data)
            if next_sequence is not None:
                overlap = next_sequence - sequence
                if overlap >= len(data):
                    continue
                if overlap > 0:
                    data = data[overlap:]
                elif overlap < 0:
                    decoder = _TelnetPayloadDecoder()
            payload, _responses = decoder.feed(data)
            next_sequence = max(next_sequence or segment_end, segment_end)
            if payload:
                decoded_chunks.append((timestamp, payload))

    decoded_chunks.sort(key=lambda item: item[0])
    first_timestamp = next(
        (
            timestamp
            for timestamp, payload in decoded_chunks
            if payload and timestamp - capture_started_at <= first_byte_timeout
        ),
        None,
    )
    if first_timestamp is None:
        return b"", packet_count
    capture_ends_at = first_timestamp + duration
    return (
        b"".join(
            payload
            for timestamp, payload in decoded_chunks
            if first_timestamp <= timestamp <= capture_ends_at
        ),
        packet_count,
    )


def default_output_path(output_dir: str | Path, fpga_name: str) -> Path:
    safe_name = "".join(
        character if character.isalnum() or character in "-_" else "_"
        for character in fpga_name
    )
    stamp = time.strftime("%Y%m%d_%H%M%S")
    return Path(output_dir).expanduser() / f"{stamp}_{safe_name}.bin"


def _require_available_pktmon(state: PktMonState) -> None:
    if state.running:
        raise JydClientError(
            "PktMon is already running on the FPGA server; refusing to interfere"
        )
    if state.has_filters:
        raise JydClientError(
            "PktMon already has packet filters on the FPGA server; refusing to modify them"
        )


def _capture_start_timestamp(output: str) -> float:
    marker = "JYD_CAPTURE_STARTED_MS="
    for line in output.splitlines():
        if line.strip().startswith(marker):
            return int(line.strip()[len(marker) :]) / 1000
    raise RemoteCommandError("PktMon capture did not report its start timestamp")


def _pktmon_capture_script(
    port: int,
    capture_seconds: float,
    filter_name: str,
    remote_etl: str,
    remote_pcap: str,
) -> str:
    milliseconds = max(1, int(capture_seconds * 1000))
    return f"""
$ErrorActionPreference = 'Stop'
$captureStarted = $false
$filterAdded = $false
try {{
  & pktmon filter add {ps_quote(filter_name)} -t TCP -p {int(port)} | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'failed to add PktMon filter' }}
  $filterAdded = $true
  & pktmon start --capture --comp all --pkt-size 65535 --file-name {ps_quote(remote_etl)} --file-size 64 --log-mode circular | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'failed to start PktMon' }}
  $captureStarted = $true
  $startedMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  Write-Output "JYD_CAPTURE_STARTED_MS=$startedMs"
  Start-Sleep -Milliseconds {milliseconds}
  & pktmon stop | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'failed to stop PktMon' }}
  $captureStarted = $false
  & pktmon etl2pcap {ps_quote(remote_etl)} --out {ps_quote(remote_pcap)} | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw 'failed to convert PktMon capture' }}
}}
finally {{
  if ($captureStarted) {{
    & pktmon stop | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw 'failed to stop PktMon during cleanup' }}
  }}
  if ($filterAdded) {{
    & pktmon filter remove | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw 'failed to remove PktMon filter' }}
  }}
}}
""".strip()
