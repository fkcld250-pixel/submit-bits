import os
import io
import json
import re
import socket
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import dpkt

from jyd_client.cli import build_parser
from jyd_client.errors import JydClientError
from jyd_client.models import Board
from jyd_client.serial_debug_all import (
    ContinuousHostCapture,
    MAX_FILTERS,
    MultiBoardStreamAssembler,
    NdiscapHostCapture,
    WinDumpHostCapture,
    _continuous_start_script,
    enforce_pcap_limit,
    group_boards_by_host,
    run_all_capture,
)
from jyd_client.serial_reader import IAC, OPT_BINARY, WILL


def board(name="FPGA1", ip="192.0.2.10", port=2001, status="in_use"):
    return Board(name, 3001, 4001, "", str(port), "COM1", ip, None, status)


def tcp_frame(*, timestamp, src_ip, sport, dport, sequence, payload, flags=None):
    tcp = dpkt.tcp.TCP(
        sport=sport,
        dport=dport,
        seq=sequence,
        flags=dpkt.tcp.TH_ACK if flags is None else flags,
        data=payload,
    )
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip),
        dst=socket.inet_aton("192.0.2.20"),
        p=dpkt.ip.IP_PROTO_TCP,
        ttl=64,
        data=tcp,
    )
    ip.len = len(ip)
    ethernet = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\x06\x07\x08\x09\x0a\x0b",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return timestamp, bytes(ethernet)


def write_pcap(path, packets):
    with path.open("wb") as stream:
        writer = dpkt.pcapng.Writer(stream)
        for timestamp, frame in packets:
            writer.writepkt(frame, ts=timestamp)


def pcap_bytes(packet):
    stream = io.BytesIO()
    writer = dpkt.pcapng.Writer(stream)
    writer.writepkt(packet[1], ts=packet[0])
    return stream.getvalue()


class StreamAssemblerTests(unittest.TestCase):
    def test_stitches_telnet_and_payload_across_pcap_files(self):
        target = board()
        assembler = MultiBoardStreamAssembler([target])
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.pcapng"
            second = Path(directory) / "second.pcapng"
            write_pcap(
                first,
                [
                    tcp_frame(
                        timestamp=1,
                        src_ip=target.ip,
                        sport=2001,
                        dport=50000,
                        sequence=100,
                        payload=bytes([IAC, WILL]),
                    )
                ],
            )
            write_pcap(
                second,
                [
                    tcp_frame(
                        timestamp=2,
                        src_ip=target.ip,
                        sport=2001,
                        dport=50000,
                        sequence=102,
                        payload=bytes([OPT_BINARY]) + b"CoreMark\n",
                    ),
                    # A PktMon component duplicate must not duplicate UART bytes.
                    tcp_frame(
                        timestamp=2.1,
                        src_ip=target.ip,
                        sport=2001,
                        dport=50000,
                        sequence=102,
                        payload=bytes([OPT_BINARY]) + b"CoreMark\n",
                    ),
                ],
            )
            self.assertEqual(assembler.consume(first)["FPGA1"].payload, b"")
            result = assembler.consume(second)["FPGA1"]
        self.assertEqual(result.payload, b"CoreMark\n")
        self.assertEqual(result.gaps, ())

    def test_routes_boards_and_reports_sequence_gap(self):
        first_board = board()
        second_board = board("FPGA2", port=2002)
        assembler = MultiBoardStreamAssembler([first_board, second_board])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcapng"
            write_pcap(
                path,
                [
                    tcp_frame(
                        timestamp=1,
                        src_ip=first_board.ip,
                        sport=2001,
                        dport=50000,
                        sequence=10,
                        payload=b"abc",
                    ),
                    tcp_frame(
                        timestamp=2,
                        src_ip=first_board.ip,
                        sport=2001,
                        dport=50000,
                        sequence=15,
                        payload=b"def",
                    ),
                    tcp_frame(
                        timestamp=3,
                        src_ip=second_board.ip,
                        sport=2002,
                        dport=50001,
                        sequence=20,
                        payload=b"two",
                    ),
                    tcp_frame(
                        timestamp=4,
                        src_ip="192.0.2.99",
                        sport=2001,
                        dport=50000,
                        sequence=1,
                        payload=b"wrong host",
                    ),
                ],
            )
            result = assembler.consume(path)
        self.assertEqual(result["FPGA1"].payload, b"abcdef")
        self.assertEqual(result["FPGA1"].gaps[0]["missing_bytes"], 2)
        self.assertEqual(result["FPGA2"].payload, b"two")


class AllCaptureHelpersTests(unittest.TestCase):
    def test_windump_uses_existing_npf_interface_and_full_snaplen(self):
        class FakeRemote:
            def __init__(self, *_args):
                self.commands = []

            def __enter__(self): return self
            def __exit__(self, *_args): return None
            def put_file(self, *_args): return None
            def remove_files(self, *_args): return None
            def exec(self, command, **_kwargs):
                self.commands.append(command)
                if command.endswith(" -D"):
                    return 0, (
                        r"2.\Device\NPF_{A0566EB9-C000-4A2C-A87A-8741B7CE7B7D} "
                        "(TAP-Windows Adapter V9)"
                    ), ""
                return 0, "", ""
            def exec_powershell(self, script, **_kwargs):
                self.commands.append(script)
                if "Get-NetIPAddress" in script:
                    return 0, "A0566EB9-C000-4A2C-A87A-8741B7CE7B7D", ""
                return 0, "1234", ""

        remote = FakeRemote()
        with patch("jyd_client.serial_debug_all.ensure_windump", return_value=Path("WinDump.exe")):
            capture = WinDumpHostCapture(
                "192.0.2.10", [board()], {}, {}, Path("pcap"),
                remote_factory=lambda *_args: remote,
            )
            capture.open()
            capture.preflight()
            capture.start()
            capture.stop()
            capture.cleanup()
            capture.close()
        start = next(command for command in remote.commands if "Win32_Process" in command)
        self.assertIn("-i 2", start)
        self.assertIn("-s 0", start)
        self.assertIn("-U", start)
        self.assertIn("src host 192.0.2.10 and tcp", start)

    def test_groups_by_host_and_enforces_filter_limit(self):
        grouped = group_boards_by_host(
            [board("FPGA2", "192.0.2.11", 2002), board()]
        )
        self.assertEqual(set(grouped), {"192.0.2.10", "192.0.2.11"})
        with self.assertRaisesRegex(JydClientError, "at most"):
            ContinuousHostCapture(
                "192.0.2.10",
                [board(f"FPGA{i}", port=2000 + i) for i in range(MAX_FILTERS + 1)],
                {},
                {},
                Path("pcap"),
            )

    def test_foreign_pktmon_filter_is_never_removed_by_cleanup(self):
        class ExistingFilterRemote:
            def __init__(self, *_args):
                self.removed = False

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def exec(self, command, **_kwargs):
                if "pktmon status" in command:
                    return 0, "Packet Monitor is not running", ""
                if "filter list" in command:
                    return 0, "foreign-filter", ""
                if "filter remove" in command:
                    self.removed = True
                return 0, "", ""

        capture = ContinuousHostCapture(
            "192.0.2.10", [board()], {}, {}, Path("pcap"),
            remote_factory=ExistingFilterRemote,
        )
        capture.open()
        remote = capture.remote
        with self.assertRaisesRegex(JydClientError, "already has"):
            capture.preflight()
        capture.cleanup()
        capture.close()
        self.assertFalse(remote.removed)

    def test_ndiscap_uses_full_packets_and_server_interface(self):
        instances = []

        class FakeNdisRemote:
            def __init__(self, *_args):
                self.commands = []
                instances.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def exec(self, command, **_kwargs):
                self.commands.append(command)
                if "show status" in command:
                    return 1, "There is no trace session currently in progress.", ""
                return 0, "", ""

            def exec_powershell(self, script, **_kwargs):
                self.commands.append(script)
                return 0, "A0566EB9-C000-4A2C-A87A-8741B7CE7B7D", ""

            def remove_files(self, *_paths):
                return None

        capture = NdiscapHostCapture(
            "192.0.2.10", [board()], {}, {}, Path("pcap"),
            remote_factory=FakeNdisRemote,
        )
        capture.open()
        capture.preflight()
        capture.start()
        capture.stop()
        capture.cleanup()
        capture.close()
        command = next(
            command for command in instances[0].commands if "trace start" in command
        )
        self.assertIn("CaptureInterface={A0566EB9-C000-4A2C-A87A-8741B7CE7B7D}", command)
        self.assertIn("IPv4.SourceAddress=192.0.2.10", command)
        self.assertIn("CaptureMultiLayer=yes", command)
        self.assertIn("PacketTruncateBytes=65535", command)
        self.assertIn("netsh trace stop", "\n".join(instances[0].commands))

    def test_start_script_has_all_filters_and_continuous_multifile_mode(self):
        script = _continuous_start_script(
            [board(), board("FPGA2", port=2002)],
            ["filter1", "filter2"],
            "C:/Temp/capture.etl",
        )
        self.assertIn("-p 2001", script)
        self.assertIn("-p 2002", script)
        self.assertIn("--comp all", script)
        self.assertIn("--pkt-size 65535", script)
        self.assertIn("--file-size 16", script)
        self.assertIn("--log-mode multi-file", script)
        self.assertNotIn("Start-Sleep", script)
        self.assertNotIn("hub4com", script.lower())

    def test_pcap_limit_removes_oldest_files_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "old.pcapng"
            new = root / "new.pcapng"
            old.write_bytes(b"a" * 10)
            new.write_bytes(b"b" * 10)
            os.utime(old, (1, 1))
            os.utime(new, (2, 2))
            removed = enforce_pcap_limit(root, 10)
            self.assertEqual(removed, [old])
            self.assertFalse(old.exists())
            self.assertTrue(new.exists())

    def test_cli_all_defaults_and_stop_options(self):
        args = build_parser().parse_args(["debug-serial", "--all"])
        self.assertEqual(args.round_duration, 300)
        self.assertIsNone(args.rounds)
        self.assertIsNone(args.total_duration)
        self.assertEqual(args.pcap_limit_gib, 1)
        with self.assertRaises(SystemExit):
            build_parser().parse_args(
                [
                    "debug-serial",
                    "--all",
                    "--rounds",
                    "2",
                    "--total-duration",
                    "600",
                ]
            )

    def test_one_round_captures_two_servers_and_cleans_remote_state(self):
        boards = [board(), board("FPGA2", "192.0.2.11", 2002)]
        captures = {
            "192.0.2.10": pcap_bytes(
                tcp_frame(
                    timestamp=1,
                    src_ip="192.0.2.10",
                    sport=2001,
                    dport=50000,
                    sequence=1,
                    payload=b"one\n",
                )
            ),
            "192.0.2.11": pcap_bytes(
                tcp_frame(
                    timestamp=2,
                    src_ip="192.0.2.11",
                    sport=2002,
                    dport=50001,
                    sequence=1,
                    payload=b"two\n",
                )
            ),
        }
        instances = []

        class FakeRemote:
            def __init__(self, host, *_args):
                self.host = host
                self.etl = None
                self.pcap = None
                self.stopped = False
                self.filters_removed = False
                instances.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def exec(self, command, **_kwargs):
                if "pktmon status" in command:
                    return 0, "Packet Monitor is not running", ""
                if "filter list" in command:
                    return 0, "None", ""
                if "pktmon stop" in command:
                    self.stopped = True
                    return 0, "", ""
                if "filter remove" in command:
                    self.filters_removed = True
                    return 0, "", ""
                return 0, "", ""

            def exec_powershell(self, script, **_kwargs):
                if "Get-ChildItem" in script:
                    return 0, json.dumps(
                        {
                            "FullName": self.etl,
                            "Length": len(captures[self.host]),
                            "LastWriteTimeUtc": "2026-01-01T00:00:00Z",
                        }
                    ), ""
                if "etl2pcap" in script:
                    self.pcap = re.search(r"--out '([^']+)'", script).group(1)
                    return 0, "", ""
                self.etl = re.search(r"--file-name '([^']+)'", script).group(1)
                return 0, "", ""

            def get_file(self, _remote, local):
                Path(local).write_bytes(captures[self.host])

            def remove_files(self, *_paths):
                self.etl = None
                self.pcap = None

        with tempfile.TemporaryDirectory() as directory:
            result = run_all_capture(
                boards,
                {},
                {"temp_dir": "C:/Temp"},
                output_dir=directory,
                round_duration=300,
                rounds=1,
                total_duration=None,
                pcap_limit_bytes=1024 * 1024,
                remote_factory=FakeRemote,
                sleep=lambda _seconds: None,
            )
            self.assertEqual(
                (result.session_dir / "serial" / "FPGA1.bin").read_bytes(), b"one\n"
            )
            self.assertEqual(
                (result.session_dir / "serial" / "FPGA2.bin").read_bytes(), b"two\n"
            )
            record = json.loads(
                (result.session_dir / "rounds.jsonl").read_text(encoding="utf-8")
            )
            self.assertEqual(record["downloaded_pcap_files"], 2)
            self.assertEqual(result.total_payload_bytes, 8)
        self.assertEqual(len(instances), 2)
        self.assertTrue(all(instance.stopped for instance in instances))
        self.assertTrue(all(instance.filters_removed for instance in instances))

    def test_rotating_backend_restarts_before_each_intermediate_download(self):
        instances = []

        class RotatingCapture:
            rotate_each_round = True

            def __init__(self, host, boards, *_args, **_kwargs):
                self.host = host
                self.boards = boards
                self.events = []
                instances.append(self)

            def open(self):
                self.events.append("open")

            def preflight(self):
                self.events.append("preflight")

            def start(self):
                self.events.append("start")

            def stop(self):
                self.events.append("stop")

            def download_ready(self, *, final=False):
                self.events.append(f"download:{final}")
                return []

            def cleanup(self):
                self.events.append("cleanup")

            def close(self):
                self.events.append("close")

        with tempfile.TemporaryDirectory() as directory:
            result = run_all_capture(
                [board()],
                {},
                {},
                output_dir=directory,
                round_duration=1,
                rounds=2,
                total_duration=None,
                pcap_limit_bytes=1024,
                host_capture_factory=RotatingCapture,
                sleep=lambda _seconds: None,
            )
        self.assertEqual(result.rounds, 2)
        events = instances[0].events
        self.assertEqual(events.count("start"), 2)
        self.assertEqual(events.count("stop"), 2)
        self.assertLess(events.index("start", events.index("stop") + 1), events.index("download:True"))


if __name__ == "__main__":
    unittest.main()
