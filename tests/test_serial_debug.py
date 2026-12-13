import io
import socket
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import dpkt

from jyd_client.cli import _warn_if_board_unused, build_parser
from jyd_client.errors import JydClientError, RemoteCommandError
from jyd_client.models import Board
from jyd_client.serial_debug import (
    PktMonState,
    _pktmon_capture_script,
    capture_board_serial,
    extract_serial_payload,
    extract_serial_payload_from_packets,
    inspect_pktmon,
)
from jyd_client.serial_reader import IAC, OPT_BINARY, WILL


def board(status="in_use"):
    return Board(
        fpga_name="FPGA1",
        total_port=3001,
        twin_port=2001,
        jtag_filter="",
        vcom_name="2001",
        com_name="COM1",
        ip="192.0.2.10",
        expected_result=None,
        status=status,
    )


def tcp_frame(
    *, timestamp, sport, dport, sequence, payload, src_ip="192.0.2.10"
):
    tcp = dpkt.tcp.TCP(
        sport=sport,
        dport=dport,
        seq=sequence,
        flags=dpkt.tcp.TH_ACK,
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


class SerialDebugPacketTests(unittest.TestCase):
    def test_reads_pcapng_file(self):
        frame = tcp_frame(
            timestamp=101.0,
            sport=2001,
            dport=50000,
            sequence=1,
            payload=b"pcapng payload",
        )[1]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcapng"
            with path.open("wb") as stream:
                writer = dpkt.pcapng.Writer(stream)
                writer.writepkt(frame, ts=101.0)
            payload, count = extract_serial_payload(
                path,
                server_ip="192.0.2.10",
                server_port=2001,
                capture_started_at=100.0,
                first_byte_timeout=60,
                duration=20,
            )
        self.assertEqual(payload, b"pcapng payload")
        self.assertEqual(count, 1)

    def test_extracts_only_server_payload_and_capture_window(self):
        negotiation = bytes([IAC, WILL, OPT_BINARY])
        packets = [
            tcp_frame(
                timestamp=100.5,
                sport=50000,
                dport=2001,
                sequence=1,
                payload=b"client input",
            ),
            tcp_frame(
                timestamp=101.0,
                sport=2001,
                dport=50000,
                sequence=100,
                payload=negotiation,
            ),
            tcp_frame(
                timestamp=101.1,
                sport=2001,
                dport=50000,
                sequence=103,
                payload=b"hello\n",
            ),
            # Retransmission is counted but must not duplicate payload.
            tcp_frame(
                timestamp=101.2,
                sport=2001,
                dport=50000,
                sequence=103,
                payload=b"hello\n",
            ),
            tcp_frame(
                timestamp=122.0,
                sport=2001,
                dport=50000,
                sequence=109,
                payload=b"too late",
            ),
            tcp_frame(
                timestamp=102.0,
                sport=9999,
                dport=50000,
                sequence=1,
                payload=b"wrong port",
            ),
            tcp_frame(
                timestamp=102.1,
                sport=2001,
                dport=50000,
                sequence=1,
                payload=b"wrong server",
                src_ip="192.0.2.99",
            ),
        ]

        payload, count = extract_serial_payload_from_packets(
            packets,
            server_ip="192.0.2.10",
            server_port=2001,
            capture_started_at=100.0,
            first_byte_timeout=60,
            duration=20,
        )

        self.assertEqual(payload, b"hello\n")
        self.assertEqual(count, 4)

    def test_payload_after_first_byte_timeout_is_rejected(self):
        packets = [
            tcp_frame(
                timestamp=161.0,
                sport=2001,
                dport=50000,
                sequence=1,
                payload=b"late",
            )
        ]
        payload, count = extract_serial_payload_from_packets(
            packets,
            server_ip="192.0.2.10",
            server_port=2001,
            capture_started_at=100.0,
            first_byte_timeout=60,
            duration=20,
        )
        self.assertEqual(payload, b"")
        self.assertEqual(count, 1)


class FakeInspectRemote:
    def __init__(self, status_text, filters_text):
        self.responses = [
            (0, status_text, ""),
            (0, filters_text, ""),
        ]

    def exec(self, command, **kwargs):
        return self.responses.pop(0)


class SerialDebugRemoteTests(unittest.TestCase):
    def test_inspect_pktmon_understands_server_chinese_output(self):
        state = inspect_pktmon(
            FakeInspectRemote("数据包监视器没有运行。", "数据包筛选器:\n    无")
        )
        self.assertEqual(state, PktMonState(False, False, state.status_text, state.filters_text))

    def test_script_is_bounded_and_does_not_touch_hub4com(self):
        script = _pktmon_capture_script(
            2001, 80, "JydSerialTest", "C:/Temp/a.etl", "C:/Temp/a.pcapng"
        )
        self.assertIn("-p 2001", script)
        self.assertIn("--comp all", script)
        self.assertIn("--pkt-size 65535", script)
        self.assertIn("Start-Sleep -Milliseconds 80000", script)
        self.assertIn("pktmon stop", script)
        self.assertIn("pktmon filter remove", script)
        self.assertNotIn("hub4com", script.lower())

    def test_capture_failure_still_removes_remote_temp_files(self):
        instances = []

        class FailingRemote:
            def __init__(self, *args):
                self.removed = ()
                instances.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def exec(self, command, **kwargs):
                if "filter list" in command:
                    return 0, "None", ""
                return 0, "Packet Monitor is not running", ""

            def exec_powershell(self, script, **kwargs):
                return 1, "", "capture failed"

            def remove_files(self, *paths):
                self.removed = paths

        with self.assertRaises(RemoteCommandError):
            capture_board_serial(
                board(),
                {},
                {"temp_dir": "C:/Temp"},
                first_byte_timeout=1,
                duration=1,
                output_path=None,
                remote_factory=FailingRemote,
            )
        self.assertEqual(len(instances[0].removed), 2)

    def test_existing_pktmon_state_is_rejected(self):
        from jyd_client.serial_debug import _require_available_pktmon

        with self.assertRaisesRegex(JydClientError, "already running"):
            _require_available_pktmon(PktMonState(True, False, "", ""))
        with self.assertRaisesRegex(JydClientError, "already has"):
            _require_available_pktmon(PktMonState(False, True, "", ""))


class SerialDebugCliTests(unittest.TestCase):
    def test_cli_defaults_and_single_board_requirement(self):
        args = build_parser().parse_args(["debug-serial", "--fpga", "FPGA1"])
        self.assertEqual(args.first_byte_timeout, 60)
        self.assertEqual(args.duration, 20)
        self.assertEqual(args.fpga, "FPGA1")

    def test_unused_board_warning(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            _warn_if_board_unused(board("available"))
        self.assertIn("has no active user", stderr.getvalue())
        self.assertIn("may be unavailable", stderr.getvalue())

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            _warn_if_board_unused(board("in_use"))
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
