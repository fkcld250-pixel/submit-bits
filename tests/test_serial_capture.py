import os
import socket
import threading
import time
import unittest

from jyd_client.cli import build_parser
from jyd_client.errors import JydClientError
from jyd_client.serial_reader import IAC, OPT_BINARY, WILL, capture_tcp_serial_socket


class SerialCaptureTests(unittest.TestCase):
    def test_capture_ignores_telnet_and_starts_window_on_payload(self):
        reader, writer = socket.socketpair()
        output_read, output_write = os.pipe()

        def send_payload():
            writer.sendall(bytes([IAC, WILL, OPT_BINARY]))
            time.sleep(0.01)
            writer.sendall(b"CoreMark output\n")

        sender = threading.Thread(target=send_payload)
        sender.start()
        try:
            captured = capture_tcp_serial_socket(
                reader,
                first_byte_timeout=0.2,
                duration=0.03,
                output_fd=output_write,
            )
        finally:
            sender.join()
            reader.close()
            writer.close()
            os.close(output_write)

        self.assertEqual(captured, len(b"CoreMark output\n"))
        self.assertEqual(os.read(output_read, 4096), b"CoreMark output\n")
        os.close(output_read)

    def test_capture_times_out_without_payload(self):
        reader, writer = socket.socketpair()
        output_read, output_write = os.pipe()
        try:
            with self.assertRaisesRegex(JydClientError, "first serial byte"):
                capture_tcp_serial_socket(
                    reader,
                    first_byte_timeout=0.02,
                    duration=0.02,
                    output_fd=output_write,
                )
        finally:
            reader.close()
            writer.close()
            os.close(output_read)
            os.close(output_write)

    def test_capture_cli_defaults(self):
        args = build_parser().parse_args(["capture", "test.bit", "--skip-login"])
        self.assertEqual(args.first_byte_timeout, 60)
        self.assertEqual(args.duration, 20)
        self.assertEqual(args.command, "capture")


if __name__ == "__main__":
    unittest.main()
