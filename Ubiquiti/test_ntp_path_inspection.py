"""Qualify the reviewed inline probe without sending network traffic."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import socket
import threading
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).with_name("ntp-path-query.py").read_text()


class Datagram:
    def __init__(self, failure=None):
        self.failure = failure
        self.sends = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, value):
        self.timeout = value

    def bind(self, address):
        self.bound = address
        if self.failure == "bind":
            raise OSError("source unavailable")

    def connect(self, address):
        raise AssertionError("query must not connect or filter unexpected senders")

    def getsockname(self):
        return self.bound[0], 49152

    def sendto(self, packet, destination):
        self.peer = destination
        self.sends.append(bytes(packet))
        return len(packet)

    def recvfrom(self, size):
        if self.failure == "timeout":
            raise socket.timeout("no reply")
        response = bytearray(48)
        response[0] = 0x24
        response[24:32] = self.sends[0][40:48]
        if self.failure == "wrong_nonce":
            response[24:32] = b"mismatch"
        return bytes(response), ("10.1.0.50", 123)


class Inspection(unittest.TestCase):
    def run_probe(self, failure=None):
        sock = Datagram(failure)
        output = io.StringIO()
        with patch("socket.socket", return_value=sock), contextlib.redirect_stdout(output):
            exec(compile(SOURCE, "reviewed-query", "exec"), {"__name__": "__main__"})
        self.assertTrue(sock.closed)
        return sock, [json.loads(line) for line in output.getvalue().splitlines()]

    def test_one_query_correlates_tuple_and_nonce(self):
        sock, records = self.run_probe()
        self.assertEqual(sock.bound, ("10.1.0.48", 0))
        self.assertEqual(sock.peer, ("192.0.2.123", 123))
        self.assertEqual(sock.timeout, 3)
        self.assertEqual(len(sock.sends), 1)
        self.assertEqual(len(sock.sends[0]), 48)
        self.assertEqual(sock.sends[0][0], 0x23)
        self.assertEqual(records[1]["local"], ["10.1.0.48", 49152])
        self.assertEqual(records[1]["nonce"], sock.sends[0][40:48].hex())
        self.assertTrue(records[-1]["nonce_matches"])
        self.assertEqual(records[-1]["sender"], ["10.1.0.50", 123])
        self.assertFalse(records[-1]["expected_sender"])

    def test_timeout_keeps_attempt_identity_without_retry(self):
        sock, records = self.run_probe("timeout")
        self.assertEqual(len(sock.sends), 1)
        self.assertEqual([r["event"] for r in records], ["begin", "sending", "sent", "error"])
        self.assertEqual(records[1]["local"][1], 49152)
        self.assertIn("nonce", records[1])

    def test_unavailable_source_records_error_without_send(self):
        sock, records = self.run_probe("bind")
        self.assertEqual(sock.sends, [])
        self.assertEqual([r["event"] for r in records], ["begin", "error"])

    def test_unmatched_reply_is_retained_without_retry(self):
        sock, records = self.run_probe("wrong_nonce")
        self.assertEqual(len(sock.sends), 1)
        self.assertFalse(records[-1]["nonce_matches"])
        self.assertEqual(records[-1]["sender"], ["10.1.0.50", 123])
        self.assertEqual(records[-1]["bytes"], 48)

    @unittest.skipUnless(os.environ.get("RUN_NATIVE_UDP") == "1", "explicit localhost UDP qualification")
    def test_native_reply_from_different_loopback_address(self):
        module = runpy.run_path(str(Path(__file__).with_name("ntp-path-query.py")))
        errors = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as responder:
            receiver.bind(("127.0.0.1", 0))
            responder.bind(("127.0.0.2", 0))
            receiver.settimeout(3)

            def reply():
                try:
                    packet, client = receiver.recvfrom(512)
                    self.assertEqual(len(packet), 48)
                    response = bytearray(48)
                    response[0] = 0x24
                    response[24:32] = packet[40:48]
                    responder.sendto(response, client)
                except Exception as error:
                    errors.append(error)

            worker = threading.Thread(target=reply)
            worker.start()
            output = io.StringIO()
            try:
                with contextlib.redirect_stdout(output):
                    module["query"]("127.0.0.1", receiver.getsockname())
            finally:
                worker.join(timeout=4)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            records = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(records[-1]["sender"], list(responder.getsockname()))
            self.assertFalse(records[-1]["expected_sender"])
            self.assertTrue(records[-1]["nonce_matches"])


if __name__ == "__main__":
    unittest.main()
