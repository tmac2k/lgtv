"""Offline tests for lgtv's defensive checks, using fake local servers (no TV needed)."""
import base64
import hashlib
import io
import json
import os
import socket
import stat
import struct
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import lgtv  # noqa: E402


def fake_ws_server(reply):
    """Plain-TCP server that answers one WebSocket handshake via reply(key) -> bytes."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        req = b""
        while b"\r\n\r\n" not in req:
            req += conn.recv(1024)
        key = [l.split(b":", 1)[1].strip() for l in req.split(b"\r\n")
               if l.lower().startswith(b"sec-websocket-key:")][0].decode()
        try:
            conn.sendall(reply(key))
            conn.recv(1)
        except OSError:
            pass
        conn.close()
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def accept_for(key):
    return base64.b64encode(hashlib.sha1((key + lgtv.WS_GUID).encode()).digest()).decode()


def ok_handshake(key, extra=b""):
    return (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept_for(key).encode() + b"\r\n\r\n" + extra)


class WebSocketLimits(unittest.TestCase):
    def test_good_handshake_and_message(self):
        msg = json.dumps({"type": "response", "id": "x"}).encode()
        port = fake_ws_server(lambda k: ok_handshake(k, bytes([0x81, len(msg)]) + msg))
        ws = lgtv.WS("127.0.0.1", port, tls=False)
        self.assertEqual(ws.recv()["id"], "x")
        ws.close()

    def test_bad_accept_rejected(self):
        port = fake_ws_server(lambda k: b"HTTP/1.1 101 OK\r\nSec-WebSocket-Accept: bogus\r\n\r\n")
        with self.assertRaisesRegex(ConnectionError, "Sec-WebSocket-Accept"):
            lgtv.WS("127.0.0.1", port, tls=False)

    def test_huge_handshake_rejected(self):
        port = fake_ws_server(lambda k: b"HTTP/1.1 101 OK\r\n" + b"X: " + b"a" * 100000)
        with self.assertRaisesRegex(ConnectionError, "too large"):
            lgtv.WS("127.0.0.1", port, tls=False)

    def test_huge_frame_rejected(self):
        frame = bytes([0x81, 127]) + struct.pack(">Q", 2 ** 62)
        port = fake_ws_server(lambda k: ok_handshake(k, frame))
        ws = lgtv.WS("127.0.0.1", port, tls=False)
        with self.assertRaisesRegex(ConnectionError, "too large"):
            ws.recv()
        ws.close()

    def test_path_injection_rejected(self):
        with self.assertRaises(ConnectionError):
            lgtv.WS("127.0.0.1", 1, path="/\r\nX-Evil: 1", tls=False)


class NoSilentDowngrade(unittest.TestCase):
    def test_plain_port_not_tried_by_default(self):
        tried = []

        def fake_ws(host, port, **kw):
            tried.append(port)
            raise ConnectionRefusedError("refused")

        with mock.patch.object(lgtv, "WS", side_effect=fake_ws):
            with self.assertRaisesRegex(lgtv.TVError, "--insecure"):
                lgtv.TV("127.0.0.1")
        self.assertEqual(tried, [3001])

    def test_plain_port_tried_when_allowed(self):
        tried = []

        def fake_ws(host, port, **kw):
            tried.append(port)
            raise ConnectionRefusedError("refused")

        with mock.patch.object(lgtv, "WS", side_effect=fake_ws):
            with self.assertRaises(lgtv.TVError):
                lgtv.TV("127.0.0.1", allow_plain=True)
        self.assertEqual(tried, [3001, 3000])

    def test_cert_mismatch_not_swallowed_by_fallback(self):
        with mock.patch.object(lgtv, "WS", side_effect=lgtv.CertMismatch("changed")):
            with self.assertRaises(lgtv.CertMismatch):
                lgtv.TV("127.0.0.1", allow_plain=True)


class PointerSocket(unittest.TestCase):
    def test_connects_back_to_tv_not_returned_host(self):
        tv = object.__new__(lgtv.TV)
        tv.host, tv.tls, tv.pin, tv.fingerprint = "192.0.2.10", True, "ab" * 32, "ab" * 32
        tv.request = lambda uri: {"socketPath": "wss://evil.example:4444/x"}
        calls = []

        class FakeWS:
            def __init__(self, host, port, path, tls, pin=None):
                calls.append((host, port, path, tls, pin))

            def send(self, _):
                pass

            def close(self):
                pass

        with mock.patch.object(lgtv, "WS", FakeWS):
            tv.buttons(["UP"])
        self.assertEqual(calls, [("192.0.2.10", 4444, "/x", True, "ab" * 32)])

    def test_rejects_plain_socket_on_tls_session(self):
        tv = object.__new__(lgtv.TV)
        tv.host, tv.tls, tv.pin, tv.fingerprint = "192.0.2.10", True, None, None
        tv.request = lambda uri: {"socketPath": "ws://192.0.2.10:3000/x"}
        with self.assertRaises(lgtv.TVError):
            tv.buttons(["UP"])


class Discovery(unittest.TestCase):
    def test_location_restricted_to_responder_http(self):
        for loc in ("file:///etc/passwd", "ftp://192.0.2.1/x", "http://192.0.2.99/desc.xml",
                    "https://192.0.2.1/desc.xml", ""):
            with mock.patch("http.client.HTTPConnection") as conn:
                self.assertEqual(lgtv.device_name("192.0.2.1", loc), "")
                conn.assert_not_called()

    def test_friendly_name_fetched_from_responder(self):
        resp = mock.Mock(status=200)
        resp.read.return_value = b"<root><friendlyName>Living \x1b[31mRoom</friendlyName></root>"
        with mock.patch("http.client.HTTPConnection") as conn:
            conn.return_value.getresponse.return_value = resp
            name = lgtv.device_name("192.0.2.1", "http://192.0.2.1:1234/d.xml")
        conn.assert_called_once_with("192.0.2.1", 1234, timeout=2)
        self.assertEqual(lgtv.clean(name), "Living [31mRoom")

    def test_scan_keeps_only_lg_hosts(self):
        net = lgtv.ipaddress.ip_network("192.0.2.0/29")
        with mock.patch.object(lgtv, "is_lg_tv", side_effect=lambda h: str(h) in ("192.0.2.5", "192.0.2.2")):
            self.assertEqual(lgtv.scan([net]), ["192.0.2.2", "192.0.2.5"])

    def test_scan_skips_public_networks(self):
        with mock.patch("socket.socket") as sock:
            sock.return_value.getsockname.return_value = ("8.8.4.4", 0)
            self.assertEqual(lgtv.local_subnets(), [])


class Sanitizing(unittest.TestCase):
    def test_clean_strips_control_chars(self):
        self.assertEqual(lgtv.clean("a\x1b]0;pwned\x07b\x9bc​d\n"), "a]0;pwnedbcd\n")


class ConfigFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "sub", "config.json")
        self.env = mock.patch.dict(os.environ, {"LGTV_CONFIG": self.path})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_private_permissions_even_with_stale_tmp(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path + ".tmp", "w") as f:
            f.write("stale")
        os.chmod(self.path + ".tmp", 0o666)
        lgtv.save_config({"tvs": {"tv": {"key": "secret"}}})
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(lgtv.load_config()["tvs"]["tv"]["key"], "secret")

    def test_new_dir_is_private(self):
        lgtv.save_config({"tvs": {}})
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.path)).st_mode) & 0o077, 0)

    @unittest.skipUnless(hasattr(os, "symlink") and hasattr(os, "O_NOFOLLOW"), "needs symlinks")
    def test_does_not_follow_planted_symlink(self):
        os.makedirs(os.path.dirname(self.path))
        victim = os.path.join(self.dir, "victim")
        with open(victim, "w") as f:
            f.write("keep me")
        # A symlink planted after the stale-file cleanup must not be followed.
        real_unlink = os.unlink

        def unlink_then_plant(p, *a, **kw):
            real_unlink(p, *a, **kw)
            if p.endswith(".tmp"):
                os.symlink(victim, p)

        os.symlink(victim, self.path + ".tmp")
        with mock.patch("os.unlink", side_effect=unlink_then_plant):
            with self.assertRaises(OSError):
                lgtv.save_config({"tvs": {}})
        with open(victim) as f:
            self.assertEqual(f.read(), "keep me")


if __name__ == "__main__":
    unittest.main()
