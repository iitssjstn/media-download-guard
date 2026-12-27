"""End-to-end checks over real sockets against a stand-in for qBittorrent's Web API."""
import http.cookiejar
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from types import SimpleNamespace
from unittest.mock import patch

import dashboard_server
import gateway

MAGNET = "magnet:?xt=urn:btih:" + "b" * 40


class FakeQbit(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body=b""):
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if status != 204:
            self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path.endswith("torrents/info"):
            wanted = urllib.parse.parse_qs(url.query).get("hashes", [""])[0].split("|")
            return self.answer(200, json.dumps([t for t in self.server.torrents if t["hash"] in wanted]).encode())
        self.answer(200, b"v5.3.1")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode("latin-1")
        if self.path.endswith("torrents/delete"):
            self.server.deleted.append(urllib.parse.parse_qs(body))
            return self.answer(204)
        self.answer(*(self.server.login if self.path.endswith("auth/login") else self.server.add))


class HttpCase(unittest.TestCase):
    def serve(self, handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        return server

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name)
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, server, path, form=None, headers=None):
        body = None if form is None else urllib.parse.urlencode(form).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}{path}", data=body, headers=headers or {})
        try:
            with self.http.open(request, timeout=4) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read()


class GatewayHttpTest(HttpCase):
    def setUp(self):
        super().setUp()
        patcher = patch.object(gateway, "DATA", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.qbit = self.serve(FakeQbit)
        self.qbit.login = (204, b"")
        self.qbit.add = (200, b"Ok.")
        self.qbit.torrents, self.qbit.deleted = [], []
        self.config = {"url": f"http://127.0.0.1:{self.qbit.server_port}", "username": "u", "password": "p"}
        (self.data / "connections.json").write_text(json.dumps({"qbittorrent": self.config}))
        self.gate = self.serve(gateway.Gateway)
        self.gate.lock, self.gate.log = Lock(), deque(maxlen=100)
        self.gate.book = {"jobs": {}, "retry": {}}
        self.gate.sessions, self.gate.client, self.gate.qb = {}, None, None

    def add(self, status, body):
        self.qbit.add = (status, body if isinstance(body, bytes) else json.dumps(body).encode())
        self.gate.book["jobs"].clear()
        self.call(self.gate, "/api/v2/auth/login", {"username": "u", "password": "p"})
        code, _ = self.call(self.gate, "/api/v2/torrents/add", {"category": "radarr", "urls": MAGNET})
        return code, len(self.gate.book["jobs"])

    def test_login_response_variants(self):
        gateway.connect(self.config)
        self.qbit.login = (200, b"Ok.")
        gateway.connect(self.config)
        self.qbit.login = (200, b"Fails.")
        with self.assertRaises(ValueError):
            gateway.connect(self.config)
        self.qbit.login = (401, b"")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            gateway.connect(self.config)
        caught.exception.close()

    def test_accepted_torrent_stays_tracked(self):
        added = {"success_count": 1, "failure_count": 0, "pending_count": 0, "added_torrent_ids": ["b" * 40]}
        self.assertEqual(self.add(200, added), (200, 1))
        self.assertEqual(self.add(202, {**added, "success_count": 0, "pending_count": 1}), (200, 1))
        self.assertEqual(self.add(200, b"Ok."), (200, 1))

    def delete(self, **form):
        return self.call(self.gate, "/api/v2/torrents/delete", form)[0]

    def test_delete_is_forwarded_for_media_torrents_only(self):
        movie, held, music = "a" * 40, "b" * 40, "c" * 40
        marker = "mdg-hold-" + "1" * 32
        self.qbit.torrents = [{"hash": movie, "category": "radarr", "tags": ""},
                              {"hash": held, "category": "tv-sonarr", "tags": "x, " + marker},
                              {"hash": music, "category": "lidarr", "tags": ""}]
        self.gate.book["jobs"][marker] = {"category": "tv-sonarr", "upstream": self.config["url"]}
        self.assertEqual(self.delete(hashes=movie), 403)  # Not logged in.
        self.call(self.gate, "/api/v2/auth/login", {"username": "u", "password": "p"})
        for form in ({"hashes": "all"}, {"hashes": ""}, {}, {"hashes": movie + "|all"},
                     {"hashes": movie, "deleteFiles": "maybe"}):
            self.assertEqual(self.delete(**form), 400, form)
        self.assertEqual(self.delete(hashes=music), 403)
        self.assertEqual(self.delete(hashes=movie + "|" + music), 403)
        self.assertEqual(self.delete(hashes="d" * 40), 200)  # Already gone.
        self.assertEqual(self.qbit.deleted, [])
        self.assertEqual(self.delete(hashes=movie.upper(), deleteFiles="true"), 200)
        self.assertEqual(self.delete(hashes=held), 200)
        self.assertEqual(self.qbit.deleted, [{"hashes": [movie], "deleteFiles": ["true"]},
                                             {"hashes": [held], "deleteFiles": ["false"]}])
        self.assertEqual(self.gate.book["jobs"], {})
        self.assertEqual(self.call(self.gate, "/api/v2/torrents/start", {"hashes": movie})[0], 403)

    def test_refused_torrent_is_not_tracked(self):
        self.assertEqual(self.add(409, b"Conflict"), (502, 0))
        self.assertEqual(self.add(200, b"Fails."), (502, 0))
        self.assertEqual(self.add(200, {"success_count": 0, "failure_count": 1, "pending_count": 0}), (502, 0))

    def test_unclear_answers_keep_the_job_tracked(self):
        self.assertEqual(self.add(200, b"something new"), (200, 1))
        self.assertEqual(self.add(500, b""), (502, 1))


class DashboardHttpTest(HttpCase):
    def setUp(self):
        super().setUp()
        self.dashboard = self.serve(dashboard_server.Dashboard)
        self.dashboard.config = {}
        patcher = patch.object(dashboard_server, "DATA", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)
        dashboard_server.prepare_accounts(self.dashboard)

    def test_page_accepts_the_mode_the_server_reports(self):
        self.dashboard.sessions["fixture"] = time.time() + 60
        login = {"Cookie": "mdg_session=fixture"}
        mode = json.loads(self.call(self.dashboard, "/api/setup", headers=login)[1])["mode"]
        page = self.call(self.dashboard, "/", headers=login)[1].decode()
        self.assertEqual(re.findall(r"settings\.mode !== '([^']+)'", page), [mode])


class IdleClientTest(HttpCase):
    """Starts the real programs, so the server class chosen in main() is what gets tested."""

    def check(self, script, port_variable, path, expected):
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        env = {**os.environ, "GUARD_DATA_DIR": str(self.data), port_variable: str(port)}
        process = subprocess.Popen([sys.executable, str(Path(__file__).with_name(script))], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 10
        while True:
            try:
                idle = socket.create_connection(("127.0.0.1", port))
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        with idle:
            self.assertEqual(self.call(SimpleNamespace(server_port=port), path)[0], expected)

    def test_gateway(self):
        self.check("gateway.py", "GUARD_GATE_PORT", "/api/v2/app/version", 503)  # Not configured yet.

    def test_dashboard(self):
        self.check("dashboard_server.py", "GUARD_DASHBOARD_PORT", "/", 200)


if __name__ == "__main__":
    unittest.main()
