import json
import time
import unittest
import urllib.error
import urllib.request
from collections import deque
from threading import Lock
from unittest.mock import patch

import dashboard_server
from test_http import HttpCase

ACCOUNT = {"username": "owner", "password": "fixture-password"}


class AccountTest(HttpCase):
    def setUp(self):
        super().setUp()
        patcher = patch.object(dashboard_server, "DATA", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = self.serve(dashboard_server.Dashboard)
        self.server.config = {}
        dashboard_server.prepare_accounts(self.server)

    def send(self, path, payload=None, cookie="", host="guard.example.net", origin="https://guard.example.net"):
        """Returns status, reply and the Set-Cookie header."""
        headers = {"Host": host, "Cookie": cookie}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            if origin is not None:
                headers["Origin"] = origin
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.server.server_port}{path}", headers=headers,
            data=None if payload is None else json.dumps(payload).encode())
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=8) as response:
                return response.status, response.read(), response.headers.get("Set-Cookie", "")
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read(), error.headers.get("Set-Cookie", "")

    def state(self):
        return json.loads(self.send("/api/account")[1])["state"]

    def create(self):
        status, _, cookie = self.send("/api/account/setup", ACCOUNT)
        self.assertEqual(status, 200)
        return cookie.split(";")[0]

    def test_setup_works_once_and_logs_in(self):
        (self.data / "admin-token").write_text("old")
        self.assertEqual(self.state(), "setup")
        self.assertEqual(self.send("/api/setup")[0], 401)
        cookie = self.create()
        self.assertEqual(self.send("/api/setup", cookie=cookie)[0], 200)
        self.assertEqual(self.state(), "login")
        self.assertFalse((self.data / "admin-token").exists())
        second = self.send("/api/account/setup", {"username": "intruder", "password": "another-password"})
        self.assertEqual(second[0], 409)
        self.assertEqual(self.server.account["username"], "owner")

    def test_password_is_stored_hashed_and_survives_restart(self):
        self.create()
        stored = self.data / "account.json"
        self.assertNotIn(ACCOUNT["password"], stored.read_text())
        self.assertEqual(stored.stat().st_mode & 0o077, 0)
        dashboard_server.prepare_accounts(self.server)
        self.assertEqual(self.state(), "login")
        self.assertEqual(self.send("/api/account/login", ACCOUNT)[0], 200)

    def test_damaged_account_never_reopens_setup(self):
        (self.data / "account.json").write_text("{")
        with self.assertRaises(ValueError):
            dashboard_server.prepare_accounts(self.server)

    def test_setup_expires(self):
        self.server.setup_until = time.monotonic() - 1
        self.assertEqual(self.state(), "expired")
        self.assertEqual(self.send("/api/account/setup", ACCOUNT)[0], 409)
        self.assertFalse((self.data / "account.json").exists())

    def test_weak_or_invalid_accounts_are_refused(self):
        for payload in ({"username": "owner", "password": "short"}, {"username": " ", "password": "x" * 12},
                        {"username": "owner"}, {"username": 1, "password": "x" * 12}, []):
            self.assertEqual(self.send("/api/account/setup", payload)[0], 400, payload)
        self.assertEqual(self.state(), "setup")

    def test_wrong_login_is_refused(self):
        self.assertEqual(self.send("/api/account/login", ACCOUNT)[0], 401)  # No account yet.
        self.create()
        with patch.object(dashboard_server.time, "sleep") as pause:
            for payload in ({**ACCOUNT, "password": "wrong-password"}, {**ACCOUNT, "username": "admin"}):
                status, _, cookie = self.send("/api/account/login", payload)
                self.assertEqual((status, cookie), (401, ""))
            self.assertEqual(pause.call_count, 2)

    def test_logout_and_expired_sessions(self):
        cookie = self.create()
        self.assertIn(b'id="audit-entries"', self.send("/", cookie=cookie)[1])
        self.assertEqual(self.send("/api/account/logout", {}, cookie=cookie)[0], 200)
        self.assertEqual(self.send("/api/log", cookie=cookie)[0], 401)
        self.assertIn(b'id="account-form"', self.send("/", cookie=cookie)[1])
        self.server.sessions["old"] = time.time() - 1
        self.assertEqual(self.send("/api/setup", cookie="mdg_session=old")[0], 401)

    def test_file_types_can_be_changed(self):
        self.assertEqual(self.send("/api/rules")[0], 401)
        self.assertEqual(self.send("/api/rules/save", {"blocked_extensions": []})[0], 401)
        cookie = self.create()
        self.assertIn("msi", json.loads(self.send("/api/rules", cookie=cookie)[1])["blocked_extensions"])
        self.assertEqual(self.send("/api/rules/save", {"blocked_extensions": [".ISO", "bat"]}, cookie=cookie)[0], 200)
        self.assertEqual(json.loads(self.send("/api/rules", cookie=cookie)[1])["blocked_extensions"], ["bat", "iso"])
        for bad in ({"blocked_extensions": ["a b"]}, {}, []):
            self.assertEqual(self.send("/api/rules/save", bad, cookie=cookie)[0], 400)
        self.assertEqual(json.loads(self.send("/api/rules", cookie=cookie)[1])["blocked_extensions"], ["bat", "iso"])

    def test_audit_skips_gateway_torrents(self):
        now = int(time.time()) + 100
        def torrent(letter, name, tags=""):
            return {"hash": letter * 40, "added_on": now, "category": "radarr", "name": name, "tags": tags}
        files = {"a": "film.mkv", "b": "setup.msi", "c": "film.mkv"}

        class Fake:
            def __init__(self, *_):
                pass
            def sign_in(self):
                pass
            def get(self, route, query=None):
                if route == "torrents/info":
                    return [torrent("a", "via gateway", "mdg-hold-" + "1" * 32),
                            torrent("b", "direct msi"), torrent("c", "direct clean")]
                return [{"name": files[query["hash"][0]]}]

        class Stop(Exception):
            pass
        self.server.config = {"qbittorrent": {"url": "http://q", "username": "u", "password": "p"}}
        self.server.audit_log, self.server.log_lock = deque(maxlen=100), Lock()
        with patch.object(dashboard_server, "Client", Fake), \
                patch.object(dashboard_server.time, "sleep", side_effect=Stop), self.assertRaises(Stop):
            dashboard_server.audit_loop(self.server)
        self.assertEqual({(entry["name"], entry["outcome"]) for entry in self.server.audit_log},
                         {("direct msi", "would-reject-type"), ("direct clean", "no-exe-in-file-list")})

    def test_cookie_flags(self):
        cookie = self.send("/api/account/setup", ACCOUNT)[2]
        for flag in ("HttpOnly", "SameSite=Strict", "Secure"):
            self.assertIn(flag, cookie)
        local = self.send("/api/account/login", ACCOUNT, host="localhost:6777", origin="http://localhost:6777")
        self.assertEqual(local[0], 200)
        self.assertNotIn("Secure", local[2])

    def test_changes_only_accepted_from_own_page(self):
        for origin in (None, "null", "https://", "https://other.example.net",
                       "https://guard.example.net.invalid", "https://guard.example.net:8443"):
            self.assertEqual(self.send("/api/account/setup", ACCOUNT, origin=origin)[0], 403, origin)
        cookie = self.create()
        self.assertEqual(self.send("/api/setup/save", {}, cookie=cookie, origin="https://other.example.net")[0], 403)
        self.assertEqual(self.send("/api/setup/save", {}, cookie=cookie)[0], 400)
        self.assertEqual(self.send("/api/setup/save", {})[0], 401)


if __name__ == "__main__":
    unittest.main()
