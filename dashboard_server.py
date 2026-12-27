"""Local dashboard API. Does not change Sonarr, Radarr, or qBittorrent settings."""
from collections import deque
from datetime import datetime, timezone
from threading import Lock, Thread
import time
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import urllib.parse
import urllib.request
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gate import DEFAULT_EXTENSIONS, PREFIX, blocked_type, clean_extensions, load_extensions
from guard import Client, HASH, NoRedirect, executable, verdict

SERVICES = {"qbittorrent", "sonarr", "radarr"}
PAGE = Path(__file__).with_name("dashboard") / "index.html"
LOGIN_PAGE = PAGE.with_name("login.html")
DATA = Path(os.environ.get("GUARD_DATA_DIR", "./guard-data"))
PORT = int(os.environ.get("GUARD_DASHBOARD_PORT", "6767"))
MAX_INPUT = 8192
SETUP_SECONDS = 15 * 60
SESSION_SECONDS = 7 * 24 * 3600
MIN_PASSWORD = 10


def private_write(path, data):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(data)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def new_account(username, password):
    salt = secrets.token_bytes(16)
    return {"username": username, "salt": salt.hex(), "hash": password_hash(password, salt)}


def account_matches(account, username, password):
    # Always hash, so the response time does not reveal whether the username exists.
    digest = password_hash(password, bytes.fromhex(account["salt"]))
    return (hmac.compare_digest(digest, account["hash"])
            & hmac.compare_digest(username.encode(), account["username"].encode()))


def credentials(payload):
    if not isinstance(payload, dict):
        raise ValueError("Invalid account details")
    username, password = payload.get("username"), payload.get("password")
    if (not isinstance(username, str) or not isinstance(password, str)
            or not 0 < len(username.strip()) <= 64 or not 0 < len(password) <= 256):
        raise ValueError("Invalid account details")
    return username.strip(), password


def prepare_accounts(server):
    path = DATA / "account.json"
    # A damaged file must stop the start: ignoring it would reopen the setup to anyone.
    server.account = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    server.sessions = {}
    server.account_lock, server.login_lock = Lock(), Lock()
    server.setup_until = time.monotonic() + SETUP_SECONDS


def normalized(payload):
    if not isinstance(payload, dict) or payload.get("service") not in SERVICES:
        raise ValueError("Invalid service")
    service = payload["service"]
    fields = ("url", "username", "password") if service == "qbittorrent" else ("url", "api_key")
    config = {name: payload.get(name) for name in fields}
    if any(not isinstance(value, str) or not value.strip() or len(value) > 1024
           or any(ord(char) < 32 for char in value) for value in config.values()):
        raise ValueError("Missing or invalid connection details")
    url = urllib.parse.urlsplit(config["url"])
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username
            or url.password or url.query or url.fragment or not url.netloc.isascii()):
        raise ValueError("Use a server HTTP or HTTPS base URL without credentials")
    return service, {**config, "url": config["url"].rstrip("/")}


def check_connection(service, config):
    if service == "qbittorrent":
        client = Client(config["url"], config["username"], config["password"])
        client.sign_in()
        version = client.request("app/version").decode("ascii").strip()
        if not version.startswith("v") or len(version) > 30:
            raise ValueError("Unexpected qBittorrent response")
        return
    request = urllib.request.Request(config["url"] + "/api/v3/system/status",
                                     headers={"X-Api-Key": config["api_key"]})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=5) as response:
        reply = json.loads(response.read(65536))
    if (not isinstance(reply, dict) or not isinstance(reply.get("version"), str)
            or str(reply.get("appName", "")).casefold() != service):
        raise ValueError("Unexpected service response")


def audit_loop(server):
    seen, previous, client = {}, None, None
    cutoff = int(time.time()) + 1
    categories = set(filter(None, (item.strip() for item in os.getenv(
        "GUARD_CATEGORIES", "radarr,tv-sonarr").split(","))))
    while True:
        config = server.config.get("qbittorrent")
        if config != previous:
            previous, client = config, None
            cutoff = int(time.time()) + 1
            seen.clear()
        if config is not None:
            try:
                if client is None:
                    client = Client(config["url"], config["username"], config["password"])
                    client.sign_in()
                torrents = client.get("torrents/info")
                if not isinstance(torrents, list):
                    raise ValueError("Invalid torrent list")
                extensions = load_extensions(DATA / "rules.json")
                live = set()
                for item in torrents:
                    key = item.get("hash", "")
                    added = item.get("added_on")
                    category = item.get("category")
                    if (category not in categories or not isinstance(key, str)
                            or not HASH.fullmatch(key) or not isinstance(added, int) or added < cutoff):
                        continue
                    if PREFIX in str(item.get("tags", "")):
                        continue  # The gateway checks and logs its own torrents.
                    identity = (key.lower(), category, added)
                    live.add(identity)
                    if identity in seen:
                        continue
                    files = client.get("torrents/files", {"hash": key})
                    outcome = verdict(files)
                    if outcome == "awaiting-metadata":
                        continue
                    seen[identity] = True
                    matches = [f["name"][:300] for f in files
                               if executable(f["name"]) or blocked_type(f["name"], extensions)][:10]
                    if matches and outcome == "no-exe-in-file-list":
                        outcome = "would-reject-type"
                    record = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                              "category": category, "name": str(item.get("name", ""))[:300],
                              "outcome": outcome, "matches": matches}
                    with server.log_lock:
                        server.audit_log.appendleft(record)
                        private_write(DATA / "audit-log.json", json.dumps(list(server.audit_log)))
                for identity in set(seen) - live:
                    del seen[identity]
                server.audit_status = "connected"
            except (OSError, ValueError, TypeError, AttributeError):
                server.audit_status = "unavailable"
                client = None
        else:
            server.audit_status = "not configured"
        time.sleep(15)


class Dashboard(BaseHTTPRequestHandler):
    timeout = 8  # Also covers clients that connect without sending a request.

    def log_message(self, *_):
        pass

    def reply(self, status, value, kind="application/json", extra=None):
        data = json.dumps(value).encode() if kind == "application/json" else value
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def same_origin(self):
        """Browsers resend the saved login, so changes must come from this dashboard's own page."""
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin", "").lower()
        return bool(host) and origin in {f"https://{host}", f"http://{host}"}

    def session_token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("mdg_session")
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def logged_in(self):
        with self.server.account_lock:
            return self.server.sessions.get(self.session_token(), 0) > time.time()

    def start_session(self):
        token, now = secrets.token_urlsafe(32), time.time()
        with self.server.account_lock:
            sessions = {key: expiry for key, expiry in self.server.sessions.items() if expiry > now}
            if len(sessions) >= 128:
                sessions.pop(next(iter(sessions)))
            sessions[token] = now + SESSION_SECONDS
            self.server.sessions = sessions
        self.reply(200, {"ok": True}, extra={"Set-Cookie": self.cookie(token, SESSION_SECONDS)})

    def cookie(self, value, age):
        secure = "; Secure" if self.headers.get("Origin", "").lower().startswith("https://") else ""
        return f"mdg_session={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{secure}"

    def account_state(self):
        if self.server.account is not None:
            return "login"
        return "setup" if time.monotonic() < self.server.setup_until else "expired"

    def create_account(self, username, password):
        if len(password) < MIN_PASSWORD:
            return self.reply(400, {"error": f"Use a password of at least {MIN_PASSWORD} characters."})
        with self.server.account_lock:
            state = self.account_state()
            if state == "setup":
                account = new_account(username, password)
                try:
                    private_write(DATA / "account.json", json.dumps(account))
                except OSError:
                    return self.reply(500, {"error": "Could not save the account."})
                self.server.account = account
        if state != "setup":
            return self.reply(409, {"error": "Setup is no longer available. Reload the page."})
        (DATA / "admin-token").unlink(missing_ok=True)  # Left over from older versions.
        self.start_session()

    def log_in(self, username, password):
        # One attempt at a time, with a pause after a wrong one, slows down guessing.
        if not self.server.login_lock.acquire(timeout=5):
            return self.reply(429, {"error": "Too many login attempts. Try again shortly."})
        try:
            account = self.server.account
            valid = account is not None and account_matches(account, username, password)
            if not valid:
                time.sleep(1)
        finally:
            self.server.login_lock.release()
        if not valid:
            return self.reply(401, {"error": "Wrong username or password."})
        self.start_session()

    def do_GET(self):
        if self.path == "/":
            page = PAGE if self.logged_in() else LOGIN_PAGE
            return self.reply(200, page.read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/account":
            return self.reply(200, {"state": self.account_state(), "min_password": MIN_PASSWORD})
        if not self.logged_in():
            return self.reply(401, {"error": "Login required"})
        if self.path == "/api/setup":
            return self.reply(200, {"configured": sorted(self.server.config), "mode": "gateway"})
        if self.path == "/api/rules":
            try:
                extensions = load_extensions(DATA / "rules.json")
            except (OSError, ValueError):
                return self.reply(500, {"error": "The saved file types cannot be read"})
            return self.reply(200, {"blocked_extensions": extensions, "defaults": DEFAULT_EXTENSIONS})
        if self.path == "/api/log":
            with self.server.log_lock:
                events = list(self.server.audit_log)
            try:
                gate_events = json.loads((DATA / "gateway-log.json").read_text(encoding="utf-8"))
                if isinstance(gate_events, list):
                    events.extend(event for event in gate_events if isinstance(event, dict))
            except (OSError, ValueError):
                pass
            events.sort(key=lambda event: str(event.get("time", ""))[:19], reverse=True)
            return self.reply(200, {"status": self.server.audit_status, "events": events[:100]})
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        account_paths = {"/api/account/setup", "/api/account/login", "/api/account/logout"}
        if self.path not in account_paths | {"/api/setup/test", "/api/setup/save", "/api/rules/save"}:
            return self.reply(404, {"error": "Not found"})
        if not self.same_origin():
            return self.reply(403, {"error": "Requests must come from the dashboard"})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": "Use JSON"})
        if self.path not in account_paths and not self.logged_in():
            return self.reply(401, {"error": "Login required"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_INPUT:
                raise ValueError("Invalid request size")
            payload = json.loads(self.rfile.read(size))
            if self.path == "/api/account/logout":
                with self.server.account_lock:
                    self.server.sessions.pop(self.session_token(), None)
                return self.reply(200, {"ok": True}, extra={"Set-Cookie": self.cookie("", 0)})
            if self.path in account_paths:
                username, password = credentials(payload)
            elif self.path == "/api/rules/save":
                extensions = clean_extensions(payload.get("blocked_extensions") if isinstance(payload, dict) else None)
            else:
                service, config = normalized(payload)
        except (OSError, ValueError, TypeError):
            return self.reply(400, {"error": "Invalid details"})
        if self.path == "/api/rules/save":
            try:
                private_write(DATA / "rules.json", json.dumps({"blocked_extensions": extensions}))
            except OSError:
                return self.reply(500, {"error": "Could not save the file types"})
            return self.reply(200, {"ok": True, "blocked_extensions": extensions})
        if self.path == "/api/account/setup":
            return self.create_account(username, password)
        if self.path == "/api/account/login":
            return self.log_in(username, password)
        try:
            check_connection(service, config)
        except (OSError, ValueError):
            return self.reply(400, {"error": "Connection test failed. Check URL and credentials."})
        if self.path.endswith("/save"):
            try:
                with self.server.config_lock:
                    updated = {**self.server.config, service: config}
                    private_write(DATA / "connections.json", json.dumps(updated))
                    self.server.config = updated
            except OSError:
                return self.reply(500, {"error": "Could not save credentials locally"})
        self.reply(200, {"ok": True, "saved": self.path.endswith("/save")})


def main():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    config_path = DATA / "connections.json"
    address = os.environ.get("GUARD_DASHBOARD_BIND", "127.0.0.1")
    with ThreadingHTTPServer((address, PORT), Dashboard) as server:
        prepare_accounts(server)
        server.config = json.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
        print(f"Dashboard listening on port {PORT}; credentials are not logged.", flush=True)
        log_path = DATA / "audit-log.json"
        records = json.loads(log_path.read_text(encoding="utf-8")) if log_path.is_file() else []
        server.audit_log = deque(records, maxlen=100)
        server.log_lock, server.config_lock = Lock(), Lock()
        server.audit_status = "starting"
        Thread(target=audit_loop, args=(server,), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
