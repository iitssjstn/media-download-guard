"""Local dashboard API. Does not change Sonarr, Radarr, or qBittorrent settings."""
from collections import deque
from datetime import datetime, timezone
from threading import Lock, Thread
import time
import base64
import hmac
import json
import os
import secrets
import tempfile
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from guard import Client, HASH, NoRedirect, executable, verdict

SERVICES = {"qbittorrent", "sonarr", "radarr"}
PAGE = Path(__file__).with_name("dashboard") / "index.html"
DATA = Path(os.environ.get("GUARD_DATA_DIR", "./guard-data"))
PORT = int(os.environ.get("GUARD_DASHBOARD_PORT", "6767"))
MAX_INPUT = 8192


def private_write(path, data):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(data)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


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
                live = set()
                for item in torrents:
                    key = item.get("hash", "")
                    added = item.get("added_on")
                    category = item.get("category")
                    if (category not in categories or not isinstance(key, str)
                            or not HASH.fullmatch(key) or not isinstance(added, int) or added < cutoff):
                        continue
                    identity = (key.lower(), category, added)
                    live.add(identity)
                    if identity in seen:
                        continue
                    files = client.get("torrents/files", {"hash": key})
                    outcome = verdict(files)
                    if outcome == "awaiting-metadata":
                        continue
                    seen[identity] = True
                    matches = [f["name"][:300] for f in files if executable(f["name"])][:10]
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

    def dashboard_origin(self):
        host = self.headers.get("Host", "").lower()
        origin = os.environ.get("GUARD_DASHBOARD_ORIGIN", "").strip().lower()
        if origin and origin == f"https://{host}" and host:
            return origin
        if host in {f"localhost:{PORT}", f"127.0.0.1:{PORT}"}:
            return f"http://{host}"
        return None

    def authorized(self):
        if not self.dashboard_origin():
            self.reply(403, {"error": "Use the configured dashboard URL"})
            return False
        username_password = ("admin:" + self.server.token).encode()
        expected = b"Basic " + base64.b64encode(username_password)
        provided = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(provided, expected):
            self.reply(401, {"error": "Login required"}, extra={
                "WWW-Authenticate": 'Basic realm="Local Media Download Guard", charset="UTF-8"'})
            return False
        return True

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == "/":
            return self.reply(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/setup":
            return self.reply(200, {"configured": sorted(self.server.config), "mode": "gateway"})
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
        if not self.authorized():
            return
        if self.path not in {"/api/setup/test", "/api/setup/save"}:
            return self.reply(404, {"error": "Not found"})
        if self.headers.get("Origin") != self.dashboard_origin():
            return self.reply(403, {"error": "Requests must come from the dashboard"})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": "Use JSON"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_INPUT:
                raise ValueError("Invalid request size")
            service, config = normalized(json.loads(self.rfile.read(size)))
        except (OSError, ValueError, TypeError):
            return self.reply(400, {"error": "Invalid connection details"})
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
    token_path = DATA / "admin-token"
    if not token_path.is_file():
        private_write(token_path, secrets.token_urlsafe(32))
    config_path = DATA / "connections.json"
    address = os.environ.get("GUARD_DASHBOARD_BIND", "127.0.0.1")
    with ThreadingHTTPServer((address, PORT), Dashboard) as server:
        server.token = token_path.read_text(encoding="utf-8").strip()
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
