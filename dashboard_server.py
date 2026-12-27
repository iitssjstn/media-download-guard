"""Local dashboard API. Does not change Sonarr, Radarr, or qBittorrent settings."""
import base64
import hmac
import json
import os
import secrets
import tempfile
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from guard import Client, NoRedirect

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


class Dashboard(BaseHTTPRequestHandler):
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

    def authorized(self):
        host = self.headers.get("Host")
        if host not in {f"localhost:{PORT}", f"127.0.0.1:{PORT}"}:
            self.reply(403, {"error": "Use the local dashboard URL"})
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
            return self.reply(200, {"configured": sorted(self.server.config), "mode": "audit"})
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if not self.authorized():
            return
        if self.path not in {"/api/setup/test", "/api/setup/save"}:
            return self.reply(404, {"error": "Not found"})
        if self.headers.get("Origin") != "http://" + self.headers["Host"]:
            return self.reply(403, {"error": "Requests must come from the dashboard"})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": "Use JSON"})
        self.connection.settimeout(8)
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
            updated = {**self.server.config, service: config}
            try:
                private_write(DATA / "connections.json", json.dumps(updated))
            except OSError:
                return self.reply(500, {"error": "Could not save credentials locally"})
            self.server.config = updated
        self.reply(200, {"ok": True, "saved": self.path.endswith("/save")})


def main():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    token_path = DATA / "admin-token"
    if not token_path.is_file():
        private_write(token_path, secrets.token_urlsafe(32))
    config_path = DATA / "connections.json"
    address = os.environ.get("GUARD_DASHBOARD_BIND", "127.0.0.1")
    with HTTPServer((address, PORT), Dashboard) as server:
        server.token = token_path.read_text(encoding="utf-8").strip()
        server.config = json.loads(config_path.read_text(encoding="utf-8")) if config_path.is_file() else {}
        print(f"Dashboard listening on port {PORT}; credentials are not logged.", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
