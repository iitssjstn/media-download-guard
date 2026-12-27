"""Local-only qBittorrent gateway. Run only on a trusted network after staging tests."""
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

from dashboard_server import private_write
from gate import CATEGORIES, LIMIT, PREFIX, append_event, arr_request, blocklist, inspect_held, load_extensions, queue_records, search_spec, stage
from guard import HASH, Client

DATA = Path(os.environ.get("GUARD_DATA_DIR", "./guard-data"))
READS = {"app/version", "app/webapiVersion", "app/buildInfo", "app/preferences",
         "torrents/info", "torrents/properties", "torrents/files", "torrents/categories",
         "torrents/trackers", "sync/maindata", "transfer/info"}
READS |= {"app/networkInterfaceList"}


def settings():
    with (DATA / "connections.json").open(encoding="utf-8") as file:
        return json.load(file)


def connect(config):
    client = Client(config["url"], config["username"], config["password"])
    client.sign_in()
    version = client.request("app/version").decode().strip()
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[+_-][a-zA-Z0-9._-]+)?", version)
    if not match or tuple(map(int, match.groups())) < (5, 3, 0):
        raise ValueError("qBittorrent 5.3.0 or newer is required")
    return client


def qbit_request(client, endpoint, query="", data=None, content_type=None):
    headers = {"Referer": client.base + "/"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(client.base + "/api/v2/" + endpoint + ("?" + query if query else ""),
                                 data=data, headers=headers)
    with client.http.open(req, timeout=8) as response:
        payload = response.read(8 * 1024 * 1024 + 1)
        response_type = response.headers.get("Content-Type", "text/plain")
    if len(payload) > 8 * 1024 * 1024:
        raise ValueError("qBittorrent response exceeds limit")
    return payload, response_type


def add_refused(payload):
    """True only when qBittorrent clearly says nothing was added; when unsure, keep tracking."""
    text = payload.strip()
    if text == b"Ok.":
        return False
    if text == b"Fails.":
        return True
    try:
        reply = json.loads(text)
        return reply["success_count"] == 0 and reply["pending_count"] == 0
    except (ValueError, KeyError, TypeError):
        return False


def upstream(server, qb):
    with server.lock:
        if server.client is not None and server.qb == qb:
            return server.client
    client = connect(qb)
    with server.lock:
        server.client, server.qb = client, qb
    return client


def delete_torrents(server, client, body):
    """Forward a delete from Sonarr or Radarr. Returns False if it touches other torrents."""
    form = urllib.parse.parse_qs(body.decode(), max_num_fields=10)
    hashes = {value.lower() for value in form.get("hashes", [""])[0].split("|")}
    delete_files = form.get("deleteFiles", ["false"])[0].lower()
    # Explicit IDs only: qBittorrent's "all" would remove everything.
    if len(hashes) > 100 or not all(map(HASH.fullmatch, hashes)) or delete_files not in {"true", "false"}:
        raise ValueError("Invalid delete request")
    items = [item for item in client.get("torrents/info", {"hashes": "|".join(sorted(hashes))})
             if str(item.get("hash", "")).lower() in hashes]
    if any(item.get("category") not in CATEGORIES for item in items):
        return False
    if items:
        client.request("torrents/delete", data={
            "hashes": "|".join(item["hash"] for item in items), "deleteFiles": delete_files})
        tags = {tag.strip() for item in items for tag in str(item.get("tags", "")).split(",")}
        for marker in tags:
            if marker.startswith(PREFIX):
                complete(server, marker)
    return True


def record(server, item, outcome, matches=()):
    with server.lock:
        append_event(server.log, item, outcome, matches)
        private_write(DATA / "gateway-log.json", json.dumps(list(server.log)))


def save(server):
    private_write(DATA / "gateway-state.json", json.dumps(server.book))


def complete(server, marker):
    with server.lock:
        server.book["jobs"].pop(marker, None)
        save(server)


def reject(server, client, config, app, item, marker):
    if app not in config:
        return
    records = queue_records(config[app], item["hash"])
    if not records:
        return
    spec = search_spec(app, records)
    if not spec:
        return
    blocklist(config[app], records)
    # Remove the paused queue entry, never files or an existing library item.
    client.request("torrents/delete", data={"hashes": item["hash"], "deleteFiles": "false"})
    with server.lock:
        cutoff = time.time() - 86400
        retry = server.book["retry"]
        for key in list(retry):
            if retry[key] < cutoff:
                del retry[key]
        field = "movieIds" if app == "radarr" else "episodeIds"
        targets = [n for n in spec[field] if f"{app}:{n}" not in retry]
        for n in targets:
            retry[f"{app}:{n}"] = time.time()
        server.book["jobs"].pop(marker, None)
        save(server)  # Claim the bounded retry before network I/O; no retry on ambiguity.
    if targets:
        arr_request(config[app], "command", "POST", {**spec, field: targets})
        record(server, item, "replacement-search-requested")


def process_tick(server, client, config):
    with server.lock:
        jobs = dict(server.book["jobs"])
    if not jobs:
        return
    extensions = load_extensions(DATA / "rules.json")
    for item in client.get("torrents/info"):
        for marker in (tag.strip() for tag in str(item.get("tags", "")).split(",")):
            job = jobs.get(marker)
            if not job or job["upstream"] != client.base or job["category"] != item.get("category"):
                continue
            if job.get("verdict") in {"blocked-exe", "blocked-type", "blocked-archive"}:
                if item.get("state") == "stoppedDL" and item.get("completed") == 0:
                    reject(server, client, config, CATEGORIES[job["category"]], item, marker)
                break
            outcome, matches = inspect_held(client, item, extensions)
            if outcome in {"waiting-for-metadata-stop", "awaiting-metadata"}:
                continue
            if outcome == "approved":
                client.request("torrents/start", data={"hashes": item["hash"]})
                complete(server, marker)
                record(server, item, "approved")
            else:
                if job.get("verdict") != outcome:
                    with server.lock:
                        if marker in server.book["jobs"]:
                            server.book["jobs"][marker]["verdict"] = outcome
                            save(server)
                    record(server, item, outcome, matches)
                reject(server, client, config, CATEGORIES[job["category"]], item, marker)
            break


def work(server):
    client, previous = None, None
    while True:
        try:
            with server.lock:
                pending = bool(server.book["jobs"])
            if pending:
                config = settings()
                if client is None or config["qbittorrent"] != previous:
                    previous = config["qbittorrent"]
                    client = connect(previous)
                process_tick(server, client, config)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            client = None
        time.sleep(5)


class Gateway(BaseHTTPRequestHandler):
    timeout = 8  # Also covers clients that connect without sending a request.

    def log_message(self, *_):
        pass

    def reply(self, status, content=b"", kind="text/plain", cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(content)

    def handle_api(self, post):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.netloc or not parsed.path.startswith("/api/v2/") or self.headers.get("Origin"):
            return self.reply(403)
        endpoint = parsed.path.removeprefix("/api/v2/")
        try:
            qb = settings()["qbittorrent"]
            if post:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 0 or size > LIMIT:
                    return self.reply(413)
                body = self.rfile.read(size)
            if post and endpoint == "auth/login":
                values = urllib.parse.parse_qs(body.decode(), max_num_fields=10)
                valid = all(hmac.compare_digest(values.get(key, [""])[0].encode(), qb[key].encode())
                            for key in ("username", "password"))
                if not valid:
                    return self.reply(403, b"Fails.")
                now = time.time()
                token = secrets.token_urlsafe(32)
                with self.server.lock:
                    sessions = {key: expiry for key, expiry in self.server.sessions.items() if expiry > now}
                    if len(sessions) >= 128:
                        sessions.pop(next(iter(sessions)))
                    sessions[token] = now + 3600
                    self.server.sessions = sessions
                return self.reply(200, b"Ok.", cookie=f"SID={token}; Path=/; HttpOnly; SameSite=Strict")
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            token = cookies["SID"].value if "SID" in cookies else ""
            with self.server.lock:
                expiry = self.server.sessions.get(token, 0)
            if expiry <= time.time():
                return self.reply(403)
            if post and endpoint == "auth/logout":
                with self.server.lock:
                    self.server.sessions.pop(token, None)
                return self.reply(200)
            if (post and endpoint not in {"torrents/add", "torrents/delete"}) or (not post and endpoint not in READS):
                return self.reply(403, b"Endpoint not enabled by the guard")
            client = upstream(self.server, qb)
            if post and endpoint == "torrents/delete":
                if not delete_torrents(self.server, client, body):
                    return self.reply(403, b"Only media torrents can be removed through the guard")
                return self.reply(200)
            if not post:
                result, kind = qbit_request(client, endpoint, parsed.query)
            else:
                marker, category, staged, content_type = stage(body, self.headers.get("Content-Type"))
                with self.server.lock:
                    if len(self.server.book["jobs"]) >= 500:
                        return self.reply(503, b"Too many held jobs; operator action required")
                    self.server.book["jobs"][marker] = {"category": category, "upstream": client.base}
                    save(self.server)
                try:
                    result, kind = qbit_request(client, endpoint, data=staged, content_type=content_type)
                except urllib.error.HTTPError as error:
                    if 400 <= error.code < 500:  # Refused, for example 409 for a duplicate.
                        complete(self.server, marker)
                    raise
                if add_refused(result):
                    complete(self.server, marker)
                    return self.reply(502, b"qBittorrent did not accept the staged job")
            self.reply(200, result, kind)
        except urllib.error.HTTPError:
            self.server.client = None
            self.reply(502, b"Upstream request failed")
        except (OSError, KeyError):
            self.server.client = None
            self.reply(503, b"Configured upstream unavailable")
        except (ValueError, TypeError):
            self.reply(400, b"Unsupported or invalid request")

    def do_GET(self):
        self.handle_api(False)

    def do_POST(self):
        self.handle_api(True)


def main():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_file, log_file = DATA / "gateway-state.json", DATA / "gateway-log.json"
    address = os.getenv("GUARD_GATE_BIND", "127.0.0.1")
    port = int(os.getenv("GUARD_GATE_PORT", "6768"))
    with ThreadingHTTPServer((address, port), Gateway) as server:
        server.lock = Lock()
        server.book = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else {"jobs": {}, "retry": {}}
        server.log = deque(json.loads(log_file.read_text(encoding="utf-8")) if log_file.exists() else [], maxlen=100)
        server.sessions, server.client, server.qb = {}, None, None
        Thread(target=work, args=(server,), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
