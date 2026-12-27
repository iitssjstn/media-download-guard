"""Read-only torrent metadata audit. Does not stop, start or delete torrents."""
import http.cookiejar
import json
import os
import re
import sys
import time
import unicodedata
import urllib.parse
import urllib.request

EXEC = re.compile(r"\.exe(?:[.\s:]|$)", re.IGNORECASE)
HASH = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z", re.IGNORECASE)
MAX_BODY = 8 * 1024 * 1024


def executable(name):
    for part in unicodedata.normalize("NFKC", name).replace("\\", "/").split("/"):
        if EXEC.search(part.rstrip(" .")):
            return True
    return False


def verdict(files):
    if not isinstance(files, list) or not files:
        return "awaiting-metadata"
    if any(not isinstance(f, dict) or not isinstance(f.get("name"), str)
           or not f["name"].strip() for f in files):
        return "awaiting-metadata"
    return "would-reject-exe" if any(executable(f["name"]) for f in files) else "no-exe-in-file-list"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base, user, password):
        parsed = urllib.parse.urlsplit(base)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Invalid qBittorrent base URL")
        self.base, self.user, self.password = base.rstrip("/"), user, password
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def send(self, path, query=None, data=None):
        target = self.base + "/api/v2/" + path
        if query:
            target += "?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(
            target, data=None if data is None else urllib.parse.urlencode(data).encode(),
            headers={"Referer": self.base + "/"})
        with self.http.open(req, timeout=8) as response:
            status, raw = response.status, response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("Response exceeds configured limit")
        return status, raw

    def request(self, path, query=None, data=None):
        return self.send(path, query, data)[1]

    def sign_in(self):
        # qBittorrent 5.2+ answers a successful login with an empty 204, older versions with "Ok.".
        status, raw = self.send("auth/login", data={"username": self.user, "password": self.password})
        if status != 204 and raw.strip() != b"Ok.":
            raise ValueError("qBittorrent login failed")

    def get(self, path, query=None):
        return json.loads(self.request(path, query))


def scan(client, categories, seen, not_before):
    torrents = client.get("torrents/info")
    if not isinstance(torrents, list):
        raise ValueError("Unexpected torrent list")
    live = set()
    for item in torrents:
        if not isinstance(item, dict):
            continue
        category, key = item.get("category"), item.get("hash")
        added = item.get("added_on")
        if (category not in categories or not isinstance(key, str) or not HASH.fullmatch(key)
                or not isinstance(added, int) or added < not_before):
            continue
        job = (key.lower(), category, added)
        live.add(job)
        if seen.get(job) in ("would-reject-exe", "no-exe-in-file-list"):
            continue
        result = verdict(client.get("torrents/files", {"hash": key}))
        if seen.get(job) != result:
            print(json.dumps({"mode": "audit", "category": category,
                              "torrent": key[:12], "result": result}), flush=True)
            seen[job] = result
    for job in set(seen) - live:
        del seen[job]


def main():
    if os.getenv("GUARD_MODE", "audit") != "audit":
        sys.exit("Only audit mode is implemented")
    delay = max(5, min(300, int(os.getenv("POLL_SECONDS", "15"))))
    categories = set(filter(None, (c.strip() for c in os.getenv(
        "GUARD_CATEGORIES", "radarr,tv-sonarr").split(","))))
    not_before = int(time.time()) + 1
    seen = {}
    client = Client(os.environ["QB_URL"], os.environ["QB_USER"], os.environ["QB_PASSWORD"])
    authenticated = False
    print("Audit started; only torrents added after startup are checked.", flush=True)
    while True:
        try:
            if not authenticated:
                client.sign_in()
                authenticated = True
            scan(client, categories, seen, not_before)
        except (OSError, ValueError) as error:
            authenticated = False
            # Avoid printing HTTP URLs, user input, credentials or torrent names.
            print("Audit temporarily unavailable: " + type(error).__name__, file=sys.stderr, flush=True)
        time.sleep(delay)


if __name__ == "__main__":
    main()
