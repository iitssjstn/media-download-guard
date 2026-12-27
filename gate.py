"""Metadata-only staging and guarded handoff to qBittorrent."""
import email.policy
import json
import re
import secrets
import time
import unicodedata
import urllib.parse
import urllib.request
from email.parser import BytesParser

from guard import HASH, NoRedirect, executable, verdict

LIMIT = 4 * 1024 * 1024
CATEGORIES = {"radarr": "radarr", "tv-sonarr": "sonarr"}
PREFIX = "mdg-hold-"
SAFE_FIELDS = {"urls", "torrents", "category", "savepath", "autoTMM", "ratioLimit",
               "seedingTimeLimit", "inactiveSeedingTimeLimit", "dlLimit", "upLimit"}
ARCHIVE = re.compile(r"\.(?:zip|rar|7z|tar|gz|bz2|xz|r\d\d|z\d\d)(?:[\s.]|$)", re.I)

# Always blocked, whatever the list says: .exe (guard.executable) and archives (ARCHIVE).
DEFAULT_EXTENSIONS = ("apk", "bat", "cmd", "com", "cpl", "dmg", "hta", "jar", "js", "jse", "lnk", "msi",
                      "pif", "pkg", "ps1", "reg", "scr", "sh", "vbe", "vbs", "wsf", "wsh")
EXTENSION = re.compile(r"[a-z0-9]{1,15}\Z")


def clean_extensions(values):
    if not isinstance(values, list) or len(values) > 200 or any(not isinstance(v, str) for v in values):
        raise ValueError("Invalid file type list")
    cleaned = {value.strip().lower().removeprefix("*").removeprefix(".") for value in values}
    if any(not EXTENSION.fullmatch(value) for value in cleaned):
        raise ValueError("Invalid file type")
    return sorted(cleaned)


def load_extensions(path):
    """A damaged file raises an error, so jobs stay held instead of being approved."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return list(DEFAULT_EXTENSIONS)
    rules = json.loads(text)
    return clean_extensions(rules.get("blocked_extensions") if isinstance(rules, dict) else None)


def blocked_type(name, extensions):
    """Only the real extension counts: www.site.com.mkv is a video, not a .com program."""
    base = unicodedata.normalize("NFKC", name).replace("\\", "/").rstrip(" ./").rsplit("/", 1)[-1]
    stem, dot, extension = base.rpartition(".")
    return bool(dot) and extension.strip().lower() in extensions


def stage(body, content_type, category_map=CATEGORIES):
    """Rebuild the form rather than forwarding caller-supplied start options."""
    if len(body) > LIMIT or not content_type or any(c in content_type for c in "\r\n"):
        raise ValueError("Invalid torrent request")
    if content_type.split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
        parts = [(k, v.encode(), False) for k, v in urllib.parse.parse_qsl(
            body.decode(), keep_blank_values=True, max_num_fields=40)]
    elif content_type.lower().startswith("multipart/form-data;"):
        message = BytesParser(policy=email.policy.default).parsebytes(
            ("Content-Type: " + content_type + "\r\n\r\n").encode("ascii") + body)
        if not message.is_multipart() or message.defects:
            raise ValueError("Malformed multipart request")
        parts = []
        for part in message.iter_parts():
            name = part.get_param("name", header="Content-Disposition")
            data = part.get_payload(decode=True)
            if part.defects or part.is_multipart() or not isinstance(data, bytes):
                raise ValueError("Malformed multipart field")
            parts.append((name, data, part.get_filename() is not None))
    else:
        raise ValueError("Unsupported form content type")
    fields = {}
    for key, value, file in parts:
        if key not in SAFE_FIELDS:
            continue
        if key in fields or (key == "torrents") != file:
            raise ValueError("Invalid or duplicated field")
        fields[key] = (value, file)
    category = fields.get("category", (b"", False))[0].decode()
    if category not in category_map or ("urls" in fields) == ("torrents" in fields):
        raise ValueError("One torrent and a configured media category are required")
    if "urls" in fields:
        raw_url = fields["urls"][0].decode().strip()
        if any(c in raw_url for c in "\r\n") or not raw_url.startswith("magnet:?"):
            raise ValueError("Only magnet links or torrent file uploads are supported")
        fields["urls"] = (raw_url.encode(), False)
    marker = PREFIX + secrets.token_hex(16)
    fields.update(stopCondition=(b"MetadataReceived", False), stopped=(b"false", False),
                  paused=(b"false", False), tags=(marker.encode(), False))
    boundary = ("guard-" + secrets.token_hex(24)).encode()
    chunks = []
    for key, (value, file) in fields.items():
        disposition = b'Content-Disposition: form-data; name="' + key.encode() + b'"'
        if file:
            disposition += b'; filename="job.torrent"\r\nContent-Type: application/x-bittorrent'
        chunks.append(b"--" + boundary + b"\r\n" + disposition + b"\r\n\r\n" + value + b"\r\n")
    return marker, category, b"".join(chunks) + b"--" + boundary + b"--\r\n", \
        "multipart/form-data; boundary=" + boundary.decode()


def decision(item, files, extensions=()):
    """Never release an unverified, previously started, or opaque archive job."""
    status = verdict(files)
    if item.get("state") != "stoppedDL" or item.get("progress") != 0 or item.get("completed") != 0:
        return "waiting-for-metadata-stop", []
    if status == "awaiting-metadata":
        return status, []
    names = [entry["name"] for entry in files]
    bad = [name for name in names if executable(name)]
    if bad:
        return "blocked-exe", bad
    unwanted = [name for name in names if blocked_type(name, extensions)]
    if unwanted:
        return "blocked-type", unwanted
    opaque = [name for name in names if ARCHIVE.search(name)]
    if opaque:
        return "blocked-archive", opaque
    return "approved", []


def arr_request(config, path, method="GET", data=None):
    request = urllib.request.Request(config["url"] + "/api/v3/" + path, method=method,
                                     data=None if data is None else json.dumps(data).encode(),
                                     headers={"X-Api-Key": config["api_key"], "Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=8) as response:
        payload = response.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Arr response exceeds limit")
    return json.loads(payload) if payload.strip() else None


def queue_records(config, torrent_hash):
    for page in range(1, 21):
        params = urllib.parse.urlencode({"page": page, "pageSize": 100,
                                         "includeUnknownMovieItems": "true", "includeUnknownSeriesItems": "true"})
        result = arr_request(config, "queue?" + params)
        rows = result["records"]
        matches = [row for row in rows if str(row.get("downloadId", "")).casefold() == torrent_hash.casefold()]
        if matches:
            return matches
        if not rows or page * 100 >= result["totalRecords"]:
            break
    return []


def search_spec(app, records):
    if app == "radarr":
        field, target, command = "movieId", "movieIds", "MoviesSearch"
    elif app == "sonarr":
        field, target, command = "episodeId", "episodeIds", "EpisodeSearch"
    else:
        raise ValueError("Unsupported request source")
    values = sorted({row[field] for row in records if isinstance(row.get(field), int) and row[field] > 0})
    return {"name": command, target: values} if values else None


def blocklist(config, records):
    for row in records:
        queue_id = row.get("id")
        if not isinstance(queue_id, int) or queue_id < 1:
            raise ValueError("Unknown queue record")
        arr_request(config, f"queue/{queue_id}?removeFromClient=false&blocklist=true&skipRedownload=true", "DELETE")


def inspect_held(client, item, extensions=()):
    torrent_hash = item.get("hash", "")
    if not isinstance(torrent_hash, str) or not HASH.fullmatch(torrent_hash):
        raise ValueError("Invalid torrent ID")
    if item.get("state") != "stoppedDL":
        return "waiting-for-metadata-stop", []
    return decision(item, client.get("torrents/files", {"hash": torrent_hash}), extensions)


def append_event(log, item, outcome, matches=()):
    log.appendleft({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "category": item.get("category", ""), "name": str(item.get("name", ""))[:300],
                    "outcome": outcome, "matches": [name[:300] for name in matches[:10]]})
