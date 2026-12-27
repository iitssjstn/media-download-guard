import tempfile
import unittest
from collections import deque
from pathlib import Path
from threading import Lock
from types import SimpleNamespace
from unittest.mock import patch

import gateway
from gate import DEFAULT_EXTENSIONS, blocked_type, clean_extensions, decision, load_extensions, search_spec, stage


class GateTests(unittest.TestCase):
    held = {"state": "stoppedDL", "progress": 0, "completed": 0}

    def test_entire_mixed_release_is_blocked(self):
        data = [{"name": "film.mkv"}, {"name": "extras/launch.EXE"}]
        self.assertEqual(decision(self.held, data), ("blocked-exe", ["extras/launch.EXE"]))

    def test_missing_metadata_and_active_job_never_pass(self):
        self.assertEqual(decision(self.held, [])[0], "awaiting-metadata")
        for item in ({**self.held, "state": "downloading"}, {**self.held, "completed": 1}):
            self.assertEqual(decision(item, [{"name": "film.mkv"}])[0], "waiting-for-metadata-stop")

    def test_clean_and_opaque_releases(self):
        self.assertEqual(decision(self.held, [{"name": "film.mkv"}])[0], "approved")
        self.assertEqual(decision(self.held, [{"name": "film.rar"}])[0], "blocked-archive")

    def test_blocked_file_types(self):
        for name in ("setup.msi", "extras/run.BAT", "sub\\a.scr", "film.mkv.lnk", "a.com ", "a.ｍｓｉ"):
            self.assertEqual(decision(self.held, [{"name": "film.mkv"}, {"name": name}], DEFAULT_EXTENSIONS),
                             ("blocked-type", [name]))
        for name in ("www.site.com.mkv", "www.site.com/film.mkv", "film.js.srt", "msi", "film.iso"):
            self.assertFalse(blocked_type(name, DEFAULT_EXTENSIONS), name)
        self.assertEqual(decision(self.held, [{"name": "a.msi"}], ["iso"])[0], "approved")
        self.assertEqual(decision(self.held, [{"name": "a.exe"}], [])[0], "blocked-exe")

    def test_file_type_list_is_cleaned_and_validated(self):
        self.assertEqual(clean_extensions([".MSI", "*.bat", "msi", " iso "]), ["bat", "iso", "msi"])
        self.assertEqual(clean_extensions([]), [])
        for bad in (None, "msi", [1], [""], ["."], ["tar.gz"], ["a/b"], ["x" * 16], ["a"] * 201):
            with self.assertRaises(ValueError):
                clean_extensions(bad)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "rules.json"
            self.assertEqual(load_extensions(path), list(DEFAULT_EXTENSIONS))
            for damaged in ("{", "{}", "[]", "null"):
                path.write_text(damaged)
                with self.assertRaises(ValueError):
                    load_extensions(path)

    def test_stage_overrides_caller_start_options(self):
        body = b"category=radarr&urls=magnet%3A%3Fxt%3Durn%3Abtih%3Atest&stopCondition=None&stopped=true"
        marker, category, framed, content_type = stage(body, "application/x-www-form-urlencoded")
        self.assertTrue(marker.startswith("mdg-hold-"))
        self.assertEqual(category, "radarr")
        self.assertIn(b'name="stopCondition"\r\n\r\nMetadataReceived', framed)
        self.assertIn(b'name="stopped"\r\n\r\nfalse', framed)
        self.assertNotIn(b"\r\nNone\r\n", framed)
        self.assertIn("multipart/form-data; boundary=", content_type)
        with self.assertRaises(ValueError):
            stage(body.replace(b"radarr", b"other"), "application/x-www-form-urlencoded")

    def test_upload_preserves_metadata_file_bytes(self):
        body = (b'--x\r\nContent-Disposition: form-data; name="category"\r\n\r\ntv-sonarr\r\n'
                b'--x\r\nContent-Disposition: form-data; name="torrents"; filename="fixture.torrent"\r\n'
                b'Content-Type: application/x-bittorrent\r\n\r\nd4:infodee\r\n--x--\r\n')
        _, category, framed, _ = stage(body, "multipart/form-data; boundary=x")
        self.assertEqual(category, "tv-sonarr")
        self.assertIn(b"\r\nd4:infodee\r\n", framed)

    def test_search_is_specific(self):
        self.assertEqual(search_spec("radarr", [{"movieId": 12}]), {"name": "MoviesSearch", "movieIds": [12]})
        self.assertEqual(search_spec("sonarr", [{"episodeId": 2}, {"episodeId": 2}]),
                         {"name": "EpisodeSearch", "episodeIds": [2]})

    def test_qbit_starts_only_clean_issued_job(self):
        marker = "mdg-hold-" + "a" * 32
        item = {**self.held, "hash": "b" * 40, "name": "Fixture", "tags": marker, "category": "radarr"}
        class Fake:
            base = "http://qbittorrent:8080"
            def __init__(self):
                self.calls, self.files = [], []
            def get(self, route, query=None):
                return [item] if route == "torrents/info" else self.files
            def request(self, route, data=None):
                self.calls.append((route, data))
        qb = Fake()
        server = SimpleNamespace(lock=Lock(), log=deque(maxlen=100), book={
            "jobs": {marker: {"category": "radarr", "upstream": qb.base}}, "retry": {}})
        with tempfile.TemporaryDirectory() as root, patch.object(gateway, "DATA", Path(root)):
            gateway.process_tick(server, qb, {})
            self.assertEqual(qb.calls, [])
            qb.files = [{"name": "fixture.mkv"}, {"name": "fixture.EXE"}]
            gateway.process_tick(server, qb, {})
            self.assertEqual(qb.calls, [])
            self.assertEqual(server.log[0]["outcome"], "blocked-exe")
            qb.files = [{"name": "fixture.mkv"}]
            gateway.process_tick(server, qb, {})
            self.assertEqual(qb.calls, [])
            clean_marker = "mdg-hold-" + "c" * 32
            item["tags"] = clean_marker
            item["hash"] = "d" * 40
            server.book["jobs"][clean_marker] = {"category": "radarr", "upstream": qb.base}
            gateway.process_tick(server, qb, {})
            self.assertEqual(qb.calls, [("torrents/start", {"hashes": item["hash"]})])
            # The saved list decides, and a damaged list never approves anything.
            qb.calls.clear()
            item["tags"], qb.files = marker, [{"name": "fixture.mkv"}, {"name": "disc.iso"}]
            server.book["jobs"] = {marker: {"category": "radarr", "upstream": qb.base}}
            rules = Path(root) / "rules.json"
            rules.write_text("{")
            with self.assertRaises(ValueError):
                gateway.process_tick(server, qb, {})
            rules.write_text('{"blocked_extensions": ["iso"]}')
            gateway.process_tick(server, qb, {})
            self.assertEqual(qb.calls, [])
            self.assertEqual(server.log[0]["outcome"], "blocked-type")


if __name__ == "__main__":
    unittest.main()
