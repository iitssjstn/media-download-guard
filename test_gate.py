import tempfile
import unittest
from collections import deque
from pathlib import Path
from threading import Lock
from types import SimpleNamespace
from unittest.mock import patch

import gateway
from gate import decision, search_spec, stage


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


if __name__ == "__main__":
    unittest.main()
