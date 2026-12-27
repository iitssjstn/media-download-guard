import contextlib
import io
import unittest

from guard import scan, verdict


class GuardTests(unittest.TestCase):
    def test_strict_mixed_release(self):
        for name in ("setup.EXE", "subfolder/install.exe", "film.mkv.exe ",
                     "film.exe.mkv", "film.ｅｘｅ", "sub\\launch.exe"):
            self.assertEqual(verdict([{"name": "film.mkv"}, {"name": name}]), "would-reject-exe")

    def test_clean_and_missing_metadata(self):
        self.assertEqual(verdict([{"name": "Film.Execution.mkv"}]), "no-exe-in-file-list")
        for value in (None, [], [{}], [{"name": " "}]):
            self.assertEqual(verdict(value), "awaiting-metadata")

    def test_scope_and_log_once(self):
        class Fake:
            calls = []
            def get(self, route, query=None):
                self.calls.append(route)
                if route == "torrents/info":
                    return [{"category": c, "hash": h * 40, "added_on": a}
                            for c, h, a in [("radarr", "a", 9), ("radarr", "b", 10),
                                             ("other", "c", 10)]]
                self.assert_query(query)
                return [{"name": "test.exe"}]
            def assert_query(self, query):
                assert query == {"hash": "b" * 40}

        client, seen, output = Fake(), {}, io.StringIO()
        with contextlib.redirect_stdout(output):
            scan(client, {"radarr"}, seen, 10)
            scan(client, {"radarr"}, seen, 10)
        self.assertEqual(client.calls, ["torrents/info", "torrents/files", "torrents/info"])
        self.assertEqual(output.getvalue().count("would-reject-exe"), 1)
        self.assertNotIn("test.exe", output.getvalue())


if __name__ == "__main__":
    unittest.main()
