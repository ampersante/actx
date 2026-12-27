import json
import os
import tempfile
import unittest
from unittest.mock import patch

from actx_lib import config


class ConfigTests(unittest.TestCase):
    def setUp(self):
        # HOME hygiene (S/R1): these tests point HOME at a temp dir; save the
        # original and restore it afterwards so later tests in the same
        # process see the real environment (previously HOME was deleted).
        self._orig_home = os.environ.get("HOME")

    def tearDown(self):
        if self._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._orig_home

    def test_created_with_defaults_on_first_run(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HOME"] = home
            loaded = config.load()
            self.assertEqual(loaded["tee"]["enabled"], True)
            self.assertEqual(loaded["tee"]["mode"], "failures")
            self.assertEqual(loaded["truncate"]["max_lines"], 500)
            self.assertEqual(loaded["truncate"]["max_line_chars"], 300)
            self.assertEqual(loaded["bypass_commands"], [])
            self.assertEqual(loaded["tracking"]["enabled"], True)
            self.assertEqual(loaded["tracking"]["history_days"], 90)
            path = os.path.join(home, ".config", "actx", "config.json")
            self.assertTrue(os.path.exists(path))
            with open(path, encoding="utf-8") as handle:
                on_disk = json.load(handle)
            self.assertEqual(on_disk, loaded)

    def test_unknown_top_level_key_survives_load_save(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HOME"] = home
            path = os.path.join(home, ".config", "actx", "config.json")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"extra": 1, "tee": {"enabled": False}}, handle)
            loaded = config.load()
            config.save(loaded)
            reloaded = config.load()
            self.assertEqual(reloaded["extra"], 1)
            self.assertEqual(reloaded["tee"]["enabled"], False)

    def test_github_collaboration_absent_is_a_read_only_default(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HOME"] = home
            path = config._config_path()
            self.assertEqual(config.github_collaboration_mode(), "autonomous")
            self.assertFalse(os.path.exists(os.path.dirname(path)))
            config.save({"personal_setting": 7})
            self.assertEqual(config.github_collaboration_mode(), "autonomous")
            self.assertEqual(config.load()["personal_setting"], 7)

    def test_github_collaboration_modes_and_invalid_values(self):
        for value, outcome in (("autonomous", "autonomous"), ("disabled", "disabled"), ("ask", "ask"),
                               ("autonmous", "invalid"), (None, "invalid"), ([], "invalid"), (True, "invalid")):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as home:
                os.environ["HOME"] = home
                config.save({"github_collaboration": value})
                self.assertEqual(config.github_collaboration_mode(), outcome)
                self.assertEqual(config.load()["github_collaboration"], value)

    def test_misspelled_collaboration_key_does_not_restore_auto_mode(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HOME"] = home
            for mode in ("autonomous", "ask", "disabled"):
                config.save({"github_collaboration": mode, "github_refresh_seconds": 30,
                             "project_collaboration": True})
                self.assertEqual(config.github_collaboration_mode(), mode)
            for key in ("github_collaboraton", "githbu_collaboration", "GITHUB-COLLABORATION",
                        "github_collaboration ", "github_collaboration_mode", "githab_collaboration",
                        "github_collaboratiion", "github_collaboratio", "github_collaboratioN"):
                with self.subTest(key=key):
                    config.save({key: "disabled"})
                    self.assertEqual(config.github_collaboration_mode(), "invalid")
                    config.save({key: "ask", "github_collaboration": "autonomous"})
                    self.assertEqual(config.github_collaboration_mode(), "invalid")

    def test_github_collaboration_rejects_malformed_unreadable_and_ambiguous_config(self):
        with tempfile.TemporaryDirectory() as home:
            os.environ["HOME"] = home
            path = config._config_path()
            os.makedirs(os.path.dirname(path))
            for malformed in ('{', '[]', '{"github_collaboration":"disabled","github_collaboration":"autonomous"}'):
                with self.subTest(value=malformed):
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(malformed)
                    self.assertEqual(config.github_collaboration_mode(), "invalid")
            with patch("actx_lib.config.open", side_effect=PermissionError):
                self.assertEqual(config.github_collaboration_mode(), "invalid")
            os.unlink(path)
            os.symlink(os.path.join(home, "missing"), path)
            self.assertEqual(config.github_collaboration_mode(), "invalid")
            os.unlink(path)
            os.mkfifo(path)
            self.assertEqual(config.github_collaboration_mode(), "invalid")
            os.unlink(path)
            os.rmdir(os.path.dirname(path))
            os.symlink(os.path.join(home, "missing"), os.path.dirname(path))
            self.assertEqual(config.github_collaboration_mode(), "invalid")


if __name__ == "__main__":
    unittest.main()
