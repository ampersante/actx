import hashlib
import io
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from actx_lib import runner, tracking

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")

CONFIG = {
    "tee": {"enabled": False, "mode": "failures", "dir": "~/.local/share/actx/tee"},
    "truncate": {"max_lines": 500, "max_line_chars": 300},
}


class TrackingTests(unittest.TestCase):
    def setUp(self):
        tracking._ENABLED = True
        tracking._RETENTION_DAYS = 90
        os.environ.pop("ACTX_TRACKING", None)

    def tearDown(self):
        tracking._ENABLED = True
        tracking._RETENTION_DAYS = 90
        os.environ.pop("ACTX_TRACKING", None)

    def _db_path(self, home):
        return os.path.join(home, ".local", "share", "actx", "history.db")

    def test_schema_has_command_text_and_no_legacy_names(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            tracking.record(["git", "status"], "git", 100, 50, 0)
        conn = sqlite3.connect(self._db_path(home.name))
        columns = [row[1] for row in conn.execute("PRAGMA table_info(calls)")]
        conn.close()
        home.cleanup()
        self.assertIn("command_hash", columns)
        self.assertIn("command_text", columns)
        self.assertNotIn("command", columns)
        self.assertNotIn("full_command", columns)
        self.assertNotIn("args", columns)

    def test_record_stores_command_text(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            tracking.record(["git", "status"], "git", 10, 5, 0)
        conn = sqlite3.connect(self._db_path(home.name))
        row = conn.execute("SELECT command_text FROM calls").fetchone()
        conn.close()
        home.cleanup()
        self.assertEqual(row[0], "git status")

    def test_insert_without_command_text_uses_default(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            conn = tracking.connect()
            conn.execute(
                "INSERT INTO calls (command_hash, category, bytes_before, "
                "bytes_after, exit_code, timestamp, passthrough, strategy) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("h", "git", 1, 1, 0, 0, 0, ""),
            )
            conn.commit()
            conn.close()
        conn = sqlite3.connect(self._db_path(home.name))
        row = conn.execute("SELECT command_text FROM calls").fetchone()
        conn.close()
        home.cleanup()
        self.assertEqual(row[0], "")

    def test_command_hash_is_reproducible(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            tracking.record(["git", "status"], "git", 10, 5, 0)
            tracking.record(["git", "status"], "git", 10, 5, 0)
        conn = sqlite3.connect(self._db_path(home.name))
        rows = list(conn.execute("SELECT command_hash FROM calls"))
        conn.close()
        home.cleanup()
        expected = hashlib.sha1("git status".encode("utf-8")).hexdigest()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row[0] == expected for row in rows))

    def test_run_records_bytes_before_after_and_exit_code(self):
        home = tempfile.TemporaryDirectory()
        work = tempfile.TemporaryDirectory()
        env = os.environ.copy()
        env["HOME"] = home.name
        p = subprocess.run(
            [ACTX, "run", "python3", "-c", "print('hello')"],
            capture_output=True,
            text=True,
            cwd=work.name,
            env=env,
        )
        self.assertEqual(p.returncode, 0)
        conn = sqlite3.connect(self._db_path(home.name))
        rows = list(
            conn.execute(
                "SELECT category, bytes_before, bytes_after, exit_code FROM calls"
            )
        )
        conn.close()
        self.assertEqual(len(rows), 1)
        category, before, after, code = rows[0]
        self.assertEqual(category, "python3")
        self.assertEqual(before, 6)
        self.assertEqual(after, 6)
        self.assertEqual(code, 0)
        home.cleanup()
        work.cleanup()

    def test_storage_error_does_not_change_exit_code(self):
        with mock.patch("actx_lib.tracking.connect", side_effect=OSError("boom")):
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = runner.run(["python3", "-c", "print('hi')"], CONFIG)
        self.assertEqual(rc, 0)
        self.assertIn("hi", out.getvalue())

    def test_env_disable_skips_write(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name, ACTX_TRACKING="0"):
            tracking.record(["git", "status"], "git", 10, 5, 0, strategy="git.status")
        self.assertFalse(os.path.exists(self._db_path(home.name)))
        home.cleanup()

    def test_set_enabled_false_skips_write(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name), mock.patch.object(tracking, "_ENABLED", False):
            tracking.record(["git", "status"], "git", 10, 5, 0)
        self.assertFalse(os.path.exists(self._db_path(home.name)))
        home.cleanup()

    def test_configured_enabled_malformed_falls_back_to_true(self):
        self.assertTrue(tracking.configured_enabled({"tracking": False}))
        self.assertTrue(tracking.configured_enabled({"tracking": {}}))

    def test_strategy_is_stored(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            tracking.record(["git", "status"], "git", 10, 5, 0, strategy="git.status")
        conn = sqlite3.connect(self._db_path(home.name))
        row = conn.execute("SELECT strategy FROM calls").fetchone()
        conn.close()
        home.cleanup()
        self.assertEqual(row[0], "git.status")

    def test_retention_deletes_old_rows_keeps_new(self):
        home = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, HOME=home.name):
            conn = tracking.connect()
            conn.execute(
                "INSERT INTO calls (command_hash, category, bytes_before, "
                "bytes_after, exit_code, timestamp, passthrough, strategy) "
                "VALUES ('old', 'git', 10, 5, 0, ?, 0, 'git.status')",
                (int(time.time()) - 91 * 86400,),
            )
            conn.commit()
            conn.close()
            tracking.record(["git", "status"], "git", 10, 5, 0, strategy="git.status")
        conn = sqlite3.connect(self._db_path(home.name))
        rows = list(conn.execute("SELECT command_hash FROM calls"))
        conn.close()
        home.cleanup()
        expected = hashlib.sha1("git status".encode("utf-8")).hexdigest()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], expected)

    def test_zero_retention_keeps_old_and_text_limit_is_in_characters(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, HOME=home):
            tracking.set_retention_days(0)
            with mock.patch.object(time, "time", return_value=1):
                tracking.record(["tool", "я" * 4200], "tool", 1, 1, 0)
            tracking.record(["/local/tool", "private"], "/local/tool", 2, 2, 0, store_text=False)
            conn = tracking.connect()
            try:
                rows = conn.execute("SELECT category, command_text FROM calls ORDER BY timestamp").fetchall()
            finally:
                conn.close()
            self.assertEqual(rows, [("tool", "tool " + "я" * 4091), ("/local/tool", "")])


if __name__ == "__main__":
    unittest.main()
