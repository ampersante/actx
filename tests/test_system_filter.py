import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from actx_lib.filters import system_filter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")


class SystemFilterTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.work = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.home.cleanup()
        self.work.cleanup()

    def run_actx(self, *args, env=None):
        env = dict(os.environ if env is None else env)
        env["HOME"] = self.home.name
        return subprocess.run(
            [ACTX] + list(args),
            capture_output=True,
            text=True,
            cwd=self.work.name,
            env=env,
        )

    def run_raw(self, *args, env=None):
        return subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            cwd=self.work.name,
            env=env,
        )

    def _write(self, name, content):
        with open(os.path.join(self.work.name, name), "w", encoding="utf-8") as handle:
            handle.write(content)

    def test_ls_lists_directory_grouped(self):
        os.makedirs(os.path.join(self.work.name, "sub"))
        self._write("sub/b.txt", "b")
        self._write("sub/a.txt", "a")
        self._write("top.txt", "t")

        p = self.run_actx("ls")
        self.assertEqual(p.returncode, 0)
        self.assertIn("top.txt", p.stdout)
        self.assertIn("sub", p.stdout)

    def test_ls_single_file_prints_name(self):
        self._write("a.txt", "a")
        p = self.run_actx("ls", "a.txt")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "a.txt\n")

    def test_listing_keeps_literal_repeat_syntax_in_filenames(self):
        name = "progress  [×2]"
        self._write(name, "fixture")
        for argv, raw_argv in (
            (["ls", "-1"], ["ls", "-1"]),
            (["run", "ls", "-1"], ["ls", "-1"]),
            ([shutil.which("ls"), "-1"], ["ls", "-1"]),
            (["find", ".", "-type", "f"], ["find", ".", "-type", "f"]),
            (["run", "find", ".", "-type", "f"], ["find", ".", "-type", "f"]),
        ):
            with self.subTest(argv=argv):
                raw = self.run_raw(*raw_argv)
                result = self.run_actx(*argv)
                prefix = "./" if raw_argv[0] == "find" else ""
                self.assertEqual(raw.stdout, prefix + name + "\n")
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (raw.returncode, raw.stdout, raw.stderr))

    def test_literal_terminal_sequence_in_listing_is_data(self):
        name = "literal\x1b[31mred\x1b[0m"
        self._write(name, "fixture")
        for argv in ((shutil.which("ls"), "-1w" if sys.platform == "darwin" else "-1"),
                     ("find", ".", "-type", "f")):
            raw = self.run_raw(*argv)
            self.assertIn(name, raw.stdout)
            result = self.run_actx("run", *argv)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (raw.returncode, raw.stdout, raw.stderr))

    def test_ls_flags_passthrough(self):
        # Colour sequences are indistinguishable from bytes in real names.
        # The ".." row must not change when a concurrent test creates a temp dir.
        self.addCleanup(self.work.cleanup)
        self.work = tempfile.TemporaryDirectory(dir=self.work.name)
        self._write("a.txt", "a")
        forced = dict(os.environ, CLICOLOR="1", CLICOLOR_FORCE="1")
        for env in (None, forced):
            with self.subTest(forced=env is not None):
                raw = self.run_raw("ls", "-la", env=env)
                p = self.run_actx("ls", "-la", env=env)
                self.assertEqual(p.returncode, raw.returncode)
                self.assertEqual(p.stdout, raw.stdout)

    def test_find_ls_passthrough_verbatim(self):
        self._write("a.txt", "a")
        raw = self.run_raw("find", ".", "-ls")
        p = self.run_actx("find", ".", "-ls")
        self.assertEqual(p.returncode, raw.returncode)
        self.assertEqual(p.stdout, raw.stdout)

    def test_find_delete_passthrough_verbatim(self):
        self._write("a.txt", "a")
        raw = self.run_raw("find", ".", "-delete")
        self.assertEqual(raw.returncode, 0)
        self._write("a.txt", "a")
        p = self.run_actx("find", ".", "-delete")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")
        self.assertFalse(os.path.exists(os.path.join(self.work.name, "a.txt")))

    def test_find_groups_by_directory(self):
        os.makedirs(os.path.join(self.work.name, "sub"))
        for i in range(3):
            self._write("sub/f%02d-%s.txt" % (i, "a" * 70), "x")
        p = self.run_actx("find", ".", "-name", "*.txt")
        self.assertEqual(p.returncode, 0)
        self.assertIn("./sub (3):", p.stdout)
        self.assertIn("f00-", p.stdout)

    def test_large_ls_and_find_keep_all_entries_when_forced_tee_fails(self):
        blocker = os.path.join(self.home.name, "blocker")
        with open(blocker, "w", encoding="utf-8") as handle:
            handle.write("block tee creation")
        conf = os.path.join(self.home.name, ".config", "actx", "config.json")
        os.makedirs(os.path.dirname(conf))
        with open(conf, "w", encoding="utf-8") as handle:
            json.dump({"tee": {"enabled": False, "dir": os.path.join(blocker, "tee")}}, handle)
        for index in range(35):
            self._write("entry-%03d.txt" % index, "x")
        cases = ((["ls"], ["ls", "-1"]), (["find", "."], ["find", "."]))
        for argv, raw_argv in cases:
            with self.subTest(argv=argv):
                raw = self.run_raw(*raw_argv)
                run = self.run_actx(*argv)
                self.assertEqual(run.returncode, raw.returncode)
                self.assertEqual(run.stdout, raw.stdout)
                self.assertIn("tee write failed", run.stderr)

    def test_grep_quiet_passthrough_empty_stdout(self):
        self._write("f.txt", "match\n")
        p = self.run_actx("grep", "-q", "match", "f.txt")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")

    def test_grep_context_passthrough(self):
        self._write("f.txt", "match\n")
        raw = self.run_raw("grep", "-A5", "match", "f.txt")
        p = self.run_actx("grep", "-A5", "match", "f.txt")
        self.assertEqual(p.returncode, raw.returncode)
        self.assertEqual(p.stdout, raw.stdout)

    # TK-61 C3: grep is the content class - its own bytes and exit code
    # (was: "no matches" on rc 1 and "(no path): N matches" grouping).

    def test_grep_no_matches_prints_nothing(self):
        self._write("f.txt", "content\n")
        p = self.run_actx("grep", "zzz", "f.txt")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, "")

    def test_grep_single_file_prints_bytes_unchanged(self):
        self._write(
            "f.txt",
            "\n".join("match line %03d" % i for i in range(100)) + "\n",
        )
        raw = self.run_raw("grep", "match", "f.txt")
        p = self.run_actx("grep", "match", "f.txt")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, raw.stdout)


    def test_wc_counts_lines(self):
        self._write("f.txt", "a\nb\nc\n")
        raw = self.run_raw("wc", "-l", "f.txt")
        p = self.run_actx("wc", "-l", "f.txt")
        self.assertEqual(p.returncode, raw.returncode)
        self.assertEqual(p.stdout, raw.stdout)

    def test_wc_missing_file_preserves_exit(self):
        p = self.run_actx("wc", "-l", "missing.txt")
        self.assertEqual(p.returncode, 1)

class SystemFilterMissingBinaryTests(unittest.TestCase):
    def test_ls_missing_binary_is_127_with_single_newline(self):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch(
            "actx_lib.runner._load_config", return_value={}
        ), mock.patch(
            "actx_lib.runner._spawn",
            side_effect=FileNotFoundError(2, "No such file"),
        ):
            with redirect_stdout(out), redirect_stderr(err):
                rc = system_filter.run_ls([], {})
        self.assertEqual(rc, 127)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "ls: command not found\n")


if __name__ == "__main__":
    unittest.main()
