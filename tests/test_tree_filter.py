import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")


class TreeFilterTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.work = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.home.cleanup()
        self.work.cleanup()

    def run_actx(self, *args):
        env = os.environ.copy()
        env["HOME"] = self.home.name
        return subprocess.run(
            [ACTX] + list(args),
            capture_output=True,
            text=True,
            cwd=self.work.name,
            env=env,
        )

    def _write(self, relpath, content=""):
        path = os.path.join(self.work.name, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def _write_config(self, config):
        path = os.path.join(self.home.name, ".config", "actx", "config.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)

    def test_default_ignores_applied(self):
        self._write("node_modules/pkg/file.js", "x")
        self._write("target/debug/out.bin", "x")
        self._write("yarn.lock", "x")
        self._write("src/main.py", "x")
        self._write("src/utils.py", "x")
        self._write("src/lib/a.py", "x")
        self._write("tests/test_a.py", "x")
        p = self.run_actx("tree")
        self.assertEqual(p.returncode, 0)
        self.assertNotIn("node_modules", p.stdout)
        self.assertNotIn("target", p.stdout)
        self.assertNotIn("yarn.lock", p.stdout)
        self.assertIn("src", p.stdout)
        self.assertIn("main.py", p.stdout)
        self.assertIn("lib", p.stdout)

    def test_custom_ignore_config_respected(self):
        self._write("vendor/pkg/file.js", "x")
        self._write("keep.txt", "x")
        self._write_config({"ignore_dirs": ["vendor"], "ignore_files": ["*.tmp"]})
        self._write("drop.tmp", "x")
        p = self.run_actx("tree")
        self.assertEqual(p.returncode, 0)
        self.assertNotIn("vendor", p.stdout)
        self.assertNotIn("drop.tmp", p.stdout)
        self.assertIn("keep.txt", p.stdout)

    def test_large_tree_keeps_every_entry_and_tees_full_walk(self):
        for index in range(205):
            self._write("many/file_%03d.txt" % index, "x")
        tee_dir = os.path.join(self.home.name, "tee")
        self._write_config({"tee": {"enabled": False, "dir": tee_dir}})
        p = self.run_actx("tree")
        self.assertEqual(p.returncode, 0)
        expected = [". (0)", "  many (205)"] + [
            "    file_%03d.txt" % index for index in range(205)
        ]
        self.assertEqual(p.stdout.splitlines(), expected)
        [name] = os.listdir(tee_dir)
        with open(os.path.join(tee_dir, name), encoding="utf-8") as handle:
            record = json.load(handle)
        self.assertEqual(record["stdout"], p.stdout)

    def test_machine_listing_survives_real_tee_write_failure(self):
        work = self.work.name
        shim = self._write(
            "tree",
            "#!/usr/bin/env python3\nimport sys\n"
            "assert sys.argv[1:] == ['-J']\n"
            "sys.stdout.write('[\\n  1,\\n  2,\\n  3,\\n  4,\\n  5\\n]\\n')\n",
        )
        os.chmod(shim, 0o700)
        blocker = self._write("blocked.log", "not a directory")
        self._write_config({
            "tee": {"enabled": True, "mode": "always", "dir": os.path.join(blocker, "tee")},
            "truncate": {"max_lines": 2, "max_line_chars": 8},
        })
        env = dict(os.environ, HOME=self.home.name)
        env["PATH"] = work + os.pathsep + env["PATH"]
        run = subprocess.run(
            [ACTX, "tree", "-J"], cwd=work, env=env, capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, "[\n  1,\n  2,\n  3,\n  4,\n  5\n]\n")
        self.assertIn("tee write failed", run.stderr)

    def test_malformed_ignore_files_do_not_crash(self):
        self._write("keep.txt", "x")
        self._write_config({"ignore_files": ["*.tmp", 3]})
        p = self.run_actx("tree")
        self.assertEqual(p.returncode, 0)
        self.assertIn("keep.txt", p.stdout)

    def test_missing_path_returns_nonzero(self):
        p = self.run_actx("tree", "does-not-exist")
        self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
