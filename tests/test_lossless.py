import json
import os
import subprocess
import tempfile
import unittest

from actx_lib import runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")


class LosslessTransformTests(unittest.TestCase):
    def test_collapse_consecutive_identical(self):
        self.assertEqual(runner._collapse_lines("a\na\na\n"), "a  [×3]\n")

    def test_collapse_preserves_non_consecutive(self):
        self.assertEqual(runner._collapse_lines("a\nb\na\n"), "a\nb\na\n")

    def test_collapse_skips_empty_lines(self):
        self.assertEqual(runner._collapse_lines("a\n\n\na\n"), "a\n\n\na\n")

    def test_strip_ansi(self):
        self.assertEqual(runner._strip_ansi("\x1b[31mred\x1b[0m"), "red")

class LosslessCliTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.work = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.home.cleanup()
        self.work.cleanup()

    def test_sort_keeps_repeats(self):
        # TK-61 C3: sort is the content class - its own bytes, repeats
        # included (was: run_lossless collapse "a  [×2]"). The collapse
        # itself is pinned in LosslessTransformTests.
        path = os.path.join(self.work.name, "f.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("b\na\na\n")
        env = {**os.environ, "HOME": self.home.name}
        p = subprocess.run(
            [ACTX, "sort", "f.txt"],
            capture_output=True,
            text=True,
            cwd=self.work.name,
            env=env,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, "a\na\nb\n")

    def test_cap_boundary_keeps_every_line_inline_with_optional_recovery(self):
        home = self.home.name
        work = self.work.name
        config = os.path.join(home, ".config", "actx", "config.json")
        tee = os.path.join(home, "tee")
        os.makedirs(os.path.dirname(config))
        with open(config, "w", encoding="utf-8") as handle:
            json.dump({
                "tee": {"enabled": False, "dir": tee},
                "truncate": {"max_lines": 4},
            }, handle)
        env = {**os.environ, "HOME": home, "PATH": work + os.pathsep + os.environ["PATH"]}
        tree = os.path.join(work, "tree")
        for count in (4, 10):
            with self.subTest(count=count):
                raw = "".join("entry %d\n" % i for i in range(count))
                with open(tree, "w", encoding="utf-8") as handle:
                    handle.write("#!/usr/bin/env python3\nimport sys\nsys.stdout.write(%r)\n" % raw)
                os.chmod(tree, 0o700)
                result = subprocess.run(
                    [ACTX, "tree", "-L", "2"], capture_output=True, text=True,
                    cwd=work, env=env,
                )
                self.assertEqual((result.returncode, result.stdout), (0, raw))
                if count == 4:
                    self.assertEqual(result.stderr, "")
                    self.assertFalse(os.path.exists(tee))
                else:
                    name, = os.listdir(tee)
                    path = os.path.join(tee, name)
                    self.assertEqual(result.stderr, "[full output: %s]\n" % path)
                    with open(path, encoding="utf-8") as handle:
                        self.assertEqual(json.load(handle)["stdout"], raw)


if __name__ == "__main__":
    unittest.main()
