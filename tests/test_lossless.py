import json
import os
import re
import subprocess
import tempfile
import unittest

from actx_lib import runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")


def expand_repeats(text):
    """Read the rendered log grammar independently of the encoder."""
    expanded = []
    for line in text.split("\n"):
        body = line.removesuffix("\r")
        cr = line[len(body):]
        marker = re.fullmatch(r"(.*)  \[×([2-9]|[1-9][0-9]+)\]", body, re.DOTALL)
        if marker:
            expanded.extend([marker[1] + cr] * int(marker[2]))
        else:
            expanded.append(body.removesuffix("  [actx literal]") + cr)
    return "\n".join(expanded)


class LosslessTransformTests(unittest.TestCase):
    def test_collapse_consecutive_identical(self):
        self.assertEqual(runner._collapse_lines("same\nsame\nsame\n"), "same  [×3]\n")

    def test_repeat_syntax_and_literal_escape_are_distinct(self):
        repeated = "progress writing fixture\n" * 4
        literal = "progress writing fixture  [×4]\n"
        escaped = "progress writing fixture  [×4]  [actx literal]\n"
        self.assertEqual(runner._collapse_lines(repeated), literal)
        self.assertEqual(runner._collapse_lines(literal), escaped)
        self.assertEqual(runner._collapse_lines(escaped), escaped.rstrip("\n") + "  [actx literal]\n")
        for raw in (repeated, literal, escaped, literal * 3, escaped * 3):
            with self.subTest(raw=raw):
                self.assertEqual(expand_repeats(runner._collapse_lines(raw)), raw)

    def test_collapse_round_trips_whole_stream(self):
        lines = (
            "long progress writing fixture\r\n" * 4
            + "\r\n\r\n"
            + "long progress writing fixture\r\n"
            + "\n\n"
            + "literal  [×12]\r\n"
            + "literal  [actx literal]\n"
            + "trailing non-ASCII é\ntrailing non-ASCII é"
        )
        shown = runner._collapse_lines(lines)
        self.assertEqual(expand_repeats(shown), lines)
        self.assertLess(len(shown.encode()), len(lines.encode()))

    def test_collapse_skips_repeats_without_utf8_byte_savings(self):
        for raw in ("ok\nok\n", "sixsix\nsixsix\n"):
            with self.subTest(raw=raw):
                self.assertEqual(runner._collapse_lines(raw), raw)
        # Same character count as the first case, but 8 bytes including LF.
        self.assertEqual(runner._collapse_lines("火🔥\n火🔥\n"), "火🔥  [×2]\n")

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
        # TK-61 C3: sort's content can contain the literal log grammar.
        path = os.path.join(self.work.name, "f.txt")
        repeated = "progress fixture\n"
        literal = "progress fixture  [×2]\n"
        escaped = "progress fixture  [actx literal]\n"
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(literal + repeated * 2 + escaped)
        env = {**os.environ, "HOME": self.home.name, "LC_ALL": "C"}
        p = subprocess.run(
            [ACTX, "sort", "f.txt"],
            capture_output=True,
            text=True,
            cwd=self.work.name,
            env=env,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, repeated * 2 + escaped + literal)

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
