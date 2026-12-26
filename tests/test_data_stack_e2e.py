"""Data-stack CLI checks with synthetic data and test-only executables."""

import csv
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTX = os.path.join(ROOT, "actx")

BASE_CONFIG = {
    "tee": {"enabled": False, "mode": "failures", "dir": "~/.local/share/actx/tee"},
    "truncate": {"max_lines": 500, "max_line_chars": 300},
}


def render_table(headers, rows):
    """Render a psql-style framed table from cell data."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    frame = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def render_row(cells):
        return "| " + " | ".join(
            cell.ljust(w) for cell, w in zip(cells, widths)
        ) + " |"

    out = [frame, render_row(headers), frame]
    for row in rows:
        out.append(render_row(row))
    out.append(frame)
    return "\n".join(out) + "\n"


# The TK-43 data-fidelity edge corpus (DoD addition): NULL/empty cells,
# values with commas and quotes, leading zeros and +-prefixes, unicode,
# a value that looks like a frame, duplicate rows, header==value.
EDGE_HEADERS = ["id", "label", "note"]
EDGE_ROWS = [
    ["1", "alice", "plain"],
    ["2", "", ""],                       # NULL / empty cells
    ["3", "last, first", 'say "hi"'],    # comma + quotes in values
    ["4", "007", "+79130000000"],        # leading zeros, +-prefix
    ["5", "日本語テキスト", "wide"],      # unicode / wide
    ["6", "+---+", "frame-like"],        # value that looks like a frame
    ["6", "+---+", "frame-like"],        # duplicate row: no dedup allowed
    ["id", "label", "note"],             # header == value
    ["8", "x,y", "z"],
    ["9", "x", "y,z"],
    ["10", "  padded ", "NULL"],
]

SECRET_HEADERS = ["id", "username", "password", "api_key"]
SECRET_ROWS = [
    ["1", "alice", "hunter2", "sk-live-abcdef"],
    ["2", "bob", " plaintext9 ", "12345"],
]


class _ShimTestCase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.bin = tempfile.TemporaryDirectory()
        self.enterContext(mock.patch.dict(os.environ, HOME=self.home.name))
        self.marker = os.path.join(self.bin.name, "shim-ran.marker")

    def tearDown(self):
        self.bin.cleanup()
        self.home.cleanup()

    def install_shim(self, name, output=None, script="", exit_code=0):
        path = os.path.join(self.bin.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/usr/bin/env python3\n")
            handle.write("import os, sys\n")
            handle.write(script)
            if output is not None:
                # sys.stdout.write (not print): the fixture text already
                # carries its exact trailing newline.
                handle.write("sys.stdout.write(%r)\n" % output)
            if exit_code:
                handle.write("sys.exit(%d)\n" % exit_code)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def run_actx(self, args, stdin_text=None, extra_config=None, timeout=30):
        env = os.environ.copy()
        env["HOME"] = self.home.name
        env["PATH"] = self.bin.name + os.pathsep + env.get("PATH", "")
        env["ACTX_MARKER"] = self.marker
        if extra_config is not None:
            config = json.loads(json.dumps(BASE_CONFIG))
            config.update(extra_config)
            path = os.path.join(
                self.home.name, ".config", "actx", "config.json"
            )
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(config, handle)
        return subprocess.run(
            [ACTX] + args,
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )

    def hook(self, command):
        p = self.run_actx(
            ["hook"],
            stdin_text=json.dumps(
                {"tool_name": "Bash", "tool_input": {"command": command}}
            ),
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)["hookSpecificOutput"]


EDGE_TABLE = render_table(EDGE_HEADERS, EDGE_ROWS)
SECRET_TABLE = render_table(SECRET_HEADERS, SECRET_ROWS)


class SqlCliShimE2ETests(_ShimTestCase):
    def test_unaligned_headers_mask_on_screen_and_in_copy(self):
        for head, args, sep, footer in (
            ("psql", ["-A", "-c", "SELECT * FROM t"], "|", "(1 row)\n"),
            ("psql", ["-qAF:", "-c", "SELECT * FROM t"], ":", ""),
            ("psql", ["--csv", "-P", "csv_fieldsep=:", "-c", "SELECT 1"], ":", ""),
            ("psql", ["--pset=format=unaligned", "-F", "\t", "-c", "SELECT 1"], "\t", ""),
            ("sqlite3", ["-header", "-list", ":memory:", "SELECT 1"], "|", ""),
            ("sqlite3", ["-header", "-tabs", ":memory:", "SELECT 1"], "\t", ""),
        ):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as tee:
                data = (f"label{sep}token_count{sep}password\n"
                        f"password{sep}007{sep}local-fixture\n{footer}")
                expected = data.replace("local-fixture", "***")
                self.install_shim(head, output=data)
                run = self.run_actx([head, *args], extra_config={
                    "tee": {"enabled": True, "mode": "always", "min_bytes": 0, "dir": tee},
                })
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout, expected)
                name, = os.listdir(tee)
                with open(os.path.join(tee, name), encoding="utf-8") as handle:
                    self.assertEqual(json.load(handle)["stdout"], expected)

    def test_default_sql_routes_preserve_original_framing_and_cells(self):
        cases = (
            ("psql", ["-c", "SELECT * FROM t"]),
            ("sqlite3", ["db.sqlite", "SELECT * FROM t"]),
            ("duckdb", ["-c", "SELECT * FROM t"]),
        )
        for head, args in cases:
            with self.subTest(head=head):
                self.install_shim(head, output=EDGE_TABLE)
                run = self.run_actx([head, *args])
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout, EDGE_TABLE)

    def test_empty_table_retains_output(self):
        empty = render_table(["id", "name"], [])
        self.install_shim("psql", output=empty)
        run = self.run_actx(["psql", "-c", "SELECT 1 WHERE false"])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, empty)

    def test_sql_screen_and_tee_use_the_same_mask_for_each_route(self):
        tee = os.path.join(self.home.name, "tee")
        self.install_shim("psql", output=SECRET_TABLE)
        self.install_shim("uv", script="os.execvp(sys.argv[2], sys.argv[2:])\n")
        expected = SECRET_TABLE
        for value in ("hunter2", "sk-live-abcdef", "plaintext9", "12345"):
            expected = expected.replace(value, "***".ljust(len(value)))
        for prefix in ([], ["run"], ["uv", "run"]):
            with self.subTest(prefix=prefix):
                run = self.run_actx(
                    [*prefix, "psql", "-c", "SELECT * FROM users"],
                    extra_config={"tee": {"enabled": True, "mode": "always", "dir": tee}},
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout, expected)
        names = os.listdir(tee)
        self.assertEqual(len(names), 3)
        for name in names:
            with open(os.path.join(tee, name), encoding="utf-8") as handle:
                record = json.load(handle)
            self.assertEqual(record["stdout"], expected)
            self.assertEqual(record["stderr"], "")

    @unittest.skipUnless(shutil.which("sqlite3"), "sqlite3 CLI unavailable")
    def test_real_sqlite_csv_with_header_and_leading_zero_metric(self):
        query = (
            "SELECT ' x,y ' AS note, '007' AS token_count, 'local-value' AS password "
            "UNION ALL SELECT '', '008', NULL"
        )
        run = self.run_actx(["sqlite3", "-header", "-csv", ":memory:", query])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(
            list(csv.reader(run.stdout.splitlines())),
            [["note", "token_count", "password"], [" x,y ", "007", "***"], ["", "008", ""]],
        )

    def test_unframed_output_is_raw_passthrough_at_command_level(self):
        # DoD (д): сомнение -> raw, tested at COMMAND level: psql default
        # border-1 output (no frames) passes through verbatim.
        text = " id | name\n----+-------\n  1 | alice\n(1 row)\n"
        self.install_shim("psql", output=text)
        p = self.run_actx(["psql", "-c", "SELECT 1"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, text)

    def test_exit_code_preserved(self):
        self.install_shim(
            "psql", output="boom\npsql: FATAL: role missing\n", exit_code=3
        )
        p = self.run_actx(["psql", "-c", "SELECT 1"])
        self.assertEqual(p.returncode, 3)
        self.assertIn("psql: FATAL", p.stdout)

    def test_bare_repl_refused_125_without_execution(self):
        self.install_shim(
            "psql",
            script=(
                "open(os.environ['ACTX_MARKER'], 'w').write('x')\n"
                "import time; time.sleep(30)\n"
            ),
        )
        start = time.monotonic()
        p = self.run_actx(["psql"], timeout=10)
        elapsed = time.monotonic() - start
        self.assertEqual(p.returncode, 125, p.stderr)
        self.assertLess(elapsed, 3.0)
        self.assertFalse(os.path.exists(self.marker))

    def test_failed_tee_keeps_the_complete_masked_output(self):
        blocker = os.path.join(self.home.name, "not-a-directory")
        with open(blocker, "w", encoding="utf-8") as handle:
            handle.write("block tee creation")
        rows = [[str(i), "value-%d" % i, "local-value"] for i in range(250)]
        table = render_table(["id", "name", "password"], rows)
        self.install_shim("psql", output=table)
        run = self.run_actx(
            ["run", "psql", "-c", "SELECT * FROM users"],
            extra_config={
                "tee": {"enabled": True, "mode": "always", "dir": os.path.join(blocker, "tee")},
                "truncate": {"max_lines": 2, "max_line_chars": 16},
            },
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, table.replace("local-value", "***        "))
        self.assertIn("tee write failed", run.stderr)


class BqShimE2ETests(_ShimTestCase):
    def test_json_ls_printed_whole(self):
        # TK-61 C2: every member, original bytes (was: "items omitted").
        payload = json.dumps([{"tableId": "t%02d" % i} for i in range(60)])
        self.install_shim("bq", output=payload)
        p = self.run_actx(["bq", "--format=json", "ls", "mydataset"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, payload)

    def test_query_dry_run_compacts_text(self):
        output = "Query successfully validated. Assuming the tables are not modified, running this query will process 123 bytes of data.\n"
        self.install_shim("bq", output=output)
        p = self.run_actx(["bq", "query", "--dry_run", "SELECT 1"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("123 bytes", p.stdout)


class TerraformShimE2ETests(_ShimTestCase):
    def test_plan_prints_bytes_unchanged(self):
        # TK-61 C3: `terraform plan` is the content class - its own bytes,
        # repeated lines included (was: RLE-compacted to "(x200)").
        plan = (
            "Terraform used the selected providers to generate the following execution plan.\n"
            + "  + resource \"aws_instance\" \"web\" {}\n" * 200
        )
        self.install_shim("terraform", output=plan)
        p = self.run_actx(["terraform", "plan"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, plan)

    def test_hook_apply_state_and_plan_out_ask(self):
        for command in (
            "terraform apply",
            "terraform destroy",
            "terraform state rm x",
            "terraform plan -out tfplan",
        ):
            with self.subTest(command=command):
                decision = self.hook(command)
                self.assertEqual(decision["permissionDecision"], "ask", command)
                self.assertIn("terraform", decision["permissionDecisionReason"])

    def test_hook_plan_allows_without_rewrite(self):
        decision = self.hook("terraform plan")
        # RO verb with no compaction gain pre-verified -> hook defers
        # (allow) or rewrites; both acceptable, never ask/deny.
        self.assertIn(decision["permissionDecision"], ("allow", None))


class RedisShimE2ETests(_ShimTestCase):
    def test_exists_rewrites_and_runs(self):
        self.install_shim(
            "redis-cli",
            script="open(os.environ['ACTX_MARKER'], 'w').write('x')\n",
            output="(integer) 1\n",
        )
        p = self.run_actx(["redis-cli", "EXISTS", "session:42"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("(integer) 1", p.stdout)
        self.assertTrue(os.path.exists(self.marker))

    def test_get_refused_125_without_execution(self):
        self.install_shim(
            "redis-cli",
            script="open(os.environ['ACTX_MARKER'], 'w').write('x')\n",
            output="super-secret-value\n",
        )
        p = self.run_actx(["redis-cli", "GET", "api:token"], timeout=10)
        self.assertEqual(p.returncode, 125, p.stderr)
        self.assertFalse(os.path.exists(self.marker))
        self.assertNotIn("super-secret-value", p.stdout + p.stderr)

    def test_monitor_refused_125(self):
        self.install_shim(
            "redis-cli",
            script=(
                "open(os.environ['ACTX_MARKER'], 'w').write('x')\n"
                "import time; time.sleep(30)\n"
            ),
        )
        start = time.monotonic()
        p = self.run_actx(["redis-cli", "MONITOR"], timeout=10)
        self.assertEqual(p.returncode, 125, p.stderr)
        self.assertLess(time.monotonic() - start, 3.0)
        self.assertFalse(os.path.exists(self.marker))

    def test_hook_flushall_asks(self):
        decision = self.hook("redis-cli FLUSHALL")
        self.assertEqual(decision["permissionDecision"], "ask")
        self.assertIn("redis-cli", decision["permissionDecisionReason"])


class DbtShimE2ETests(_ShimTestCase):
    OUTPUT = """\
20:34:56  Running with dbt=1.8.2
20:34:57  1 of 2 OK created sql table model main.stg_orders ...... [SELECT 87 in 0.08s]
20:34:58  2 of 2 ERROR creating sql view model main.stg_customers . [ERROR in 0.12s]
  Database Error in model stg_customers (models/staging/stg_customers.sql)
    relation "raw_customers" does not exist
20:35:01  Done. PASS=1 WARN=0 ERROR=1 SKIP=0 TOTAL=2
"""

    def test_run_preserves_report_totals_and_failure_location(self):
        self.install_shim("dbt", output=self.OUTPUT)
        p = self.run_actx(["dbt", "run"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, self.OUTPUT)

    def test_hook_deps_asks_t5(self):
        # The TK-51 matrix row is live now that the dbt head ships (E5).
        decision = self.hook("dbt deps")
        self.assertEqual(decision["permissionDecision"], "ask")
        self.assertIn("dbt deps", decision["permissionDecisionReason"])


class HookSqlDecisionTests(_ShimTestCase):
    def test_hook_dangerous_sql_asks(self):
        for command in (
            'psql -c "DROP TABLE users"',
            'sqlite3 db.sqlite "DELETE FROM t"',
            'duckdb -c "TRUNCATE t"',
        ):
            with self.subTest(command=command):
                decision = self.hook(command)
                self.assertEqual(decision["permissionDecision"], "ask")
                self.assertIn("SQL", decision["permissionDecisionReason"])

    def test_hook_ro_sql_rewrites(self):
        decision = self.hook('psql -c "SELECT count(*) FROM t;"')
        self.assertEqual(decision["permissionDecision"], "allow")
        self.assertEqual(
            decision["updatedInput"]["command"],
            'actx psql -c "SELECT count(*) FROM t;"',
        )
        decision = self.hook('sqlite3 db.sqlite "SELECT 1"')
        self.assertEqual(decision["permissionDecision"], "allow")
        self.assertIn("updatedInput", decision)


class DataCredentialT1RedTests(_ShimTestCase):
    """Red-gate 8: the data-credential files stay protected (TK-35)."""

    def test_pgpass_and_terraform_state_and_tfvars_deny(self):
        for command in (
            "cat ~/.pgpass",
            "cat terraform.tfstate",
            "cat prod.tfvars",
            "cat /Users/x/.pgpass",
        ):
            with self.subTest(command=command):
                decision = self.hook(command)
                self.assertEqual(decision["permissionDecision"], "deny")
                self.assertIn("T1_CREDENTIAL_ACCESS", decision["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
