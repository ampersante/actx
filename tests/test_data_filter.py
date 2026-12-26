"""TK-43: data_filter unit tests (in-process; mocked runner.execute)."""

import io
import subprocess
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from unittest import mock

from actx_lib.filters import data_filter

CONFIG = {
    "tee": {"enabled": False, "mode": "failures", "dir": "~/.local/share/actx/tee"},
    "truncate": {"max_lines": 500, "max_line_chars": 300},
}

SECRET_TABLE = """\
+----+----------+-----------+
| id | password | note      |
+----+----------+-----------+
|  1 | hunter2  | keep this |
|  2 | x        | plain     |
+----+----------+-----------+
"""

NO_SECRET_TABLE = """\
+----+-------+
| id | name  |
+----+-------+
|  1 | alice |
+----+-------+
"""


def _run(run_fn, args, result, passthrough=None):
    """Run a data_filter entry with runner.execute mocked to `result` (and
    optionally run_passthrough mocked to a sentinel code)."""
    out = io.StringIO()
    err = io.StringIO()
    with ExitStack() as stack:
        stack.enter_context(
            mock.patch("actx_lib.runner.execute", return_value=result)
        )
        if passthrough is not None:
            stack.enter_context(
                mock.patch(
                    "actx_lib.runner.run_passthrough", return_value=passthrough
                )
            )
        with redirect_stdout(out), redirect_stderr(err):
            rc = run_fn(args, CONFIG)
    return rc, out.getvalue(), err.getvalue()


class SqlColumnMaskTests(unittest.TestCase):
    def test_inline_key_does_not_consume_adjacent_fixed_width_columns(self):
        for table in (
            "+--------------+-----+\n| note         | id  |\n+--------------+-----+\n"
            "| password: x1 | 007 |\n+--------------+-----+\n",
            " note         | id\n--------------+-----\n password: x1 | 007\n(1 row)\n",
            "┌──────────────┬─────┐\n│ note         │ id  │\n├──────────────┼─────┤\n"
            "│ password: x1 │ 007 │\n└──────────────┴─────┘\n",
        ):
            with self.subTest(table=table):
                masked = data_filter.mask_sql_columns(table, ["psql", "-c", "SELECT 1"])
                self.assertNotIn("x1", masked)
                self.assertIn("007", masked)
                self.assertEqual(len(masked), len(table))

    def test_fixed_width_inline_value_keeps_other_facts_in_the_same_cell(self):
        cmd = ["psql", "-c", "SELECT 1"]
        for note, expected in (("trace_id=123 secret=fixture", "trace_id=123 secret=***"),
                               ("password:", "password:"), ("password: fixture", "password: ***"),
                               ("secret=x keep=007", "secret=* keep=007")):
            with self.subTest(note=note):
                border = "+" + "-" * 30 + "+-----+\n"
                table = border + f"|{'note':30}| id  |\n" + border
                raw = table + f"|{note:30}| 007 |\n" + border
                self.assertEqual(data_filter.mask_sql_columns(raw, cmd),
                                 table + f"|{expected:30}| 007 |\n" + border)

    def test_distinct_records_are_not_one_json_assignment(self):
        cmd = ["psql", "-c", "SELECT note FROM t"]
        for rows in ([' "password"', ' : "public"'],
                     [' "password"', ' : {', ' "n": "public"', ' }']):
            table = " note\n--------------\n" + "\n".join(rows) + f"\n({len(rows)} rows)\n"
            self.assertEqual(data_filter.mask_sql_columns(table, cmd), table)
        with self.assertRaises(ValueError):
            data_filter.mask_sql_columns(table.replace("(4 rows)", "(1 row)"), cmd)

    def test_multiline_token_still_protected_across_counted_records(self):
        from actx_lib import redaction

        fixture = next(row[3] for row in redaction._FORMAT_ROWS if row[0] == "pem-private-key")
        table = " note\n-------------------------------------\n" + fixture + "\n(3 rows)\n"
        with self.assertRaises(ValueError):
            data_filter.mask_sql_columns(table, ["psql", "-c", "SELECT note FROM t"])

    def test_fixed_width_secrets_mask_with_the_original_structure(self):
        expected = SECRET_TABLE.replace("hunter2", "***    ").replace("| x ", "| * ")
        self.assertEqual(data_filter.mask_sql_columns(SECRET_TABLE), expected)
        self.assertEqual(data_filter.mask_sql_columns(NO_SECRET_TABLE), NO_SECRET_TABLE)

    def test_redact_outside_tables_and_preserve_inline_context(self):
        cmd = ["psql", "-c", "SELECT 1"]
        outside = "trace=123 password=fixture\n"
        text = outside + NO_SECRET_TABLE + outside + NO_SECRET_TABLE + outside
        masked = data_filter.mask_sql_columns(text, cmd)
        self.assertNotIn("fixture", masked)
        self.assertEqual(masked.count("trace=123"), 3)
        self.assertEqual(masked.count(NO_SECRET_TABLE), 2)
        cmd = ["psql", "-A", "-F", "‹", "-c", "SELECT 1"]
        masked = data_filter.mask_sql_columns("note‹id\ntrace=123 password=fixture‹007\n", cmd)
        self.assertNotIn("fixture", masked)
        self.assertIn("trace=123", masked)
        self.assertEqual(masked.splitlines()[1].split("‹")[1:], ["007"])

    def test_csv_mask_keeps_record_boundaries_quoting_null_and_measurements(self):
        raw = (
            'token_count,"password",note\r\n'
            '007,"x,y"," padded "\r\n'
            '000,"one\ntwo","x,""y"""\r\n'
            '001,,NULL\r\n'
            '002,"",""\r\n'
            '003,last,tail'
        )
        expected = raw.replace('"x,y"', '"***"').replace('"one\ntwo"', '"***"')
        expected = expected.replace("003,last", "003,***")
        cmd = ["psql", "--csv", "-c", "SELECT * FROM users"]
        self.assertEqual(data_filter.mask_sql_columns(raw, cmd), expected)

    def test_csv_modes_with_header_and_wrappers(self):
        cases = (
            ["psql", "-P", "format=csv", "-c", "SELECT * FROM users"],
            ["/usr/bin/psql", "--pset=format=csv", "-c", "SELECT * FROM users"],
            ["uv", "run", "sqlite3", "-csv", "-header", ":memory:", "SELECT 1"],
            ["duckdb", "-header", "--csv", ":memory:", "SELECT 1"],
        )
        raw = "password,id\nxsecret,007\n"
        for cmd in cases:
            with self.subTest(cmd=cmd):
                self.assertTrue(data_filter.is_sql(cmd))
                self.assertEqual(
                    data_filter.mask_sql_columns(raw, cmd), "password,id\n***,007\n"
                )

    def test_csv_headerless_data_is_preserved(self):
        raw = "password,id\nvisible,007\n"
        for cmd in (
            ["psql", "--csv", "-tq", "-c", "SELECT * FROM users"],
            ["sqlite3", "-csv", "-noheader", ":memory:", "SELECT 1"],
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(data_filter.mask_sql_columns(raw, cmd), raw)

    def test_csv_custom_delimiter_and_unaligned_ambiguity(self):
        raw = 'password;token_count\r\n"local;value";007\r\n'
        for cmd in (["psql", "--csv", "-Pcsv_fieldsep=;", "-c", "SELECT 1"],
                    ["sqlite3", "-header", "-csv", "-separator", ";", ":memory:", "SELECT 1"]):
            self.assertEqual(data_filter.mask_sql_columns(raw, cmd), raw.replace("local;value", "***"))
        with self.assertRaises(ValueError):
            data_filter.mask_sql_columns("password|id\none|two|007\n", ["psql", "-A", "-c", "SELECT 1"])

    def test_value_in_one_cell_cannot_mask_its_neighbor(self):
        for mode in (["-A", "-F", ":"], ["--csv", "-Pcsv_fieldsep=:"]):
            cmd = ["psql", *mode, "-c", "SELECT 1"]
            for extra, value in (("", ""), (":password", ":local-fixture")):
                raw = f"label:token_count{extra}\npassword:007{value}\n"
                self.assertEqual(data_filter.mask_sql_columns(raw, cmd),
                                 raw.replace("local-fixture", "***"))

    def test_unquoted_masks_never_add_fields_or_records(self):
        for sep, record in (("*", "\n"), ("|", "*"), ("**", "##"), ("|", ":::"),
                            ("#", "*"), ("|", "\0"), ("\0", "\n"), ("‹", "\n")):
            with self.subTest(sep=sep, record=record):
                cmd = ["psql", "-A", "-F", sep, "-R", record, "-c", "SELECT 1"]
                raw = (f"password{sep}token_count{sep}note{record}"
                       f"fixture{sep}007{sep}password=hidden{record}")
                masked = data_filter.mask_sql_columns(raw, cmd)
                self.assertNotIn("fixture", masked)
                self.assertNotIn("hidden", masked)
                header, row, end = masked.split(record)
                self.assertEqual(header, raw.split(record)[0])
                self.assertEqual(end, "")
                first, number, last = row.split(sep)
                self.assertEqual(number, "007")
                self.assertTrue(first and last)

    def test_malformed_or_ambiguous_sensitive_csv_is_withheld(self):
        for raw, cmd in (
            ('password,id\n"unterminated,007\n', ["psql", "--csv", "-c", "SELECT 1"]),
            (
                "name,id\nalice,7\npassword,name\nraw_value,bob\n",
                ["psql", "--csv", "-c", "SELECT 1", "-c", "SELECT 2"],
            ),
        ):
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                data_filter.mask_sql_columns(raw, cmd)


class RunSqlCliTests(unittest.TestCase):
    def run_sql(self, run, args, rc, stdout, stderr):
        result = subprocess.CompletedProcess(args, rc, stdout, stderr)
        with mock.patch("actx_lib.runner._capture", return_value=result):
            return _run(run, args[1:], result)

    def test_named_formats_preserve_unsummarized_output(self):
        for head, run, args in (
            ("psql", data_filter.run_psql, ["-c", "SELECT 1"]),
            ("sqlite3", data_filter.run_sqlite3, ["db.sqlite", "SELECT 1"]),
            ("duckdb", data_filter.run_duckdb, ["-c", "SELECT 1"]),
        ):
            with self.subTest(head=head):
                output = self.run_sql(run, [head, *args], 2, NO_SECRET_TABLE, "note\n")
                self.assertEqual(output, (2, NO_SECRET_TABLE, "note\n"))

    def test_unexpected_mask_error_never_reveals_raw_sql_values(self):
        cmd = ["psql", "-c", "SELECT * FROM users"]
        with mock.patch.object(
            data_filter.ascii_table_filter, "mask_tables", side_effect=RuntimeError
        ):
            rc, stdout, stderr = self.run_sql(data_filter.run_psql, cmd, 2, SECRET_TABLE, "")
        self.assertEqual(rc, 2)
        self.assertEqual(stdout, "")
        self.assertIn("masking failed", stderr)


class RunTerraformTests(unittest.TestCase):
    PLAN = (
        "Terraform will perform the following actions:\n"
        + "  + resource \"aws_instance\" \"web\" {}\n" * 80
    )

    def test_plan_show_graph_output_are_not_filter_verbs(self):
        # TK-61 C3: plan/show/graph/output are the content class
        # (runner.run_content, bytes 1:1); cli.main never routes them here
        # and reached directly they pass through raw (was: RLE dedup).
        result = subprocess.CompletedProcess(
            ["terraform", "plan"], 0, self.PLAN, ""
        )
        for verb in ("plan", "show", "graph", "output"):
            with self.subTest(verb=verb):
                rc, out, _ = _run(
                    data_filter.run_terraform, [verb], result, passthrough=7
                )
                self.assertEqual(rc, 7)
                self.assertEqual(out, "")

    def test_apply_is_passthrough(self):
        result = subprocess.CompletedProcess(["terraform", "apply"], 0, "x", "")
        rc, _, _ = _run(
            data_filter.run_terraform, ["apply"], result, passthrough=7
        )
        self.assertEqual(rc, 7)

    def test_validate_version_compact(self):
        result = subprocess.CompletedProcess(["terraform", "validate"], 0, "a\na\n", "")
        for verb in ("validate", "version"):
            with self.subTest(verb=verb):
                rc, out, _ = _run(
                    data_filter.run_terraform, [verb], result
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out, "a (x2)\n")


# TK-61 C3: RunRedisTests removed with data_filter.run_redis - redis-cli is
# wholly the content class (runner.run_content); its dispatch is pinned in
# tests/test_output_fidelity.py.


DBT_RUN_OUTPUT = """\
20:34:56  Running with dbt=1.8.2
20:34:57  1 of 2 OK created sql table model main.stg_orders ...... [SELECT 87 in 0.08s]
20:34:58  2 of 2 ERROR creating sql view model main.stg_customers . [ERROR in 0.12s]
  Database Error in model stg_customers (models/stg_customers.sql)
    relation "raw_customers" does not exist
20:35:01  Done. PASS=1 WARN=0 ERROR=1 SKIP=0 TOTAL=2
"""


class RunDbtTests(unittest.TestCase):
    def test_run_preserves_confirmed_totals_and_diagnostics(self):
        result = subprocess.CompletedProcess(
            ["dbt", "run"], 1, DBT_RUN_OUTPUT, ""
        )
        rc, out, _ = _run(data_filter.run_dbt, ["run"], result)
        self.assertEqual(rc, 1)
        self.assertEqual(out, DBT_RUN_OUTPUT)

    def test_test_and_build_use_profile(self):
        result = subprocess.CompletedProcess(["dbt", "test"], 1, DBT_RUN_OUTPUT, "")
        for verb in ("test", "build"):
            with self.subTest(verb=verb):
                rc, out, _ = _run(data_filter.run_dbt, [verb], result)
                self.assertEqual(rc, 1)
                self.assertEqual(out, DBT_RUN_OUTPUT)

    def test_other_verb_is_passthrough(self):
        result = subprocess.CompletedProcess(["dbt", "compile"], 0, "x", "")
        rc, _, _ = _run(data_filter.run_dbt, ["compile"], result, passthrough=3)
        self.assertEqual(rc, 3)


if __name__ == "__main__":
    unittest.main()
