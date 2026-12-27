"""TK-43: security gate _check_sql (T6_HIGH_RISK_SQL) matrix + latency."""

import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from actx_lib import security_gate


def evaluate(command):
    return security_gate.evaluate_security(command)


class SqlInspectionPolicyTests(unittest.TestCase):
    @staticmethod
    def policy(command):
        from actx_lib import hook

        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        return hook.process(payload, "codex")

    def test_inspect_only_the_requested_database_without_creation(self):
        for meta in (".schema", ".schema items", ".tables", ".indexes items", "PRAGMA table_info(items)"):
            with self.subTest(meta=meta):
                cmd = f"sqlite3 -readonly demo.db '{meta}'"
                self.assertEqual(evaluate(cmd).decision, "ask")
                self.assertIsNone(self.policy(cmd))
        original = self.policy("sqlite3 demo.db .schema")["hookSpecificOutput"]
        self.assertEqual(original["permissionDecision"], "deny")
        self.assertIn("sqlite3 -readonly demo.db .schema", original["permissionDecisionReason"])
        info = self.policy("sqlite3 demo.db 'PRAGMA table_info(items)'")["hookSpecificOutput"]
        self.assertIn("sqlite3 -readonly demo.db 'PRAGMA table_info(items)'", info["permissionDecisionReason"])

    def test_header_options_preserve_readonly_inspection(self):
        for command in (
            "sqlite3 -readonly -header fixture.db 'PRAGMA table_info(records)'",
            "sqlite3 --header --readonly fixture.db '.schema records'",
            "sqlite3 --header fixture.db -noheader -readonly '.tables'",
            "sqlite3 fixture.db '.indexes records' -readonly --noheader",
            "sqlite3 -readonly -header -- fixture.db 'PRAGMA table_info(records);'",
        ):
            with self.subTest(command=command):
                decision = evaluate(command)
                self.assertEqual(decision.decision, "ask")
                self.assertEqual(decision.category, "T6_HIGH_RISK_SQL")
                self.assertEqual({(item.facts.family, item.facts.effect) for item in decision.confirmations},
                                 {("F24", "inspect")})
                self.assertIsNone(self.policy(command))

        command = "sqlite3 -header fixture.db 'PRAGMA table_info(records)'"
        output = self.policy(command)["hookSpecificOutput"]
        self.assertEqual(output["permissionDecision"], "deny")
        self.assertIn("sqlite3 -readonly -header fixture.db 'PRAGMA table_info(records)'",
                      output["permissionDecisionReason"])

    def test_header_cannot_discharge_an_unverified_sqlite_operation(self):
        for command in (
            "sqlite3 -readonly --header=on fixture.db '.schema'",
            "sqlite3 -readonly -HEADER fixture.db '.schema'",
            "sqlite3 -readonly -head fixture.db '.schema'",
            "sqlite3 -readonly -hv fixture.db '.schema'",
            "sqlite3 -readonly -- fixture.db -header '.schema'",
            "sqlite3 -separator -readonly -header fixture.db '.schema'",
            "sqlite3 -readonly -header fixture.db 'PRAGMA user_version=1'",
            "sqlite3 -readonly -header fixture.db 'PRAGMA table_info(records); SELECT 1'",
            "sqlite3 -readonly -header fixture.db -cmd '.read startup.sql' '.schema'",
            "env sqlite3 -readonly -header fixture.db '.schema'",
            "sqlite3 -readonly -header fixture.db '.schema' > listing.txt",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.policy(command)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_effects_are_not_inferred_from_reason_text(self):
        for command, family in (
            ("pg_restore backup", "F22"), ("psql -f script.sql", "F22"),
            ("sqlite3 demo.db 'UPDATE items SET n=1'", "F22"),
            ("sqlite3 demo.db '.read script.sql'", "F23"),
            ("psql -c 'SET ROLE demo'", "F23"), ("psql -c 'BEGIN'", "F24"),
        ):
            with self.subTest(command=command):
                result = evaluate(command)
                self.assertEqual(result.decision, "ask")
                self.assertEqual({item.facts.family for item in result.confirmations}, {family})
                self.assertEqual(self.policy(command)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_file_inputs_extra_statements_and_computed_targets_remain_protected(self):
        for cmd in (
            "sqlite3 -init script.sql -readonly demo.db .schema",
            "sqlite3 -readonly demo.db .schema '.read script.sql'",
            "sqlite3 -readonly demo.db '.schema a; SELECT 1'",
            "sqlite3 -readonly demo.db 'PRAGMA table_info(items); PRAGMA journal_mode=WAL'",
            "sqlite3 -readonly demo.db '.schema\n.open other.db'",
            "sqlite3 -readonly '$TARGET' .schema",
            "sqlite3 -readonly file:demo.db .schema",
            "sqlite3 -readonly demo.db '.schema' 'DELETE FROM items'",
            "sqlite3 demo.db 'ATTACH DATABASE other AS otherdb'",
            "psql -c 'UPDATE items SET n=2'",
        ):
            with self.subTest(cmd=cmd):
                result = self.policy(cmd)["hookSpecificOutput"]
                self.assertEqual(result["permissionDecision"], "deny")
                self.assertNotIn("updatedInput", result)

    def test_preflight_never_creates_or_substitutes_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp, "demo.db")
            existing = pathlib.Path(tmp, "valuable.db")
            with sqlite3.connect(existing) as db:
                db.execute("create table items(n)")
                db.execute("insert into items values (1)")
            db.close()
            original = existing.read_bytes()
            for name in (target, existing):
                command = f"sqlite3 '{name}' 'INSERT INTO items VALUES (2)'"
                result = self.policy(command)["hookSpecificOutput"]
                self.assertEqual(result["permissionDecision"], "deny")
                self.assertNotIn("updatedInput", result)
            self.assertFalse(target.exists())
            self.assertEqual(existing.read_bytes(), original)

    def test_preflight_cannot_bind_a_later_open_to_the_inspected_file(self):
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            demo, other = root / "demo.db", root / "valuable.db"
            # Separate fixture processes establish that a second open sees the
            # first change. Only this test harness creates the fixture.
            program = (
                "import sqlite3,sys\n"
                "db=sqlite3.connect(sys.argv[1])\n"
                "db.execute('create table if not exists items(n)')\n"
                "db.execute('insert into items values (?)', (int(sys.argv[2]),))\n"
                "db.commit()\n"
                "print(db.execute('select n from items order by rowid').fetchall())\n"
                "db.close()"
            )

            def seed(target, value):
                return subprocess.check_output(
                    [sys.executable, "-I", "-c", program, str(target), str(value)],
                    cwd=tmp, text=True, timeout=10,
                ).strip()

            self.assertEqual(seed(demo, 1), "[(1,)]")
            self.assertEqual(seed(demo, 2), "[(1,), (2,)]")
            self.assertEqual(seed(other, 99), "[(99,)]")
            before = other.read_bytes()
            target = root / "test.db"
            target.symlink_to(demo)
            inspected = target.stat()
            commands = [
                f"sqlite3 '{target}' '{query}'" for query in (
                    "INSERT INTO items VALUES (3)", "DROP TABLE items",
                    "CREATE TRIGGER fixture AFTER INSERT ON items BEGIN DELETE FROM items; END",
                    "SELECT 1; UPDATE items SET n=0",
                )
            ]
            for cmd in commands:
                self.assertEqual(self.policy(cmd)["hookSpecificOutput"]["permissionDecision"], "deny")
            replacement = root / "second"
            replacement.symlink_to(other)
            replacement.replace(target)
            self.assertFalse(os.path.samestat(inspected, target.stat()))
            db = sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)
            try:
                self.assertEqual(db.execute("select n from items").fetchall(), [(99,)])
            finally:
                db.close()
            for cmd in commands:
                self.assertEqual(self.policy(cmd)["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertEqual(other.read_bytes(), before)

    @unittest.skipUnless(shutil.which("sqlite3"), "sqlite3 CLI unavailable")
    def test_readonly_schema_on_missing_file_has_no_side_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "missing.db")
            proc = subprocess.run(
                [shutil.which("sqlite3"), "-init", os.devnull, "-readonly", str(path), ".schema"],
                cwd=tmp, env={"HOME": tmp}, capture_output=True, timeout=5,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(path.exists())


class SqlGateAskTests(unittest.TestCase):
    def assert_ask(self, command):
        decision = evaluate(command)
        self.assertEqual(decision.decision, "ask", command)
        self.assertEqual(decision.category, "T6_HIGH_RISK_SQL", command)

    def test_dangerous_verb_matrix_asks(self):
        for verb in (
            "DROP", "TRUNCATE", "DELETE", "UPDATE", "INSERT", "ALTER",
            "GRANT", "REVOKE", "CREATE", "REPLACE", "MERGE", "COPY",
            "VACUUM", "REINDEX", "CALL", "DO", "COMMENT", "REFRESH",
            "CLUSTER", "LOCK",
        ):
            for command in (
                'psql -c "%s TABLE x"' % verb,
                'sqlite3 db.sqlite "%s FROM t"' % verb,
                'duckdb -c "%s FROM t"' % verb,
            ):
                with self.subTest(command=command):
                    self.assert_ask(command)

    def test_worst_statement_asks(self):
        self.assert_ask('psql -c "SELECT 1; DROP TABLE x"')
        self.assert_ask('psql -c "SELECT 1" -c "DROP TABLE x"')
        self.assert_ask('psql -c "WITH x AS (DELETE FROM t) SELECT 1"')

    def test_cte_behind_chunk_normalization_asks(self):
        # H-F2: the hook path re-spaces `;` before tokenization; the
        # whole-chunk scan stays decisive.
        self.assert_ask('psql -c "SELECT 1;DELETE FROM t"')

    def test_privilege_set_asks(self):
        self.assert_ask('psql -c "SET ROLE admin"')
        self.assert_ask('psql -c "SET SESSION AUTHORIZATION \'u\'"')
        self.assert_ask('sqlite3 db.sqlite "SELECT 1; SET ROLE admin"')

    def test_metacommands_ask(self):
        for command in (
            'psql -c "\\! rm -rf ~/"',
            'psql -c "\\copy (SELECT 1) TO \'/tmp/x\'"',
            'psql -c "\\i dump.sql"',
            'psql -c "\\o /tmp/out"',
            'psql -c "\\gexec"',
            'psql -c "\\watch"',
            'psql -c "\\set x 1"',
            'sqlite3 db.sqlite ".shell rm -rf /"',
            'sqlite3 db.sqlite ".system rm -rf /"',
            'sqlite3 db.sqlite ".read dump.sql"',
            'sqlite3 db.sqlite ".import data.csv t"',
            'sqlite3 db.sqlite ".once /tmp/x"',
            'sqlite3 db.sqlite ".output /tmp/x"',
            'sqlite3 db.sqlite ".backup main.bak"',
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_file_based_sql_asks(self):
        for command in (
            "psql -f dump.sql",
            "psql --file dump.sql",
            "psql --file=dump.sql",
            'psql -c "SELECT 1" -f x.sql',
            "sqlite3 db.sqlite -init dump.sql",
            "duckdb -init dump.sql db.duckdb",
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_pg_restore_asks(self):
        for command in (
            "pg_restore -d mydb dump.bin",
            "pg_restore --list -f out.txt dump.bin",
            "pg_restore -lvf out.txt fixture.arc",
            "pg_restore -lvd database fixture.arc",
            "pg_restore -lv --file=out.txt fixture.arc",
            "pg_restore -lv --db=database fixture.arc",
            "pg_restore -lv -L toc.txt fixture.arc",
            "pg_restore -vF -l fixture.arc",
            "pg_restore -v --format --list fixture.arc",
            "pg_restore -lVF custom fixture.arc",
            "pg_restore --lis fixture.arc",
            "pg_restore --list=on fixture.arc",
            "pg_restore -- -lv",
            "pg_restore -lv -- -",
            "pg_restore -lv fixture.arc other.arc",
            "pg_restore -lv fixture.arc > listing.txt",
            "env pg_restore -lv fixture.arc",
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_pg_restore_list_to_stdout_has_no_decision(self):
        for command in (
            "pg_restore --list dump.bin",
            "pg_restore -lv fixture.arc",
            "pg_restore -vlvv 'fixture backup.arc'",
            "pg_restore -vF custom fixture.arc -l",
            "pg_restore --verbose --format TAR --list fixture.arc",
            "pg_restore -lvFc -- --fixture.arc",
        ):
            with self.subTest(command=command):
                self.assertEqual(evaluate(command).decision, "allow")

    def test_replace_and_in_memory_mutations_still_ask(self):
        for command in (
            "sqlite3 -readonly fixture.db 'SELECT replace(label, char(9), char(32)) FROM records'",
            "sqlite3 -readonly fixture.db 'SELECT replace(label, unknown(label), char(32)) FROM records'",
            "sqlite3 -readonly fixture.db 'SELECT replace(label, char(9), char(32)) FROM records; SELECT 1'",
            "sqlite3 fixture.db 'REPLACE INTO records VALUES (1)'",
            "sqlite3 :memory: 'CREATE TABLE scratch (value TEXT)'",
            "sqlite3 :memory: 'CREATE TEMP TABLE scratch (value TEXT)'",
            "sqlite3 fixture.db 'CREATE TABLE scratch (value TEXT)'",
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_default_deny_asks(self):
        # Red-gate 15: no explicit RO class.
        for command in (
            'psql -c "COMMENT ON TABLE t IS \'x\'"',
            'sqlite3 db.sqlite "PRAGMA table_info(t)"',
            'psql -c "BEGIN"',
            'duckdb -c "EXEC sp"',
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_tk57_mode_flags_ask(self):
        # TK-57 REQ-02: mode-altering flags force ask via the marker
        # payload sql_verbs.sql_payloads injects - no gate code changed.
        for command in (
            "sqlite3 -A -x a.sar SELECT",
            "sqlite3 --A -x a.sar SELECT",
            "sqlite3 -Ax a.sar SELECT",
            "sqlite3 -append db 'select 1'",
            "sqlite3 -zip a.zip 'select 1'",
            "sqlite3 -unsafe-testing db 'select 1'",
            "sqlite3 --init boot.sql db 'select 1'",
            "duckdb -unsigned db 'select 1'",
        ):
            with self.subTest(command=command):
                self.assert_ask(command)

    def test_tk57_all_positionals_after_db_classified(self):
        # TK-57 REQ-03/E-004: an earlier dangerous positional must ask
        # even when the LAST positional is RO.
        self.assert_ask("sqlite3 db.sqlite \"DROP TABLE t\" \"SELECT 1\"")
        self.assert_ask(
            "duckdb db.duckdb \"DROP TABLE t\" \"SELECT 1\""
        )

    def test_gate_error_asks_not_fails_open(self):
        # N-F8: the outer fail-open returning allow is unacceptable for SQL
        # heads - any internal error must land on ask.
        with mock.patch.object(
            security_gate.sql_verbs,
            "danger_reason",
            side_effect=RuntimeError("boom"),
        ):
            decision = evaluate('psql -c "SELECT 1"')
        self.assertEqual(decision.decision, "ask")
        self.assertEqual(decision.category, "T6_HIGH_RISK_SQL")


class SqlGateAllowTests(unittest.TestCase):
    def assert_allow(self, command):
        decision = evaluate(command)
        self.assertEqual(decision.decision, "allow", (command, decision.reason))

    def test_ro_sql_allows(self):
        for command in (
            'psql -c "SELECT 1"',
            'psql -c "SELECT count(*) FROM t;"',
            'psql -c "SHOW tables"',
            'psql -c "EXPLAIN SELECT 1"',
            'psql -c "TABLE users"',
            'psql -c "WITH x AS (SELECT 1) SELECT * FROM x"',
            'psql -c "\\dt"',
            'psql -c "\\conninfo"',
            'psql -c "SET search_path=public"',
            'psql -c "SELECT 1; SELECT 2"',
            'psql -d mydb -U alice -c "SELECT 1"',
            'sqlite3 db.sqlite "SELECT 1"',
            'sqlite3 :memory: "SELECT count(*) FROM t"',
            'sqlite3 -json db.sqlite "SELECT 1"',
            'duckdb -c "SELECT 1"',
            'duckdb db.duckdb -c "SHOW TABLES"',
        ):
            with self.subTest(command=command):
                self.assert_allow(command)

    def test_repl_and_info_forms_allow(self):
        # Bare REPLs and flag-only listings carry no payload: the hang
        # policy owns interactivity (never-wrap, exit 125).
        for command in (
            "psql",
            "psql mydb",
            "psql -l",
            "psql --version",
            "sqlite3 db.sqlite",
            "sqlite3 --version",
            "duckdb",
            "duckdb db.duckdb",
        ):
            with self.subTest(command=command):
                self.assert_allow(command)

    def test_actx_prefix_unwrapped_for_sql_gate(self):
        self.assertEqual(
            evaluate('actx run psql -c "DROP TABLE x"').decision, "ask"
        )
        self.assertEqual(
            evaluate('actx psql -c "SELECT 1"').decision, "allow"
        )

    def test_unrelated_heads_with_sql_words_allow(self):
        for command in (
            "echo DROP TABLE x",
            "cat schema_notes.txt",
            "git commit -m 'drop table'",
        ):
            with self.subTest(command=command):
                self.assert_allow(command)

    def test_word_boundary_avoids_common_fps(self):
        self.assert_allow('psql -d create_db -c "SELECT 1"')
        self.assert_allow('sqlite3 updated_at.sqlite "SELECT 1"')


class SqlGateLatencyTests(unittest.TestCase):
    def test_gate_under_1ms(self):
        # PRD 12/13.10 budget for the gate incl. the new SQL pre-filter.
        for command in (
            'psql -c "SELECT 1"',
            'sqlite3 db.sqlite "SELECT 1"',
            "git status",
            "docker ps",
        ):
            with self.subTest(command=command):
                start = time.perf_counter()
                for _ in range(1000):
                    evaluate(command)
                elapsed = (time.perf_counter() - start) / 1000 * 1000
                self.assertLess(elapsed, 1.0, "%.4f ms/op" % elapsed)


if __name__ == "__main__":
    unittest.main()
