"""actx security gate - T6: high-risk SQL operations (ask confirmation)
(TK-59 split).

``sql_verbs`` is imported as a module and always addressed by attribute
(``sql_verbs.<name>``) so that tests/test_sql_gate.py:128's
``mock.patch.object(security_gate.sql_verbs, "danger_reason", ...)`` reaches
the exact call this module makes (REQ-02) - both names are the same module
object cached in sys.modules, so patching the attribute through the
package's re-exported ``sql_verbs`` name and reading it here are the same
underlying object.

Body unchanged from the pre-split monolith - see tools/ast_identity_check.py.
"""

import os

from actx_lib import sql_verbs

from .common import SecurityDecision, _confirmed_asks, _operation_tokens, _record_ask, _unwrap_tokens



# ----------------------------------------------------------------------
# T6: High-Risk SQL Operations (Ask Confirmation) - TK-43
# ----------------------------------------------------------------------

_SQL_GATE_HEADS = frozenset({"psql", "sqlite3", "duckdb"})


def _sql_ask(reason: str) -> SecurityDecision:
    return SecurityDecision(
        decision="ask", reason=reason, category="T6_HIGH_RISK_SQL"
    )


# TK-63: `pg_restore -l` prints the archive's table of contents to stdout and
# connects to no database (https://www.postgresql.org/docs/current/app-pgrestore.html,
# "-l --list"). Closed grammar: only list/format/verbose flags plus exactly one
# archive operand; -d/--dbname, -f/--file, clusters, abbreviations and every
# other flag keep the ask.
_PG_RESTORE_FORMATS = frozenset({"c", "d", "t", "custom", "directory", "tar"})
_PG_RESTORE_BOOL_FLAGS = frozenset({"-l", "--list", "-v", "--verbose"})


def _pg_restore_list_only(args: list[str]) -> bool:
    listed = False
    operands = 0
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _PG_RESTORE_BOOL_FLAGS:
            listed = listed or tok in ("-l", "--list")
        elif tok == "-F":
            if i + 1 >= len(args) or args[i + 1] not in _PG_RESTORE_FORMATS:
                return False
            i += 1
        elif tok.startswith("--format="):
            if tok[len("--format="):] not in _PG_RESTORE_FORMATS:
                return False
        elif tok.startswith("-F"):
            if tok[2:] not in _PG_RESTORE_FORMATS:
                return False
        elif tok.startswith("-"):
            return False
        else:
            operands += 1
        i += 1
    return listed and operands == 1


_SQL_FILE_REASON = "SQL from a file (-f/--file/-init) cannot be scanned, requiring human confirmation"


def _sql_file_arguments(head, args):
    """Separate file input options before classifying inline SQL arguments."""
    files = []
    inline = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in sql_verbs.SQL_FILE_FLAGS:
            files.append(index + 2)
            index += 2
        elif arg.startswith("--file="):
            files.append(index + 2)
            index += 1
        else:
            count = 2 if arg in ("-c", "--command", "-cmd", "--cmd") else sql_verbs._value_flag_skip(head, arg) or 1
            inline.extend(args[index:index + count])
            index += count
    return files, inline


def _unclassified_sql(payload):
    return _sql_ask(
        "SQL payload without an explicit read-only class (%r) requires human confirmation (default-deny)"
        % payload.strip()[:40]
    )


def _check_sql(command: str, raw_tokens: list[str], words: list[str] | None = None) -> SecurityDecision | None:
    """T6_HIGH_RISK_SQL (TK-43, REQ-03): full SQL payload gating for
    psql/sqlite3/duckdb plus pg_restore.

    - Worst-verb word-boundary scan over the WHOLE chunk (H-F2): the hook
      path normalizes spacing around ``;``/``<``/``>`` in
      _split_into_chunks/_fast_tokenize before this runs, so scanning by
      exact payload tokens alone would be fragile - when a payload token
      is not found, the whole-chunk scan still decides.
    - Payload classification (sql_verbs.sql_payloads - the same extraction
      the rewriter predicate uses): every -c payload (psql/duckdb, incl.
      repeated -c) and the sqlite3 positional SQL must carry an explicit
      RO class; default-deny asks (N-F2a).
    - File-based SQL cannot be scanned -> ask: psql -f/--file,
      sqlite3/duckdb -init, the .read dot-commands (caught by the
      classify-level blacklist) and pg_restore archives (N-F2c).
    - Own try/except -> ask: for SQL heads the outer fail-open returning
      allow would be unacceptable (N-F8).

    Known safe-direction false positives (documented): an argument value
      containing a bare dangerous word as its own token (`psql -d drop`)
      asks, same class as the T6 flag-value FP; a `;` or dangerous word
      inside a SQL string literal asks (worst-statement classification)."""
    asks = []
    try:
        # Substring pre-filter (T5 precedent): non-SQL commands stop at one
        # cheap scan; the gate budget is <1ms (PRD 12).
        if not any(
            h in command for h in ("psql", "sqlite3", "duckdb", "pg_restore")
        ):
            return None
        tokens = _unwrap_tokens(raw_tokens)
        if not tokens:
            return None
        head = os.path.basename(tokens[0])
        if head == "pg_restore":
            # TK-63: list-only is exempt only for a single command inside the
            # engine's closed grammar (`words`); anything else keeps the ask.
            if words is not None and words[0] == "pg_restore" and _pg_restore_list_only(words[1:]):
                return None
            return _sql_ask(
                "pg_restore writes a database from an archive file whose SQL cannot be scanned, requiring human confirmation"
            )
        if head not in _SQL_GATE_HEADS:
            return None
        rest = _operation_tokens(raw_tokens)[1:]
        files, sql_args = _sql_file_arguments(head, rest)
        for index in files:
            _record_ask(asks, _sql_ask(_SQL_FILE_REASON), ("argument", index), rule="SQL input file")
        dangerous = sql_verbs.danger_reason(command)
        payloads = sql_verbs.sql_payloads(head, sql_args)
        inline = []
        first = None
        for index, payload in enumerate(payloads, 1):
            reason = sql_verbs.danger_reason(payload)
            if reason and dangerous:
                _record_ask(inline, _sql_ask(reason), ("SQL payload", index), rule="SQL mutation")
                if reason == dangerous and first is None:
                    first = len(inline) - 1
            elif sql_verbs.classify_payload(payload) != "ro":
                _record_ask(inline, _unclassified_sql(payload), ("SQL payload", index), rule="unclassified SQL",
                    public_reason=reason or "The SQL payload has no explicit read-only class")
        # Keep the broad safeguard and its original precedence. Attribute
        # it to the actual payload when the payload explains it.
        if first is not None:
            asks.append(inline.pop(first))
        elif dangerous:
            _record_ask(asks, _sql_ask(dangerous), rule="SQL text")
        asks.extend(inline)
        if not asks and rest != tokens[1:]:
            # Preserve a legacy confirmation on ambiguous wrapper material
            # without calling those arguments separate SQL operations.
            if any(tok in sql_verbs.SQL_FILE_FLAGS or tok.startswith("--file=") for tok in tokens[1:]):
                return _sql_ask(_SQL_FILE_REASON)
            for payload in sql_verbs.sql_payloads(head, tokens[1:]):
                if sql_verbs.classify_payload(payload) != "ro":
                    return _unclassified_sql(payload)
        return _confirmed_asks(asks)
    except Exception:
        _record_ask(asks, _sql_ask(
            "SQL gate internal error - requiring human confirmation"
        ), rule="SQL gate error")
        return _confirmed_asks(asks)
