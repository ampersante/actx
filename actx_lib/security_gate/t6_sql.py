"""actx security gate - T6: high-risk SQL operations (ask confirmation)
(TK-59 split).

``sql_verbs`` is imported as a module and always addressed by attribute
(``sql_verbs.<name>``) so that tests/test_sql_gate.py:128's
``mock.patch.object(security_gate.sql_verbs, "danger_reason", ...)`` reaches
the exact call this module makes (REQ-02) - both names are the same module
object cached in sys.modules, so patching the attribute through the
package's re-exported ``sql_verbs`` name and reading it here are the same
underlying object.

The gate retains its public decision and attaches operation facts for the hook.
"""

import getopt
import os
import re

from actx_lib import sql_verbs

from .common import ConfirmationFacts, SecurityDecision, _confirmed_asks, _operation_tokens, _record_ask, _unwrap_tokens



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
# "-l --list"). Admit only list/format/verbose options and one named archive.
_PG_RESTORE_FORMATS = frozenset({"c", "d", "t", "custom", "directory", "tar"})
_PG_RESTORE_LONG_OPTIONS = ("list", "verbose", "format=")
_PG_RESTORE_LONG_NAMES = frozenset(option.rstrip("=") for option in _PG_RESTORE_LONG_OPTIONS)


def _pg_restore_list_only(args: list[str]) -> bool:
    # getopt would resolve abbreviations against our subset of the CLI's
    # options. Require exact long names before the end-of-options delimiter.
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--") and arg[2:].partition("=")[0] not in _PG_RESTORE_LONG_NAMES:
            return False

    try:
        options, operands = getopt.gnu_getopt(args, "lvF:", _PG_RESTORE_LONG_OPTIONS)
    except getopt.GetoptError:
        return False
    return (
        len(operands) == 1 and operands[0] not in ("", "-")
        and any(option in ("-l", "--list") for option, _ in options)
        and all(value.lower() in _PG_RESTORE_FORMATS for option, value in options if option in ("-F", "--format"))
    )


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


def _sql_facts(payload, argv=None):
    if any(pattern.search(payload) for pattern in (
        sql_verbs.PSQL_META_BLACKLIST_RE, sql_verbs.DOT_META_BLACKLIST_RE, sql_verbs.SET_PRIVILEGE_RE,
    )):
        return ConfirmationFacts("F23")
    if sql_verbs.DANGEROUS_VERB_RE.search(payload):
        return ConfirmationFacts("F22")
    return _inspection_facts(argv, payload) or ConfirmationFacts("F24")


def _inspection_facts(argv, payload):
    """Only one literal metadata query on the caller's named SQLite file."""
    if not argv or argv[0] != "sqlite3":
        return None
    readonly = positional_only = False
    operands = []
    # SQLite accepts one or two dashes for these exact, valueless options.
    for arg in argv[1:]:
        if positional_only or not arg.startswith("-"):
            operands.append(arg)
        elif arg == "--":
            positional_only = True
        else:
            option = arg[2:] if arg.startswith("--") else arg[1:]
            if option not in ("readonly", "header", "noheader"):
                return None
            readonly = readonly or option == "readonly"
    if len(operands) != 2:
        return None
    database, query = operands
    if query != payload or not re.fullmatch(r"[a-zA-Z0-9_./][a-zA-Z0-9_./-]*", database):
        return None
    if not (
        re.fullmatch(r"PRAGMA table_info\([a-z_]\w*\);?", query, re.ASCII | re.IGNORECASE)
        or re.fullmatch(r"\.(?:schema|tables|indexes)(?: [a-zA-Z_]\w*)?", query, re.ASCII)
    ):
        return None
    if readonly:
        return ConfirmationFacts("F24", "inspect")
    # A plain open can silently create a new file. Suggest the same target.
    return ConfirmationFacts("F24", alternative=("sqlite3", "-readonly", *argv[1:]))


def _check_sql(command: str, raw_tokens: list[str], words: list[str] | None = None, *, literal_argv=None) -> SecurityDecision | None:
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
            _record_ask(asks, _sql_ask(
                "pg_restore writes a database from an archive file whose SQL cannot be scanned, requiring human confirmation"
            ), facts=ConfirmationFacts("F22"))
            return _confirmed_asks(asks)
        if head not in _SQL_GATE_HEADS:
            return None
        rest = _operation_tokens(raw_tokens)[1:]
        files, sql_args = _sql_file_arguments(head, rest)
        for index in files:
            _record_ask(asks, _sql_ask(_SQL_FILE_REASON), ("argument", index), rule="SQL input file",
                        facts=ConfirmationFacts("F22"))
        dangerous = sql_verbs.danger_reason(command)
        payloads = sql_verbs.sql_payloads(head, sql_args)
        inline = []
        first = None
        for index, payload in enumerate(payloads, 1):
            reason = sql_verbs.danger_reason(payload)
            if reason and dangerous:
                _record_ask(inline, _sql_ask(reason), ("SQL payload", index), rule="SQL mutation",
                            facts=_sql_facts(payload))
                if reason == dangerous and first is None:
                    first = len(inline) - 1
            elif sql_verbs.classify_payload(payload) != "ro":
                _record_ask(inline, _unclassified_sql(payload), ("SQL payload", index), rule="unclassified SQL",
                    public_reason=reason or "The SQL payload has no explicit read-only class",
                    facts=_sql_facts(payload, literal_argv))
        # Keep the broad safeguard and its original precedence. Attribute
        # it to the actual payload when the payload explains it.
        if first is not None:
            asks.append(inline.pop(first))
        elif dangerous:
            _record_ask(asks, _sql_ask(dangerous), rule="SQL text", facts=_sql_facts(command))
        asks.extend(inline)
        if not asks and rest != tokens[1:]:
            # Preserve a legacy confirmation on ambiguous wrapper material
            # without calling those arguments separate SQL operations.
            if any(tok in sql_verbs.SQL_FILE_FLAGS or tok.startswith("--file=") for tok in tokens[1:]):
                _record_ask(asks, _sql_ask(_SQL_FILE_REASON), facts=ConfirmationFacts("F22"))
                return _confirmed_asks(asks)
            for payload in sql_verbs.sql_payloads(head, tokens[1:]):
                if sql_verbs.classify_payload(payload) != "ro":
                    _record_ask(asks, _unclassified_sql(payload), facts=_sql_facts(payload),
                                public_reason="The SQL payload has no explicit read-only class")
                    return _confirmed_asks(asks)
        return _confirmed_asks(asks)
    except Exception:
        _record_ask(asks, _sql_ask(
            "SQL gate internal error - requiring human confirmation"
        ), rule="SQL gate error", facts=ConfirmationFacts("F25"))
        return _confirmed_asks(asks)
