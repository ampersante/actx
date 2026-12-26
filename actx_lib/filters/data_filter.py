"""Presentation for SQL CLIs, Terraform and dbt."""

import re

from actx_lib import cli_families, redaction, rewrite_spec, runner, sql_verbs
from actx_lib.filters import ascii_table_filter
from actx_lib.filters.infra_filter import _dedup_compact, _run_compact
from actx_lib.redaction import _is_secret_key
from actx_lib.rewriter import _SQL_HEADS


def _sql_argv(cmd):
    while cmd:
        if cli_families.head_key(cmd[0]) in _SQL_HEADS:
            return cmd
        split = cli_families.run_prefix_split(cmd)
        if split is None:
            return ()
        cmd = split[0]
    return ()


def is_sql(cmd):
    return bool(_sql_argv(cmd))


def _display_options(head, args):
    """Read display flags without treating option values or SQL as switches."""
    spec = rewrite_spec.HEAD_SPECS[head]
    flags = iter(args)
    for arg in flags:
        if arg == "--":
            break
        if not arg.startswith("-"):
            continue
        if head == "psql" and not arg.startswith("--"):
            for index, char in enumerate(arg[1:], 2):
                name = "-" + char
                if name in spec["value"]:
                    yield name, arg[index:] or next(flags, "")
                    break
                if name not in spec["bool"]:
                    break
                yield name, ""
        else:
            name, equal, value = arg.partition("=")
            if head != "psql" and name.startswith("--"):
                name = name[1:]
            if name in spec["value"] and not equal:
                value = next(flags, "")
            yield name, value


def _column_layout(head, args):
    mode = "unaligned" if head == "sqlite3" else "aligned"
    header = head == "psql"
    delimiter, csv_delimiter, record = "|", ",", "\n"
    for name, value in _display_options(head, args):
        if head == "psql":
            if name == "--csv":
                mode = "csv"
            elif name in ("-P", "--pset"):
                option, _, setting = value.partition("=")
                if option == "format":
                    mode = setting
                elif option == "tuples_only":
                    header = setting in ("off", "0", "false", "no")
                elif option == "fieldsep":
                    delimiter = setting
                elif option == "csv_fieldsep":
                    csv_delimiter = setting
                elif option == "recordsep":
                    record = setting
            elif name in ("-t", "--tuples-only"):
                header = False
            elif name in ("-A", "--no-align"):
                mode = "unaligned"
            elif name in ("-H", "--html"):
                mode = "html"
            elif name in ("-F", "--field-separator"):
                delimiter = value
            elif name in ("-R", "--record-separator"):
                record = value
            elif name in ("-z", "--field-separator-zero"):
                delimiter = "\0"
            elif name in ("-0", "--record-separator-zero"):
                record = "\0"
        elif name in ("-header", "-noheader"):
            header = name == "-header"
        elif name == "-csv":
            mode, csv_delimiter = "csv", ","
        elif name in ("-list", "-tabs"):
            mode, delimiter = "unaligned", "\t" if name == "-tabs" else "|"
        elif name == "-separator":
            delimiter = csv_delimiter = value
        elif name == "-newline":
            record = value
        elif name in ("-json", "-column", "-line", "-table", "-box", "-html",
                      "-markdown", "-quote", "-ascii"):
            mode = name[1:]
    if not header or mode not in ("csv", "unaligned"):
        return None
    return mode, csv_delimiter if mode == "csv" else delimiter, record


def _mask_unaligned(text, delimiter, record, psql, multiple_results):
    """Unquoted SQL values cannot safely contain extra separators."""
    if not delimiter or not record or delimiter == record:
        raise ValueError("ambiguous SQL separators")
    # Unlike CSV this format has no quoting. A replacement must not
    # supply even part of either separator at a cell boundary.
    separators = set(delimiter + record)
    marker = next((c * 3 for c in "*#~?•" if c not in separators), None)
    rows = text.split(record)
    header = rows[0].removesuffix("\r").split(delimiter)
    sensitive = [i for i, key in enumerate(header) if _is_secret_key(key.strip())]
    end = len(rows) - int(not rows[-1])
    if psql and end > 1:
        footer = re.fullmatch(r"\((\d+) rows?\)\r?", rows[end - 1])
        if footer and int(footer[1]) == end - 2:
            end -= 1
    for i in range(end):
        row = rows[i]
        suffix = "\r" if record == "\n" and row.endswith("\r") else ""
        cells = row.removesuffix(suffix).split(delimiter)
        if i and multiple_results and any(_is_secret_key(cell.strip()) for cell in cells):
            raise ValueError("ambiguous SQL header")
        if sensitive and len(cells) != len(header):
            raise ValueError("cannot locate unaligned SQL column boundaries")
        for col, cell in enumerate(cells):
            if i and cell and col in sensitive:
                if marker is None:
                    raise ValueError("no unambiguous SQL mask")
                cells[col] = marker
            else:
                cells[col] = redaction.redact_text(
                    cell, strict=True, separators=separators, marker=marker,
                )
        rows[i] = delimiter.join(cells) + suffix
    return record.join(rows)


def _csv_rows(text, delimiter):
    if len(delimiter) != 1 or delimiter in '"\r\n':
        raise ValueError("ambiguous SQL CSV separator")
    sep = re.escape(delimiter)
    cell = re.compile(
        rf'(?P<cell>"(?:[^"]++|"")*+"|[^{sep}"\r\n]*)(?P<separator>{sep}|\r\n|[\r\n]|\Z)'
    )
    position = int(text.startswith("\ufeff"))
    while position < len(text):
        cells = []
        while True:
            match = cell.match(text, position)
            if match is None:
                raise ValueError("cannot locate SQL CSV column boundaries")
            cells.append(match.span("cell"))
            position = match.end()
            if match["separator"] != delimiter:
                break
        yield cells


def _csv_value(text, span):
    cell = text[slice(*span)]
    if cell.startswith('"'):
        cell = cell[1:-1].replace('""', '"')
    return cell


def _mask_csv_columns(text, delimiter, multiple_results):
    output = []
    position = 0
    for number, row in enumerate(_csv_rows(text, delimiter)):
        values = [_csv_value(text, span) for span in row]
        if not number:
            width = len(row)
            sensitive = {i for i, key in enumerate(values) if _is_secret_key(key.strip())}
        elif sensitive and len(row) != width:
            raise ValueError("SQL CSV result changed its column count")
        elif multiple_results and any(_is_secret_key(key.strip()) for key in values):
            raise ValueError("cannot distinguish SQL CSV records from a new header")
        for index, (start, end) in enumerate(row):
            value = values[index]
            mask = ("***" if number and index in sensitive and value
                    else redaction.redact_text(value, strict=True))
            if mask != value:
                if text[start:start+1] == '"' or delimiter in mask or '"' in mask:
                    mask = '"' + mask.replace('"', '""') + '"'
                output.extend((text[position:start], mask))
                position = end
    output.append(text[position:])
    return "".join(output)


def mask_sql_columns(text, cmd=()):
    """Use the header to mask known sensitive columns in a supported format.

    Return the same table syntax and keep non-sensitive cells verbatim.
    Propagate a masking failure so the affected stream can be withheld.
    """
    argv = _sql_argv(cmd)
    if argv:
        head = cli_families.head_key(argv[0])
        args = argv[1:]
        layout = _column_layout(head, args)
        if layout:
            mode, delimiter, record = layout
            payloads = sql_verbs.sql_payloads(head, args)
            single = (
                len(payloads) == 1 and ";" not in payloads[0].rstrip().removesuffix(";")
            )
            if mode == "unaligned":
                return _mask_unaligned(text, delimiter, record, head == "psql", not single)
            if record not in ("\n", "\r\n"):
                raise ValueError("ambiguous SQL CSV record separator")
            return _mask_csv_columns(text, delimiter, not single)
    return ascii_table_filter.mask_tables(text, _is_secret_key)


def run_psql(args, config):
    return runner.run_lossless(["psql"] + args, config, strategy="sql")


def run_sqlite3(args, config):
    return runner.run_lossless(["sqlite3"] + args, config, strategy="sql")


def run_duckdb(args, config):
    return runner.run_lossless(["duckdb"] + args, config, strategy="sql")


_TERRAFORM_COMPACT_VERBS = (("validate",), ("version",))


def run_terraform(args, config):
    if not args:
        return runner.run_passthrough(["terraform"])
    verbs = cli_families.effective_verbs(["terraform"] + args)
    for verb in _TERRAFORM_COMPACT_VERBS:
        if tuple(verbs[: len(verb)]) == verb:
            return _run_compact(["terraform"] + args, config, _dedup_compact)
    return runner.run_passthrough(["terraform"] + args)


def run_dbt(args, config):
    cmd = ["dbt"] + args
    if args and args[0] in ("run", "test", "build"):
        return runner.compacted_result(
            cmd, runner.execute(cmd), config, lambda result: result.stdout,
            strategy="test",
        )
    return runner.run_passthrough(cmd)
