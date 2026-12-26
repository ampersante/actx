"""Mask SQL table data while keeping the client's original presentation."""

import re
import unicodedata

from actx_lib import redaction

_FRAME = re.compile(r"\+-+(?:\+-+)*\+\Z")
_ALIGNED_RULE = re.compile(r"-+(?:\+-+)*\Z")
_ROW_COUNT = re.compile(r"\((\d+) rows?\)[ \t]*\Z")
_BOX_RULE = str.maketrans("┌┬┐├┼┤└┴┘─", "+++++++++-")


def _boundaries(rule):
    return [index for index, char in enumerate(rule) if char == "+"]


def _column_width(char, category):
    if category in ("Mn", "Me"):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def _boundary_indexes(line, boundaries, delimiter):
    if not boundaries:
        return []
    if line.isascii():
        if all(line[index:index + 1] == delimiter for index in boundaries):
            return boundaries
    else:
        indexes = []
        column = 0
        for index, char in enumerate(line):
            if column == boundaries[len(indexes)] and char == delimiter:
                indexes.append(index)
                if len(indexes) == len(boundaries):
                    return indexes
            category = unicodedata.category(char)
            if category.startswith("C"):
                break
            column += _column_width(char, category)
    raise ValueError("cannot locate SQL column boundaries")


def _cell_spans(boundaries):
    return [(left + 1, right) for left, right in zip(boundaries, boundaries[1:])]


def _sensitive_indexes(header, spans, is_secret):
    return [
        index for index, (start, end) in enumerate(spans)
        if is_secret(header[start:end].strip())
    ]


def _mask_row(line, spans):
    for start, end in reversed(spans):
        cell = line[start:end]
        value = cell.strip()
        if value:
            offset = start + len(cell) - len(cell.lstrip())
            width = sum(_column_width(char, unicodedata.category(char)) for char in value)
            mask = "*" * min(width, 3) + " " * max(0, width - 3)
            line = line[:offset] + mask + line[offset + len(value):]
    return line


def _mask_cells(line, spans, secret=()):
    protected = []
    for col, (start, end) in enumerate(spans):
        if col in secret:
            protected.append((start, end))
        else:
            for left, right, _ in redaction.mask_spans(line[start:end]):
                protected.append((start + left, start + right))
    return _mask_row(line, protected)


def _framed_spans(line, positions, delimiter):
    indexes = _boundary_indexes(line, positions, delimiter)
    if line[indexes[-1] + 1:].strip():
        raise ValueError("unexpected text after the SQL table border")
    return _cell_spans(indexes)


def _framed_table(lines, index, rule, delimiter, is_secret, cells):
    if index + 1 >= len(lines) or not lines[index + 1].startswith(delimiter):
        return index + 1
    header = lines[index + 1]
    positions = _boundaries(rule)
    try:
        spans = _framed_spans(header, positions, delimiter)
    except ValueError:
        if any(is_secret(part.strip()) for part in header.split(delimiter)):
            raise
        return index + 1
    secret = _sensitive_indexes(header, spans, is_secret)
    separator = index + 2
    if (
        delimiter == "│" and separator < len(lines)
        and lines[separator].startswith(delimiter)
    ):
        # DuckDB displays column types on a second header line.
        separator += 1
    if (
        separator >= len(lines)
        or lines[separator].rstrip(" \t\r").translate(_BOX_RULE) != rule
    ):
        if secret:
            raise ValueError("cannot locate SQL table header separator")
        return index + 1
    cells[index + 1] = _mask_cells(header, spans)
    if separator == index + 3:
        types = lines[index + 2]
        cells[index + 2] = _mask_cells(types, _framed_spans(types, positions, delimiter))
    index = separator + 1
    while index < len(lines):
        line = lines[index]
        if line.rstrip(" \t\r").translate(_BOX_RULE) == rule:
            return index + 1
        if not secret and not line.startswith(delimiter):
            return index
        if secret or redaction.secret_bearing(line):
            spans = _framed_spans(line, positions, delimiter)
            cells[index] = _mask_cells(line, spans, secret)
        else:
            cells[index] = line
        index += 1
    if secret:
        raise ValueError("cannot locate SQL table end")
    return index


def _aligned_table(lines, index, rule, is_secret, cells, records):
    header = lines[index - 1].removesuffix("\r")
    positions = _boundaries(rule)
    try:
        boundaries = _boundary_indexes(header, positions, "|")
    except ValueError:
        if any(is_secret(part.strip()) for part in header.split("|")):
            raise
        return index + 1
    spans = _cell_spans([-1, *boundaries, len(header)])
    secret = _sensitive_indexes(header, spans, is_secret)
    cells[index - 1] = _mask_cells(lines[index - 1], spans)
    first_row = index + 1
    index = first_row
    while index < len(lines):
        line = lines[index].removesuffix("\r")
        footer = _ROW_COUNT.fullmatch(line)
        if footer is not None:
            if int(footer[1]) == index - first_row:
                records.update(range(first_row, index))
            elif secret:
                raise ValueError("cannot account for all SQL table rows")
            return index + 1
        if not secret:
            next_rule = line.rstrip(" \t").translate(_BOX_RULE)
            if not next_rule or _ALIGNED_RULE.fullmatch(next_rule) or _FRAME.fullmatch(next_rule):
                return index
        if secret or redaction.secret_bearing(line):
            boundaries = _boundary_indexes(line, positions, "|")
            spans = _cell_spans([-1, *boundaries, len(line)])
            cells[index] = _mask_cells(lines[index], spans, secret)
        else:
            # Plain records are still table rows. Redacting them together
            # as free text could pair a key in one with a value in another.
            cells[index] = lines[index]
        index += 1
    if secret:
        raise ValueError("cannot locate SQL table footer")
    return index


def mask_tables(text, is_secret):
    """Mask sensitive cells in bordered and psql aligned tables.

    Frame positions distinguish delimiter pipes from pipes inside a value.
    Once a sensitive header is recognized, a malformed table raises so the
    caller can withhold the affected stream. Mask other text separately.
    """
    lines = text.split("\n")
    cells = {}
    records = set()
    index = 0
    while index < len(lines):
        rule = lines[index].rstrip(" \t\r")
        if _FRAME.fullmatch(rule):
            index = _framed_table(lines, index, rule, "|", is_secret, cells)
        elif rule.startswith("┌"):
            box = rule.translate(_BOX_RULE)
            if _FRAME.fullmatch(box):
                index = _framed_table(lines, index, box, "│", is_secret, cells)
            else:
                index += 1
        elif index and _ALIGNED_RULE.fullmatch(rule):
            index = _aligned_table(lines, index, rule, is_secret, cells, records)
        else:
            index += 1
    if not cells:
        return redaction.redact_text(text, strict=True)
    output = []
    unchecked = 0
    start = 0
    for row, masked in cells.items():
        if start < row:
            output.append(redaction.redact_text("\n".join(lines[start:row]), strict=True))
        if row in records:
            # The footer proves that these physical lines are independent
            # records. Do not infer a key in one and a value in the next.
            _check_continuations(output[unchecked:])
            unchecked = len(output) + 1
        output.append(masked)
        start = row + 1
    if start < len(lines):
        output.append(redaction.redact_text("\n".join(lines[start:]), strict=True))
    _check_continuations(output[unchecked:])
    result = "\n".join(output)
    # A recognizable credential such as a PEM block remains sensitive
    # even when its lines are stored in separate database records.
    if redaction.has_multiline_token(result):
        raise ValueError("sensitive value crosses SQL rows")
    return result


def _check_continuations(parts):
    if not parts:
        return
    text = "\n".join(parts)
    if "\n" in text and any("\n" in text[a:b] for a, b, _ in redaction.mask_spans(text)):
        raise ValueError("sensitive value crosses SQL rows")
