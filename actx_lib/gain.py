import json
import os
import sqlite3
import sys
from datetime import datetime

from actx_lib import tracking

_USAGE = """usage: actx gain [--graph|--history|--daily|--breakdown] [--format json]
"""


def _parse_args(args):
    view = "total"
    fmt = "text"
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--format":
            if index + 1 >= len(args):
                print("error: --format requires a value", file=sys.stderr)
                return None, None
            fmt = args[index + 1]
            index += 2
            continue
        if token in ("--graph", "--history", "--daily", "--breakdown", "--by-strategy"):
            if view != "total":
                print("error: gain views are mutually exclusive", file=sys.stderr)
                return None, None
            view = "breakdown" if token == "--by-strategy" else token[2:]
            index += 1
            continue
        print("error: unknown gain option: %s" % token, file=sys.stderr)
        return None, None
    if fmt not in ("text", "json"):
        print("error: unknown format: %s" % fmt, file=sys.stderr)
        return None, None
    return view, fmt


def _open():
    path = tracking._db_path()
    if not os.path.exists(path):
        return None
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        tracking._migrate(conn)
        conn.execute(
            "SELECT command_hash, category, bytes_before, bytes_after, "
            "exit_code, timestamp, passthrough, strategy FROM calls LIMIT 1"
        )
    except sqlite3.OperationalError:
        conn.close()
        return None
    return conn


def _empty_conn():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """CREATE TABLE calls (
            command_hash TEXT, category TEXT, bytes_before INTEGER,
            bytes_after INTEGER, exit_code INTEGER, timestamp INTEGER,
            passthrough INTEGER, strategy TEXT
        )"""
    )
    conn.row_factory = sqlite3.Row
    return conn


def _strategy_breakdown(conn):
    rows = conn.execute(
        f"SELECT strategy, {tracking.SIZE_COLUMNS} FROM calls WHERE strategy != '' "
        "GROUP BY strategy ORDER BY gross_saved_bytes DESC, strategy ASC"
    ).fetchall()
    total = sum(r["gross_saved_bytes"] for r in rows)
    return [
        {
            **tracking.size_fields(r),
            "strategy": r["strategy"],
            "saved_bytes": r["gross_saved_bytes"],
            "percent": round(r["gross_saved_bytes"] / total * 100, 1) if total else 0.0,
        }
        for r in rows
    ]


def _fmt_total(conn):
    row = conn.execute(f"SELECT {tracking.SIZE_COLUMNS} FROM calls").fetchone()
    saved, raw = row["gross_saved_bytes"], row["raw"]
    categories = conn.execute(
        f"SELECT category, {tracking.SIZE_COLUMNS} FROM calls GROUP BY category "
        "ORDER BY gross_saved_bytes DESC, category"
    ).fetchall()
    return {
        **tracking.size_fields(row),
        "total_saved_bytes": saved,
        "estimated_tokens": saved // 4,
        "savings_percent": round(saved / raw * 100, 1) if raw else 0.0,
        "top_saved": [
            {"category": r["category"], "saved_bytes": r["gross_saved_bytes"]}
            for r in categories[:5]
        ],
        "top_calls": [
            {"category": r["category"], "calls": r["calls"]}
            for r in sorted(categories, key=lambda r: (-r["calls"], r["category"]))[:5]
        ],
        "top_strategies": _strategy_breakdown(conn)[:5],
        "top_category_changes": [
            {"category": r["category"], **tracking.size_fields(r)} for r in categories[:5]
        ],
    }


def _report(view, conn):
    if view == "total":
        data = _fmt_total(conn)
    elif view == "breakdown":
        data = {view: _strategy_breakdown(conn)}
    elif view == "history":
        rows = conn.execute(
            "SELECT timestamp, category, bytes_before - bytes_after AS delta "
            "FROM calls ORDER BY timestamp DESC, rowid DESC LIMIT 10"
        )
        data = {view: [
            {
                "timestamp": datetime.fromtimestamp(r["timestamp"]).strftime("%Y-%m-%d %H:%M:%S"),
                "category": r["category"],
                "saved_bytes": max(0, r["delta"]),
                "net_saved_bytes": r["delta"],
            }
            for r in rows
        ]}
    else:
        rows = conn.execute(
            f"SELECT date(timestamp, 'unixepoch', 'localtime') AS day, {tracking.SIZE_COLUMNS} "
            "FROM calls GROUP BY day ORDER BY day"
        )
        data = {view: [
            {"date": r["day"], "saved_bytes": r["gross_saved_bytes"], **tracking.size_fields(r)}
            for r in rows
        ]}
    return {"measurement": "recorded_bytes", "delivered_bytes": None, **data}


def _change(row):
    return ("net: %d bytes (%d smaller, %d larger, %d equal)" % (
        row["net_saved_bytes"], row["decreased"], row["increased"], row["unchanged"]
    ))


def _print_text(view, data):
    print("Basis: recorded bytes. Historical delivery unknown.")
    if view == "total":
        print("calls: %d" % data["calls"])
        print(_change(data))
        print("gross saved: %d bytes (~%d tokens)" % (data["total_saved_bytes"], data["estimated_tokens"]))
        print("gross savings: %.1f%% of recorded input" % data["savings_percent"])
        for row in data["top_category_changes"]:
            print("top saved: %s %d bytes, %s" % (row["category"], row["gross_saved_bytes"], _change(row)))
        for row in data["top_calls"]:
            print("top calls: %s %d" % (row["category"], row["calls"]))
        for row in data["top_strategies"][:3]:
            print("top strategy: %s %d bytes %.1f%%, %s" % (
                row["strategy"], row["saved_bytes"], row["percent"], _change(row)))
        return
    rows = data[view]
    if not rows:
        print("no data")
        return
    scale = max(1, max(row["saved_bytes"] for row in rows) // 10)
    for row in rows:
        if view == "history":
            print("%s %s: gross %d, net: %d bytes" % (
                row["timestamp"], row["category"], row["saved_bytes"], row["net_saved_bytes"]))
        elif view == "breakdown":
            print("%s gross %d bytes %.1f%% (%d calls), %s" % (
                row["strategy"], row["saved_bytes"], row["percent"], row["calls"], _change(row)))
        else:
            bar = " " + "#" * (row["saved_bytes"] // scale) if view == "graph" else ""
            print("%s: gross %d bytes%s, %s" % (row["date"], row["saved_bytes"], bar, _change(row)))


def main(args):
    view, fmt = _parse_args(args)
    if view is None:
        print(_USAGE, end="", file=sys.stderr)
        return 1

    conn = _open()
    if conn is None:
        conn = _empty_conn()
    try:
        data = _report(view, conn)
        if fmt == "json":
            print(json.dumps(data))
        else:
            _print_text(view, data)
        return 0
    finally:
        conn.close()
