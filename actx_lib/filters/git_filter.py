"""git summary verbs. diff/show/blame/stash list are the content class
(TK-61): cli.main runs them through runner.run_content and they never
reach this module."""

from actx_lib import runner
from actx_lib.rewriter import BRANCH_READ_ONLY

_LOG_PASSTHROUGH = {
    "-p", "--stat", "--graph", "--numstat", "--name-only",
    "--name-status", "--format", "--pretty",
}


def _failure(cmd, result, config):
    # stdout survives a failing exit (TK-61), then stderr.
    runner.print_lossless_stdout(cmd, result, config)
    return result.returncode


def _group_status(porcelain):
    groups = {}
    for line in porcelain.split("\n"):
        if not line:
            continue
        if len(line) < 4 or line[2] != " " or any(c not in " MTADRCU?!" for c in line[:2]):
            raise ValueError("unknown porcelain record")
        # XY is a pair. A space in either column carries information.
        groups.setdefault(line[:2], []).append(line[3:])
    return groups


def _status(rest, config):
    if rest:
        return runner.run_passthrough(["git", "status"] + rest)
    # Capture branch/unborn/detached state and paths in the same snapshot.
    cmd = ["git", "status", "--porcelain=v1", "--branch"]
    result = runner.execute(cmd)
    if result.returncode != 0:
        return _failure(cmd, result, config)
    try:
        header, _, records = result.stdout.partition("\n")
        if not header.startswith("## "):
            raise ValueError("missing porcelain branch header")
        groups = _group_status(records)
        out = [header]
        for key, paths in groups.items():
            if config.get("ultra_compact"):
                # Keep names with spaces and rename pairs unambiguous.
                import json
                out.append("%s:%d %s" % (key, len(paths), json.dumps(
                    paths, ensure_ascii=False, separators=(",", ":"))))
            else:
                out.append("%s (%d):" % (key, len(paths)))
                out.extend("  " + path for path in paths)
        shown = "\n".join(out) + "\n"
    except Exception:
        return runner.raw_fallback(result)
    return runner.deliver_listing(
        cmd, result, shown, config, strategy="git.status", internal_format=True,
        omitted=any(len(paths) > 200 for paths in groups.values()),
    )


def _log(rest, config):
    cmd = ["git", "log"] + rest
    if any(arg.partition("=")[0] in _LOG_PASSTHROUGH for arg in rest):
        return runner.run_passthrough(cmd)
    result = runner.execute(cmd)
    if result.returncode != 0:
        return _failure(cmd, result, config)
    shown = runner._strip_ansi(result.stdout) if "\x1b" in result.stdout else None
    return runner.deliver_listing(cmd, result, shown, config, strategy="git.log")


def _branch(rest, config):
    if not rest or all(arg in BRANCH_READ_ONLY for arg in rest):
        return runner.run_passthrough(["git", "branch"] + rest)
    cmd = ["git", "branch"] + rest
    result = runner.execute(cmd)
    if result.returncode != 0:
        return _failure(cmd, result, config)
    try:
        print("ok")
        runner.record_compacted(cmd, result, "ok", "git.branch")
        return 0
    except Exception:
        return runner.raw_fallback(result)


def _mutating(sub, rest, config):
    cmd = ["git", sub] + rest
    result = runner.execute(cmd)
    if result.returncode != 0:
        return _failure(cmd, result, config)
    try:
        if sub == "commit":
            rev = runner.execute(["git", "rev-parse", "--short", "HEAD"])
            if rev.returncode == 0:
                text = "ok %s" % rev.stdout.strip()
                print(text)
                runner.record_compacted(cmd, result, text, "git.mutating")
                return 0
        print("ok")
        runner.record_compacted(cmd, result, "ok", "git.mutating")
        return 0
    except Exception:
        return runner.raw_fallback(result)


def _rev_parse(rest, config):
    return runner.run_passthrough(["git", "rev-parse"] + rest)


def run(args, config):
    if not args:
        return runner.run_passthrough(["git"])
    sub = args[0]
    rest = args[1:]
    if sub == "status":
        return _status(rest, config)
    if sub == "log":
        return _log(rest, config)
    if sub == "branch":
        return _branch(rest, config)
    if sub == "rev-parse":
        return _rev_parse(rest, config)
    if sub in {"add", "commit", "push", "pull", "fetch"}:
        return _mutating(sub, rest, config)
    return runner.run_passthrough(["git"] + args)
