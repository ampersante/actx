"""Listing summaries for ls, gls and find."""

import os

from actx_lib import runner


_FIND_PASSTHROUGH = {
    "-print0", "-printf", "-ls", "-delete", "-exec", "-execdir",
    "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
}
_LS_FLAGS = {
    "-l", "-a", "-la", "-al", "-lh", "-lah", "-ahl", "-hal", "-hla", "-alh",
    "-1", "-F",
}


def run_ls(args, config, head="ls"):
    """ls and gls share the listing presentation."""
    cmd = [head] + args
    if any(arg.startswith("-") for arg in args):
        if all(arg in _LS_FLAGS or not arg.startswith("-") for arg in args):
            if sum(1 for arg in args if not arg.startswith("-")) <= 1:
                return runner.run_lossless(cmd, config, strategy="ls")
        return runner.run_passthrough(cmd)
    if len(args) > 1:
        return runner.run_passthrough(cmd)

    cmd = [head, "-1"] + args
    result = runner.execute(cmd)
    path = args[0] if args else "."
    if result.returncode:
        return runner.deliver_listing(cmd, result, None, config, strategy="ls")
    try:
        output, omitted = _ls_view(result.stdout, path, config.get("ultra_compact"))
    except Exception:
        output, omitted = None, False
    return runner.deliver_listing(cmd, result, output, config, strategy="ls", omitted=omitted)


def _ls_view(stdout, path, compact):
    if not os.path.isdir(path):
        return None, False
    entries = stdout.removesuffix("\n").split("\n") if stdout else []
    if len(entries) > 30:
        return None, True
    dirs = []
    files = []
    for entry in entries:
        pathname = os.path.join(path, entry)
        if not entry or not os.path.lexists(pathname):
            return None, False
        (dirs if os.path.isdir(pathname) else files).append(entry)
    shown = sorted(dirs) + sorted(files)
    label = "%s/ (%d)" % (path.rstrip("/"), len(entries))
    if compact and all(not any(char.isspace() for char in entry) for entry in shown):
        return label + (": " + " ".join(shown) if shown else "") + "\n", False
    return "\n".join([label, *("  " + entry for entry in shown)]) + "\n", False


def run_find(args, config):
    cmd = ["find"] + args
    if any(arg in _FIND_PASSTHROUGH for arg in args):
        return runner.run_passthrough(cmd)
    result = runner.execute(cmd)
    stdout = result.stdout
    if result.returncode or len(stdout) <= 200:
        return runner.deliver_listing(cmd, result, None, config, strategy="find")
    try:
        output, omitted = _find_view(stdout)
    except Exception:
        output, omitted = None, False
    return runner.deliver_listing(cmd, result, output, config, strategy="find", omitted=omitted)


def _find_view(stdout):
    dirs = {}
    for line in stdout.removesuffix("\n").split("\n"):
        dirname, basename = os.path.split(line)
        if not basename or os.path.join(dirname, basename) != line:
            return None, False
        dirs.setdefault(dirname, []).append(basename)

    if len(dirs) > 200 or any(len(names) > 10 for names in dirs.values()):
        return None, True
    output = []
    for dirname, names in dirs.items():
        output.append("%s (%d):" % (dirname, len(names)))
        output.extend("  " + name for name in sorted(names))
    return "\n".join(output) + "\n", False


def run_gls(args, config):
    return run_ls(args, config, head="gls")
