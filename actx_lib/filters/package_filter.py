from actx_lib import runner


def _run_compact(args, config, parser=None):
    cmd = list(args)
    result = runner.execute(cmd)

    def compact(process):
        if parser is not None and process.returncode == 0 and process.stdout:
            return parser(process.stdout)
        return None

    return runner.compacted_result(
        cmd, result, config, compact, strategy="package",
    )


def _is_rule_line(line):
    stripped = line.strip()
    return stripped and set(stripped) <= {"-", " "}


def compact_pip(text):
    lines = text.split("\n")
    if len(lines) >= 2 and lines[0].split()[:2] == ["Package", "Version"]:
        if _is_rule_line(lines[1]):
            del lines[1]
    return "\n".join(lines)


_UV_SPINNER_CHARS = set("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")


def compact_uv_run(text):
    out = []
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped[:1] in _UV_SPINNER_CHARS:
            continue
        out.append(line)
    while out and out[-1].strip() == "":
        out.pop()
    return "\n".join(out)


def compact_pnpm_list(text):
    legend = "Legend: production dependency, optional only, dev only"
    return text.removeprefix(legend + "\n\n")


def compact_npm_install(text):
    return "\n".join(
        line for line in text.split("\n") if line.strip() != "run `npm fund` for details"
    )


def run_pip(args, config):
    if args and args[0] == "install":
        return _run_compact(["pip"] + args, config)
    return _run_compact(["pip"] + args, config, compact_pip)


def run_uv(args, config):
    if args and args[0] == "run":
        # Child stdout shares this pipe and can start with any uv-like prefix.
        return _run_compact(["uv"] + args, config)
    if args and args[0] == "pip" and len(args) >= 2 and args[1] == "install":
        return _run_compact(["uv"] + args, config, compact_uv_run)
    return runner.run_passthrough(["uv"] + args)


def run_npm(args, config):
    if not args:
        return runner.run_passthrough(["npm"] + args)
    if args[0] in ("list", "ls"):
        return _run_compact(["npm"] + args, config)
    if args[0] in ("install", "ci"):
        return _run_compact(["npm"] + args, config, compact_npm_install)
    return runner.run_passthrough(["npm"] + args)


def run_pnpm(args, config):
    if not args:
        return runner.run_passthrough(["pnpm"] + args)
    if args[0] in ("list", "ls"):
        return _run_compact(["pnpm"] + args, config, compact_pnpm_list)
    if args[0] in ("install", "ci"):
        return _run_compact(["pnpm"] + args, config, compact_npm_install)
    return runner.run_passthrough(["pnpm"] + args)
