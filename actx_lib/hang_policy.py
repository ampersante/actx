"""Hang policy: reasons to refuse capture, timeout classes, prompt detection.

Pure data + argv-token predicates; no execution, no shell. Token equality
only (no substrings), like the tail -f precedent in rewriter.py.
Timeouts come from ~/.config/actx/config.json "timeouts": default_s (600)
for the general class, generous_s (1800) for known long builders; defaults
live in config.DEFAULT_CONFIG.
"""

from actx_lib import cli_families

_REASON_PRIORITY = {"stream": 0, "unknown": 1, "interactive": 2, "protected": 3}

# Flags that make a command stream forever (exact tokens).
_STREAM_FLAGS = frozenset({"-f", "--follow"})

# kubectl watch flags after get/events (N-F4): `kubectl get pods -w` streams
# until interrupted - a guaranteed 600s hang under the default timeout.
_KUBECTL_WATCH_FLAGS = frozenset({"-w", "--watch", "--watch-only"})

# kubectl object types whose payloads are secret-bearing (N-F3a): base64
# secret values carry no pattern words, so redaction cannot catch them -
# the only safe verdict is never-wrap (exit 125, nothing captured).
_KUBECTL_PROTECTED_TYPES = frozenset({"secret", "secrets", "configmap", "configmaps", "cm"})
_KUBECTL_RESOURCE_SELECTORS = frozenset({"-f", "--filename", "-k", "--kustomize"})
_KUBECTL_NONSTANDARD_STREAM_FLAGS = frozenset({
    "--request-timeout", "--subresource", "--profile",
})
_TRUE_BOOL_VALUES = frozenset({"1", "t", "T", "true", "True", "TRUE"})
_FALSE_BOOL_VALUES = frozenset({"0", "f", "F", "false", "False", "FALSE"})

_LOGIN_HEADS = frozenset({
    "wrangler", "railway", "gcloud", "vercel", "netlify", "supabase",
    "flyctl", "fly",
})
# Interactive SQL/warehouse REPLs. TK-43 (N-F15): snowsql/databricks make
# the PRD never-wrap fixation mechanical. sqlite3 leaves the set for the
# db+SQL batch form via the positional-count rule in _is_repl.
_REPL_HEADS = frozenset(
    {"psql", "sqlite3", "duckdb", "mongosh", "snowsql", "databricks"}
)
# run/attach/logs stream; channel/upgrade/downgrade are long interactive
# prompts (TK-42: never-wrap so they cannot stall a wrapped session).
_FLUTTER_STREAM_SUBS = frozenset({
    "run", "attach", "logs", "channel", "upgrade", "downgrade",
})

# Known long builders: generous timeout instead of the default one.
_LONG_OPS = (
    ("flutter", "build"),
    ("xcodebuild",),
    ("cargo", "build"),
    ("go", "build"),
    ("npm", "install"),
    ("npm", "ci"),
    ("pnpm", "install"),
    ("pnpm", "ci"),
    ("pip", "install"),
    ("uv", "pip", "install"),
    ("docker", "build"),
    # Detached `docker compose up -d` (generous via _is_generous). Only
    # covers the flag-less form: compose-level flags (docker compose
    # -f x.yml up -d) defeat a prefix match, so H-F12 adds the dedicated
    # _is_docker_compose_long predicate below for the flag-full forms.
    ("docker", "compose", "up"),
    ("pytest",),
    ("cargo", "test"),
    ("go", "test"),
    ("swift", "build"),
    ("swift", "test"),
    ("pod", "install"),
    ("./gradlew",),
    ("flutter", "pub", "get"),
    ("dart", "pub", "get"),
    ("flutter", "test"),
    ("dart", "test"),
    # Data stack (TK-43): terraform plan walks providers/state and dbt
    # run/test/build compile+execute whole projects - known long builders.
    ("terraform", "plan"),
    ("dbt", "run"),
    ("dbt", "test"),
    ("dbt", "build"),
)

# Interactive confirmation prompts looked for in command output.
_PROMPT_PATTERNS = (
    "[y/n]", "[Y/n]", "[Y/N]",
    "(yes/no)",
    "Proceed?", "Continue?",
    "Press any key",
)


def _is_tail(argv):
    return argv[0] == "tail" and any(
        tok == "-f" or tok == "--follow" or tok.startswith("--follow=")
        for tok in argv[1:]
    )


def _is_kubectl(argv):
    if argv[0] != "kubectl" or len(argv) < 2:
        return None
    # TK-40: effective tokens (head dropped, -n prod / --namespace=prod /
    # -A skipped via cli_families.effective_verbs - one skip-logic source).
    # TK-63: the other valued globals of `kubectl options` are skipped too,
    # and the verb is the first non-flag effective token, so a watch flag
    # before the verb (`kubectl --watch get pods`) still counts.
    tokens = cli_families.effective_verbs(
        argv, cli_families.KUBECTL_HANG_VALUE_FLAGS
    )
    verb_idx = next(
        (i for i, t in enumerate(tokens or ()) if not t.startswith("-")), None
    )
    if verb_idx is None:
        return None
    verb = tokens[verb_idx]
    operands = tokens[verb_idx + 1:]
    if verb in ("port-forward", "attach"):
        return "interactive" if verb == "attach" else "unknown"
    if verb == "logs":
        return "stream" if any(t in _STREAM_FLAGS for t in operands) else None
    # Manual capture has no admission proof for arbitrary options. Any
    # remaining positional could be the type after an unrecognised option.
    if verb in ("get", "describe") and any(
        _protected_kubectl_type((t,)) for t in operands if not t.startswith("-")
    ):
        return "protected"  # N-F3a: base64 values dodge pattern redaction
    if verb in ("get", "events") and any(t in _KUBECTL_WATCH_FLAGS for t in tokens):
        return "stream"
    return None


def _docker_subcommand_index(rest):
    """Index in `rest` of the first token after docker's global options
    (cli_families.DOCKER_GLOBAL_* tables, exact tokens and `=` forms), or
    None when nothing follows them."""
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in cli_families.DOCKER_GLOBAL_BOOL_FLAGS:
            i += 1
        elif tok in cli_families.DOCKER_GLOBAL_VALUE_FLAGS:
            i += 2
        elif "=" in tok and tok.split("=", 1)[0] in cli_families.DOCKER_GLOBAL_VALUE_FLAGS:
            i += 1
        else:
            return i
    return None


def _is_docker(argv):
    if argv[0] != "docker" or len(argv) < 2:
        return None
    rest = argv[1:]
    if "compose" in rest:
        # Subcommand may sit behind global flags and compose-level flags
        # (docker --context x compose up, docker compose -f stack.yml up).
        after = rest[rest.index("compose") + 1:]
        if "attach" in after:
            return "interactive"
        if "up" in after:
            # detached form terminates; anything else streams
            return None if any(t in ("-d", "--detach") for t in after) else "unknown"
        for idx, tok in enumerate(after):
            if tok == "logs":
                # N-F5: RO ("compose", "logs") must not hang the wrapper;
                # plain `compose logs` terminates, -f/--follow streams.
                # Only flags AFTER the logs token count: a compose-level
                # `-f x.yml` before it is a file flag, not --follow.
                return "stream" if any(t in _STREAM_FLAGS for t in after[idx + 1:]) else None
        return None
    # TK-63: the subcommand sits after docker's global options
    # (`docker -H x logs -f c`); -f/--follow count only after `logs`.
    sub_idx = _docker_subcommand_index(rest)
    if sub_idx is None:
        return None
    sub = rest[sub_idx]
    after = rest[sub_idx + 1:]
    if sub == "logs":
        return "stream" if any(t in _STREAM_FLAGS for t in after) else None
    if sub == "stats":
        return None if "--no-stream" in after else "stream"
    if sub == "attach":
        return "interactive"
    return None


def _is_wrangler_tail(argv):
    return argv[0] == "wrangler" and len(argv) >= 2 and argv[1] == "tail"


def _is_cloud_stream(argv):
    """Cloud-family stream/secret verbs (TK-39): skip the family's boolean
    global flags and value-flags-with-values (cli_families.effective_verbs -
    one skip-logic source), then a stream_specs prefix must match exactly.
    Covers `railway logs -f`, `vercel logs --follow`, `helm get values`
    (TK-40: deployed values are the standard home of credentials) and the
    env/variables/secret verbs of every family (Q2: never-wrap, exit 125).
    Logins and `wrangler tail` are kept in their dedicated predicates above -
    the table does not duplicate them."""
    verbs = cli_families.effective_verbs(argv)
    if verbs is None:
        return None
    return max((reason for seq, reason in cli_families.FAMILIES[argv[0]]["stream_specs"].items()
                if tuple(verbs[:len(seq)]) == seq), key=_REASON_PRIORITY.__getitem__, default=None)


def _is_jest_vitest_watch(argv):
    """TK-55: jest/vitest watch modes stream forever — never_wrap.
    jest watches only under --watch/--watchAll; vitest watches on bare
    invocation and the `watch` subcommand (`vitest run` is the CI form)."""
    head = argv[0]
    if head == "jest":
        return any(t in ("--watch", "--watchAll", "--watch-all")
                   for t in argv[1:])
    if head == "vitest":
        if len(argv) == 1 or argv[1] == "watch":
            return True
        return "--watch" in argv[1:]
    return False


def _is_watch_fuzz_debug(argv):
    """TK-55: watch/fuzz/debugger-attach flags on rewritten heads stream
    forever or wait for a debugger — never_wrap (jest/vitest watch live in
    their own predicate above)."""
    head = argv[0]
    rest = argv[1:]
    if head == "tsc":
        # tsc strips 1-2 dashes, case-insensitive; -w is the short form.
        return "unknown" if any(t.lower().lstrip("-") in ("watch", "w") for t in rest) else None
    if head == "ruff":
        return "unknown" if "--watch" in rest else None
    if head == "go":
        for tok in rest:
            name = tok.lstrip("-").split("=", 1)[0]
            if name.startswith("test."):
                name = name[5:]
            if name == "fuzz":
                return "unknown"
        return None
    if head == "vitest":
        for tok in rest:
            name = tok.split("=", 1)[0]
            if name in ("--inspect", "--inspect-brk", "--api",
                        "--browser") or name.startswith("--browser."):
                return "interactive"
        return None
    if head == "pytest":
        return "interactive" if "--pdb" in rest else None
    return None


def _is_gh(argv):
    """TK-55: `gh pr checks <N> --watch` streams until checks finish, but the
    positional PR number sits between the verb and the flag, which the
    prefix-based FAMILIES stream_specs cannot express — the flag is matched
    anywhere after the ("pr", "checks") prefix instead."""
    verbs = cli_families.effective_verbs(argv)
    if not verbs or list(verbs[:2]) != ["pr", "checks"]:
        return False
    return "--watch" in verbs[2:]


def _is_redis_monitor(argv):
    return argv[0] == "redis-cli" and any(
        tok.upper() == "MONITOR" for tok in argv[1:]
    )


def _is_flutter(argv):
    if argv[0] != "flutter" or len(argv) < 2:
        return None
    sub = argv[1]
    if sub in _FLUTTER_STREAM_SUBS:
        return "stream" if sub == "logs" else "interactive"
    if sub == "emulators":
        return "unknown" if "--launch" in argv[2:] else None
    if sub == "doctor":
        return "interactive" if "--android-licenses" in argv[2:] else None
    return None


def _is_login(argv):
    if argv[0] in _LOGIN_HEADS and len(argv) >= 2 and argv[1] == "login":
        return True
    return (
        argv[0] == "gcloud" and len(argv) >= 3
        and argv[1] == "auth" and argv[2] == "login"
    )


def _is_repl(argv):
    if argv[0] not in _REPL_HEADS:
        return False
    rest = argv[1:]
    if not rest:
        return True
    if "-c" in rest:
        return False
    positional = [tok for tok in rest if not tok.startswith("-")]
    if not positional:
        return False
    if argv[0] == "sqlite3" and len(positional) >= 2:
        # H-F3/N-F6 (TK-43): `sqlite3 <db> "<SQL>"` runs one batch and
        # exits - not a REPL (pinned change of the pre-TK-43 behavior;
        # bare `sqlite3 <db>` below stays a REPL).
        return False
    return True


def _is_swift(argv):
    """swift repl is a REPL; swift run launches the built executable - both
    interactive (TK-42). `swift build/test` stay on the generous builder
    class via _LONG_OPS."""
    if argv[0] != "swift" or len(argv) < 2:
        return False
    if argv[1] == "repl":
        return "-c" not in argv[2:]
    return argv[1] == "run"


def _is_xcodebuild_interactive(argv):
    """Bare xcodebuild (including no arguments at all - no -scheme/
    -destination) builds the default scheme and can stall on interactive
    signing prompts; -allowProvisioningUpdates talks to Apple's signing UI.
    Never-wrap both (TK-42)."""
    if argv[0] != "xcodebuild":
        return False
    rest = argv[1:]
    if "-allowProvisioningUpdates" in rest:
        return True
    return "-scheme" not in rest and "-destination" not in rest


_NEVER_WRAP_RULES = (
    (_is_tail, "stream"),
    (_is_kubectl, None),
    (_is_docker, None),
    (_is_wrangler_tail, "stream"),
    (_is_redis_monitor, "protected"),
    (_is_flutter, None),
    (_is_login, "interactive"),
    (_is_repl, "interactive"),
    (_is_swift, "interactive"),
    (_is_xcodebuild_interactive, "interactive"),
    (_is_cloud_stream, None),
    (_is_gh, "stream"),
    (_is_jest_vitest_watch, "unknown"),
    (_is_watch_fuzz_debug, None),
)


def _legacy_reason(argv):
    best = None
    for check, fixed_reason in _NEVER_WRAP_RULES:
        result = check(argv)
        if result:
            reason = fixed_reason or result
            if best is None or _REASON_PRIORITY[reason] > _REASON_PRIORITY[best]:
                best = reason
    return best


def _protected_kubectl_type(operands):
    if not operands:
        return False
    # kubectl accepts TYPE [NAME ...], TYPE[,TYPE...] and TYPE/NAME pairs.
    # After the first operand, a plain word is a name, not a resource kind.
    selectors = [operands[0], *(word for word in operands[1:] if "/" in word)]
    return any(
        selector.partition("/")[0].partition(".")[0].lower() in _KUBECTL_PROTECTED_TYPES
        for word in selectors for selector in word.split(",")
    )


def _kubectl_get_target_shape(operands):
    if not operands or not all(operands):
        return False
    first, *names = operands
    if "/" in first:
        return all(word.count("/") == 1 and all(word.split("/")) and "," not in word
                   for word in operands)
    return all(first.split(",")) and all("/" not in name and "," not in name for name in names)


def matched_stream_reason(head, verbs, options, operands):
    """Use the admitted grammar's verbs, option ownership, and operands.

    Each option is (verb depth, declared flag, spelling, separate value).
    Only a stream in this result qualifies for automatic client deferral.
    """
    if head == "docker" and verbs in (["logs"], ["compose", "logs"]):
        if any(depth != len(verbs) or flag == "--until" for depth, flag, _, _ in options):
            return "unknown"
        if any(flag in _STREAM_FLAGS for _, flag, _, _ in options):
            if verbs == ["compose", "logs"] or len(operands) == 1 and operands[0]:
                return "stream"
            return "unknown"
        return None

    if head != "kubectl":
        return None
    if verbs in (["get"], ["describe"]) and _protected_kubectl_type(operands):
        return "protected"

    flags = {flag for _, flag, _, _ in options}
    if verbs in (["get"], ["events"]) and flags & _KUBECTL_WATCH_FLAGS:
        if flags & (_KUBECTL_RESOURCE_SELECTORS | _KUBECTL_NONSTANDARD_STREAM_FLAGS):
            return "unknown"
        if verbs == ["get"] and not _kubectl_get_target_shape(operands):
            return "unknown"
        return "stream"

    if verbs == ["logs"]:
        return _kubectl_follow_reason(options, operands, flags)
    return None


def _kubectl_follow_reason(options, operands, flags):
    # The admission grammar carries family-wide -f as a file option. The
    # logs subcommand owns a boolean -f, so a separately consumed value
    # belongs to the operands in that subcommand.
    enabled = False
    target_count = len(operands)
    for depth, flag, spelling, value in options:
        if flag not in _STREAM_FLAGS:
            continue
        if depth != 1:
            return "unknown"
        if spelling == flag:
            enabled = True
            target_count += bool(value)
        elif spelling.startswith(flag + "="):
            attached = spelling.split("=", 1)[1]
            if attached not in _TRUE_BOOL_VALUES and attached not in _FALSE_BOOL_VALUES:
                return "unknown"
            enabled = attached in _TRUE_BOOL_VALUES
        else:
            return "unknown"
    if not enabled:
        return None
    if flags & ((_KUBECTL_RESOURCE_SELECTORS - {"-f"}) | _KUBECTL_NONSTANDARD_STREAM_FLAGS):
        return "unknown"
    if 1 <= target_count <= 2 or flags & {"-l", "--selector"}:
        return "stream"
    return "unknown"


def _is_docker_compose_long(argv):
    """H-F12: `up`/`build` after the `compose` token -> long builder.
    Covers the detached/flag-full forms (`docker compose -f x.yml up -d`,
    `docker --context prod compose build`) that the prefix-based _LONG_OPS
    entry ("docker", "compose", "up") cannot match; that entry still covers
    the flag-less `docker compose up -d`. Never-wrap (streaming compose up)
    is decided earlier in _classify, so this only widens the timeout."""
    if argv[0] != "docker" or len(argv) < 2:
        return False
    rest = argv[1:]
    if "compose" not in rest:
        return False
    after = rest[rest.index("compose") + 1:]
    return any(tok in ("up", "build") for tok in after)


def _is_generous(argv):
    for prefix in _LONG_OPS:
        if argv[: len(prefix)] == list(prefix):
            return True
    return _is_docker_compose_long(argv)


def _classify(argv):
    if not argv:
        return "default"
    if any(check(argv) for check, _ in _NEVER_WRAP_RULES):
        return "never_wrap"
    if _is_generous(argv):
        return "generous"
    return "default"


def _normalized_argv(argv):
    argv = list(argv)
    while (split := cli_families.run_prefix_split(argv)) is not None:
        argv = split[0]
    if argv:
        argv[0] = cli_families.head_key(argv[0])
    return argv


def never_wrap_reason(argv):
    """Tell why the manual capture policy refuses this exec-array, if it does."""
    try:
        argv = _normalized_argv(argv)
        return _legacy_reason(argv) if argv else None
    except Exception:
        return None


def classify(argv):
    """Return "never_wrap", "generous" or "default" for an exec-array.

    argv[0] of the internal copy is normalised by cli_families.head_key
    (TK-61) before any predicate runs, so `/usr/bin/docker logs -f`
    classifies exactly like `docker logs -f`. A run-prefix (`uv run …`,
    cli_families.run_prefix_split, as rewriter.output_class) is unwrapped
    first and the inner command's class is returned (TK-63)."""
    try:
        return _classify(_normalized_argv(argv))
    except Exception:
        return "default"


def is_interactive_prompt(text):
    """True when output looks like it is waiting for an interactive answer."""
    if not text:
        return False
    try:
        lowered = text.lower()
        return any(pattern.lower() in lowered for pattern in _PROMPT_PATTERNS)
    except Exception:
        return False
