"""actx security gate - T5: supply chain & package lifecycle security
(TK-59 split).

TK-77 covers explicit install sources and registry operands.
"""

from collections import deque
import os
import re

from .common import (
    ConfirmationFacts, SecurityDecision, _confirmed_asks, _literal_operation,
    _operation_tokens, _record_ask, _unwrap_tokens,
)



# ----------------------------------------------------------------------
# T5: Supply Chain & Package Lifecycle Security
# ----------------------------------------------------------------------

# Install-class verbs of the JS package managers (npm/pnpm/yarn/bun):
# bare `install`, short `i`, tarball/git-URL forms all land here.
_T5_JS_INSTALL_VERBS = frozenset({"install", "add", "i", "ci", "update", "upgrade"})
_T5_JS_HEADS = frozenset({"npm", "pnpm", "yarn", "bun", "bun-clean"})
_T5_NPM_INSTALL_ALIASES = frozenset({
    "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
})
_T5_JS_VALUE_OPTIONS = frozenset({
    "--cache", "--config", "--cwd", "--filter", "--global-dir", "--prefix",
    "--registry", "-registry", "--store-dir", "--userconfig", "-C", "-F",
})
_T5_NPM_VALUE_OPTIONS = _T5_JS_VALUE_OPTIONS | {"--workspace", "-w"}
_NPM_EXEC_VALUE_OPTIONS = _T5_NPM_VALUE_OPTIONS | {
    "--package", "--call", "-c", "--script-shell", "--globalconfig", "--loglevel", "--tag", "--scope",
}
_NPX_EXEC_VALUE_OPTIONS = _NPM_EXEC_VALUE_OPTIONS | {"-p", "--shell", "--npm", "--node-arg", "-n"}
_RE_NPM_YES = re.compile(r"((?:(?i:no-))*)(?:yes|ye|y)$")
# nopt expands a single-dash group of documented single-letter shorthands.
_NPM_BOOL_SHORTS = frozenset("afglpSBDEOPvydqsnhH?")
_BUN_INIT_REACT = frozenset({"--react", "-r", "--react=tailwind", "--react=shadcn"})
_INSECURE_SCHEMES = ("http://", "git://", "git+http://", "git+git://")
_RE_INSECURE_NAMED_SOURCE = re.compile(
    r"^[^=]+?@\s*(?:git\+)?(?:http|git)://", re.IGNORECASE,
)
_T5_PYTHON_INDEX_OPTIONS = frozenset({
    "--extra-index-url", "--index-url", "--default-index", "--index",
    "--find-links", "-i", "-f",
})
_PIP_DISPLAY_FLAGS = frozenset({"--verbose", "--quiet", "--no-color", "--disable-pip-version-check"})
_PIP_HELP_FLAGS = frozenset({"--h", "--he", "--hel", "--help"})
_RE_PYTHON_EXECUTABLE = re.compile(r"python(?:\d+(?:\.\d+)?)?")


def _first_positional(tokens: list[str], start: int = 1, value_options=()):
    """Index of the first non-flag token at/after ``start`` (None when absent)."""
    while start < len(tokens):
        if not tokens[start].startswith("-"):
            return start
        start += 2 if tokens[start] in value_options else 1
    return None


def _pip_install_help(argv):
    """pip's optparse help exits before installation; unknown arity keeps the ask."""
    # python -m pip can load a project-local module before parsing --help.
    if not argv or argv[0] not in ("pip", "pip3"):
        return False
    vi = _first_positional(argv)
    if vi is None or argv[vi] != "install":
        return False
    if any(
        arg not in _PIP_DISPLAY_FLAGS and not re.fullmatch(r"-[qv]+", arg)
        for arg in argv[1:vi]
    ):
        return False
    for arg in argv[vi + 1:]:
        if arg in _PIP_HELP_FLAGS:
            return True
        if re.fullmatch(r"-[qvUIh]+", arg):
            if "h" in arg:
                return True
        elif arg.startswith("-") and arg not in _PIP_DISPLAY_FLAGS:
            return False  # includes `--` and value-taking options
    return False


def _yarn_why(argv):
    # Yarn Classic's --cwd takes a directory; on a proven why path a
    # later `dlx` is an operand of the query.
    i = 1
    while i < len(argv):
        token = argv[i]
        if token == "--cwd" and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
            i += 2
        elif token.startswith("--cwd="):
            i += 1
        else:
            return token == "why"
    return False


def _npm_exec_explicit_yes(args: list[str], *, npx: bool = False) -> bool:
    """The explicit yes config on the exec invocation. npx inserts `--`
    before its first tool operand; npm parses options through its `--`."""
    value_options = _NPX_EXEC_VALUE_OPTIONS if npx else _NPM_EXEC_VALUE_OPTIONS
    verb = None
    enabled = False
    reporting = set()
    pending = deque(args)
    while pending:
        token = pending.popleft()
        if len(token) >= 2 and not token.strip("-"):
            if verb is None and pending:
                verb = pending[0]
            break
        if not token.startswith("-") or token == "-":
            if npx:
                break
            if verb is None:
                verb = token
                if verb not in {"exec", "x"}:
                    return False
            continue
        option, equals, value = token.partition("=")
        if option in value_options:
            if not equals and pending:
                pending.popleft()
            continue
        name = option.lstrip("-")
        if (option.startswith("-") and not option.startswith("--") and len(name) > 1
                and set(name) <= _NPM_BOOL_SHORTS):
            # nopt expands a cluster before resolving each boolean. The
            # attached value, if present, belongs to the final shorthand.
            pending.appendleft("-" + name[-1] + equals + value)
            pending.extendleft("-" + ch for ch in reversed(name[:-1]))
            continue
        report = name.removeprefix("no-")
        if report in {"version", "v", "usage", "help", "h", "H", "?"}:
            report = "version" if report in {"version", "v"} else "usage"
            if not equals and pending and pending[0] in {"true", "false"}:
                value = pending.popleft()
            if not name.startswith("no-") and value in {"", "true"}:
                reporting.add(report)
            else:
                reporting.discard(report)
            continue
        if name in {"no", "n"} or (npx and name == "no-install"):
            name = "no-yes"
        match = _RE_NPM_YES.fullmatch(name)
        if match:
            # npx rewrites -y=value into --yes plus a positional argument.
            if npx and name == "y" and equals:
                enabled = True
                break
            if not equals and (not npx or name not in {"yes", "y"}) and pending:
                if pending[0] in {"true", "false", "null"}:
                    value = pending.popleft()
            negated = match[1].count("-") % 2 == 1
            enabled = value != "null" and ((value != "false") != negated)
    return enabled and not reporting and (npx or verb in {"exec", "x"})


_PROJECT_LOCKS = {
    "npm": (("package.json",), ("package-lock.json", "npm-shrinkwrap.json")),
    "pnpm": (("package.json",), ("pnpm-lock.yaml",)),
    "yarn": (("package.json",), ("yarn.lock",)),
    "bun": (("package.json",), ("bun.lock", "bun.lockb")),
    "uv": (("pyproject.toml",), ("uv.lock",)),
    "flutter": (("pubspec.yaml",), ("pubspec.lock",)),
    "dart": (("pubspec.yaml",), ("pubspec.lock",)),
    "pod": (("Podfile",), ("Podfile.lock",)),
}
_FROZEN_FORMS = {
    ("npm", "ci"), ("npm", "ci", "--ignore-scripts"),
    ("pnpm", "install", "--frozen-lockfile"), ("bun", "install", "--frozen-lockfile"),
    ("yarn", "install", "--frozen-lockfile"), ("yarn", "--frozen-lockfile"),
    ("uv", "sync", "--locked"), ("uv", "sync", "--frozen"),
    ("flutter", "pub", "get", "--enforce-lockfile"),
    ("dart", "pub", "get", "--enforce-lockfile"), ("pod", "install", "--deployment"),
}
_FROZEN_ALTERNATIVES = {
    ("npm", "install"): ("npm", "ci"),
    ("pnpm", "install"): ("pnpm", "install", "--frozen-lockfile"),
    ("bun", "install"): ("bun", "install", "--frozen-lockfile"),
    ("yarn",): ("yarn", "install", "--frozen-lockfile"),
    ("yarn", "install"): ("yarn", "install", "--frozen-lockfile"),
    ("uv", "sync"): ("uv", "sync", "--locked"),
    ("flutter", "pub", "get"): ("flutter", "pub", "get", "--enforce-lockfile"),
    ("dart", "pub", "get"): ("dart", "pub", "get", "--enforce-lockfile"),
    ("pod", "install"): ("pod", "install", "--deployment"),
}
_RE_LOCAL_NPM_TOOL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")


def _supply_ask(reason, family, index=1, *, literal_argv=None, public_reason=None):
    asks = []
    decision = SecurityDecision("ask", reason, "T5_SUPPLY_CHAIN")
    words = tuple(literal_argv or ())
    facts = ConfirmationFacts(family)
    if family == "F7" and words:
        if words == ("yarn", "install", "--immutable"):
            facts = ConfirmationFacts("F7", "immutable", project_files=_PROJECT_LOCKS["yarn"], executable="yarn")
        elif words in _FROZEN_FORMS:
            facts = ConfirmationFacts("F7", "frozen", project_files=_PROJECT_LOCKS[words[0]], executable=words[0])
        elif words in _FROZEN_ALTERNATIVES:
            facts = ConfirmationFacts("F7", alternative=_FROZEN_ALTERNATIVES[words])
    elif family == "F8" and words:
        if words[0] in {"pip", "pip3"}:
            args = words[1:]
        elif _RE_PYTHON_EXECUTABLE.fullmatch(words[0]) and words[1:3] == ("-m", "pip"):
            args = words[3:]
        else:
            args = ()
        if args in {
            ("install", "--require-hashes", "-r", "requirements.txt"),
            ("install", "-r", "requirements.txt", "--require-hashes"),
            ("install", "--require-hashes", "--requirement=requirements.txt"),
        }:
            facts = ConfirmationFacts("F7", "frozen", requirements="requirements.txt", executable=words[0])
    elif family == "F10" and words and _RE_LOCAL_NPM_TOOL.fullmatch(words[-1]) and words[:-1] in {
        ("npx", "-y"), ("npx", "--yes"), ("npm", "exec", "-y"), ("npm", "exec", "--yes"),
        ("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x"), ("bunx",),
    }:
        facts = ConfirmationFacts("F10", alternative=(f"./node_modules/.bin/{words[-1]}",))
    _record_ask(asks, decision, ("argument", index), rule="package " + family,
                public_reason=public_reason, facts=facts)
    return _confirmed_asks(asks)


def _check_uv_run_dependencies(tokens):
    """Confirm explicit uv overlays without claiming a locked-install remedy."""
    _unwrap_tokens(tokens)
    if not tokens.uv_dependencies:
        return None
    decision = SecurityDecision(
        "ask",
        "'uv run' explicitly requests additional package dependencies and requires human confirmation",
        "T5_SUPPLY_CHAIN",
    )
    facts = ConfirmationFacts("F8")
    asks = []
    for position in tokens.uv_dependencies:
        _record_ask(asks, decision, ("argument", position), rule="uv run dependencies", facts=facts)
    return _confirmed_asks(asks)


def _check_supply_chain(command: str, raw_tokens: list[str], *, literal_argv=None) -> SecurityDecision | None:
    """T5 supply-chain gate.

    Denies installs configured against unencrypted HTTP/git indexes.

    Asks (human confirmation) for auto-confirmed one-shot package execution:
    `npx -y/--yes <pkg>`, `pnpm dlx <pkg>`, `yarn dlx <pkg>` — these fetch and
    run an arbitrary package with no prompt, the exact supply-chain footgun
    T5 exists for.

    TK-51 (user policy 2026-09-05, "always ask"): every agent-driven package
    installation asks — npm/pnpm/yarn/bun install-class verbs (incl. bare
    `install` and bare `yarn` = yarn install), `npm exec -y`, `npm init|create
    <pkg>`, `yarn|pnpm create <pkg>`, `bunx`/`bun x` (bun has no interactive
    install prompt, so the bare-npx rationale below does not apply), `deno
    install|add|run npm:<pkg>`, pip/pip3/`python -m pip install`, `uv pip
    install|add|sync|tool install`, `flutter|dart pub get|add`, `pod install`,
    `dbt deps`. Build and test commands that merely resolve locked
    dependencies (cargo build, uv run, ./gradlew build) stay allow. Explicit
    uv run dependencies are checked separately. `install|add --dry-run`
    stays allow: lifecycle scripts are not executed.

    Bare npm exec/npx remain under client permissions. npm 11 may assume
    yes without a TTY or in CI; argv cannot prove that runtime context or
    whether the selected package is already available.
    """
    # Substring pre-filter (fast path): extended by TK-51 with the heads of
    # the always-ask install matrix ("bun" covers bunx; "dbt" keeps the dbt
    # deps row of the matrix reachable). Commands without any of these
    # substrings cannot match anything below.
    if "=" not in command and not any(
        h in command
        for h in ("pip", "uv", "npm", "pnpm", "yarn", "python", "npx",
                  "bun", "cargo", "flutter", "pod", "deno", "dart", "dbt")
    ):
        return None

    # Check for prefix environment variable registry overrides (PIP_INDEX_URL=http://, NPM_CONFIG_REGISTRY=http://)
    if "=" in command:
        for raw_tok in raw_tokens:
            if "=" in raw_tok and not raw_tok.startswith("-"):
                var_name, val = raw_tok.split("=", 1)
                var_upper = var_name.upper()
                if any(pkg_var in var_upper for pkg_var in ("PIP_INDEX", "PIP_EXTRA", "NPM_CONFIG_REGISTRY", "YARN_REGISTRY")):
                    val_lower = val.lower()
                    if val_lower.startswith(_INSECURE_SCHEMES):
                        return SecurityDecision(
                            decision="deny",
                            reason="Configuring unencrypted package index via environment variable is prohibited",
                            category="T5_SUPPLY_CHAIN",
                        )

    tokens = _unwrap_tokens(raw_tokens)
    if not tokens:
        return None

    head = os.path.basename(tokens[0])

    # npm exec/npx with explicit yes skip the installation prompt. A flag
    # passed to the invoked tool is outside npm's control options.
    if head == "npx" and _npm_exec_explicit_yes(_operation_tokens(raw_tokens)[1:], npx=True):
        return _supply_ask(
            "npx -y/--yes auto-installs and executes an arbitrary npm package, requiring human confirmation",
            "F10", literal_argv=literal_argv,
        )
    if (head in ("pnpm", "yarn") and "dlx" in tokens[1:]
            and (head != "yarn" or not _yarn_why(_literal_operation(raw_tokens, literal_argv)))):
        return _supply_ask(
            f"{head} dlx auto-installs and executes an arbitrary package, requiring human confirmation",
            "F10", tokens.index("dlx", 1) + 1, literal_argv=literal_argv,
        )

    # Insecure pip / uv install over plain HTTP or unencrypted git
    is_pip = (
        head in ("pip", "pip3")
        or head.startswith("python")
        or head == "uv"
    )
    if is_pip:
        if "install" in tokens or "add" in tokens or "ci" in tokens:
            for tok in tokens:
                tok_lower = tok.lower()
                if tok_lower.startswith(_INSECURE_SCHEMES) or _RE_INSECURE_NAMED_SOURCE.match(tok):
                    return SecurityDecision(
                        decision="deny",
                        reason="Installing packages from unencrypted HTTP/git endpoints is prohibited",
                        category="T5_SUPPLY_CHAIN",
                    )
                option, _, source = tok_lower.partition("=")
                attached_short_source = tok_lower[2:] if tok[:2] in ("-i", "-f") else ""
                if (option in _T5_PYTHON_INDEX_OPTIONS and source.startswith(_INSECURE_SCHEMES)) or (
                    attached_short_source.startswith(_INSECURE_SCHEMES)
                ):
                    return SecurityDecision(
                        decision="deny",
                        reason="Configuring unencrypted HTTP package index is prohibited",
                        category="T5_SUPPLY_CHAIN",
                    )

    # TK-51 requires confirmation for agent-driven installs. Explicit
    # dry runs keep their existing exception after the insecure-source check.
    dry_run = "--dry-run" in tokens[1:]
    if head in _T5_JS_HEADS:
        value_options = _T5_NPM_VALUE_OPTIONS if head == "npm" else _T5_JS_VALUE_OPTIONS
        vi = _first_positional(tokens, value_options=value_options)
        verb = tokens[vi] if vi is not None else None
        install_verbs = _T5_JS_INSTALL_VERBS
        if head == "npm":
            install_verbs = install_verbs | _T5_NPM_INSTALL_ALIASES
        legacy_install = head in ("npm", "pnpm", "yarn") and (
            install_verbs.intersection(tokens[1:]) or head == "yarn"
        )
        if verb in install_verbs or legacy_install:
            for tok in tokens:
                tok_lower = tok.lower()
                if (
                    tok_lower.startswith(_INSECURE_SCHEMES)
                    or "@http://" in tok_lower
                    or "@git://" in tok_lower
                    or _RE_INSECURE_NAMED_SOURCE.match(tok)
                ):
                    return SecurityDecision(
                        decision="deny",
                        reason="Installing packages from unencrypted HTTP/git endpoints is prohibited",
                        category="T5_SUPPLY_CHAIN",
                    )
                option, _, source = tok_lower.partition("=")
                if option in ("--registry", "-registry") and source.startswith(_INSECURE_SCHEMES):
                    return SecurityDecision(
                        decision="deny",
                        reason="Configuring unencrypted HTTP package registry is prohibited",
                        category="T5_SUPPLY_CHAIN",
                    )

        has_pkg_arg = _first_positional(tokens, vi + 1) is not None if vi is not None else False

        if verb in install_verbs and not dry_run:
            family = "F7"
            if any(arg in ("-g", "--global") or arg.startswith("--global=") for arg in tokens[1:]):
                family = "F9"
            elif has_pkg_arg or verb in {"add", "update", "upgrade"}:
                family = "F8"
            return _supply_ask(
                f"'{head} {verb}' installs packages from a registry; agent-driven installs always require human confirmation",
                family, vi + 1, literal_argv=literal_argv,
            )
        if head == "yarn" and vi is None and "--version" not in tokens[1:]:
            # Bare `yarn` (flags-only form included) equals `yarn install`.
            return _supply_ask(
                "Bare 'yarn' equals 'yarn install' and installs project packages, requiring human confirmation",
                "F7", literal_argv=literal_argv,
            )
        if head == "npm" and _npm_exec_explicit_yes(_operation_tokens(raw_tokens)[1:]):
            return _supply_ask(
                "npm exec -y/--yes auto-installs and executes an arbitrary npm package, requiring human confirmation",
                "F10", (vi or 1) + 1, literal_argv=literal_argv,
            )
        if verb in ("init", "create") and head in ("npm", "yarn", "pnpm") and has_pkg_arg:
            return _supply_ask(
                f"'{head} {verb} <pkg>' fetches and executes a create-* package, requiring human confirmation",
                "F11", vi + 1,
            )
        if head == "bun" and verb == "x" and has_pkg_arg:
            return _supply_ask(
                "'bun x <pkg>' auto-installs and executes an arbitrary package, requiring human confirmation",
                "F10", vi + 1, literal_argv=literal_argv,
            )
        if head == "bun" and verb == "init":
            args = _operation_tokens(raw_tokens)[vi + 1:]
            args = args[:args.index("--")] if "--" in args else args
            # Bun 1.4.5's React scaffold unconditionally launches bun
            # install after creating the template. Basic init checks the
            # manifest for missing dependencies, so argv alone is insufficient.
            if _BUN_INIT_REACT.intersection(args) and not {"-h", "--help"}.intersection(args):
                return _supply_ask(
                    "bun init with a React template installs project dependencies, requiring human confirmation",
                    "F11", vi + 1,
                )

    # bunx always asks: bun has no interactive install prompt, so the
    # bare-npx allow rationale (hang-policy timeout) does not apply (N-F7e).
    if head == "bunx":
        if _first_positional(tokens) is not None:
            return _supply_ask(
                "'bunx <pkg>' auto-installs and executes an arbitrary package without an interactive prompt, requiring human confirmation",
                "F10", literal_argv=literal_argv,
            )

    # deno: dependency additions and npm:-scheme one-shot execution
    if head == "deno":
        vi = _first_positional(tokens)
        if vi is not None:
            verb = tokens[vi]
            if verb in ("install", "add"):
                return _supply_ask(
                    f"'deno {verb}' fetches packages, requiring human confirmation", "F8", vi + 1,
                )
            if verb == "run" and any(t.startswith("npm:") for t in tokens[vi + 1:]):
                return _supply_ask(
                    "'deno run npm:<pkg>' fetches and executes an npm package, requiring human confirmation",
                    "F11", vi + 1,
                )

    # Python: pip / pip3 / python -m pip (roll-back of the v2.3.0 mutator
    # allow-list; user decision R2 2026-09-05)
    pip_start = None
    if head in ("pip", "pip3"):
        pip_start = 1
    elif head.startswith("python") and len(tokens) >= 4 and tokens[1] == "-m" and tokens[2] in ("pip", "pip3"):
        pip_start = 3
    if pip_start is not None and not dry_run:
        vi = _first_positional(tokens, pip_start)
        if vi is not None and tokens[vi] in ("install", "add") and not (
            tokens[vi] == "install" and _pip_install_help(_literal_operation(raw_tokens, literal_argv))
        ):
            pip = "pip" if pip_start == 1 else "python -m pip"
            return _supply_ask(
                f"'{pip} install' installs packages from a registry; agent-driven installs always require human confirmation",
                "F8", vi + 1, literal_argv=literal_argv,
            )

    # uv installs/syncs. Explicit uv run overlays have their own check so
    # they can coexist with a supply-chain decision for the inner command.
    if head == "uv":
        vi = _first_positional(tokens)
        if vi is not None:
            verb = tokens[vi]
            wi = _first_positional(tokens, vi + 1)
            is_uv_install = (
                (verb == "pip" and wi is not None and tokens[wi] == "install")
                or (verb == "tool" and wi is not None and tokens[wi] == "install")
                or verb in ("add", "sync")
            )
            if is_uv_install and not dry_run:
                family = {"sync": "F7", "tool": "F9"}.get(verb, "F8")
                return _supply_ask(
                    "'uv' package installation/sync requires human confirmation",
                    family, vi + 1, literal_argv=literal_argv,
                )

    # Mobile/Dart toolchains: pub get / pub add fetch dependencies
    if head in ("flutter", "dart"):
        vi = _first_positional(tokens)
        if vi is not None and tokens[vi] == "pub":
            wi = _first_positional(tokens, vi + 1)
            if wi is not None and tokens[wi] in ("get", "add"):
                return _supply_ask(
                    f"'{head} pub {tokens[wi]}' fetches package dependencies, requiring human confirmation",
                    "F7" if tokens[wi] == "get" else "F8", wi + 1, literal_argv=literal_argv,
                )

    # CocoaPods
    if head == "pod":
        vi = _first_positional(tokens)
        if vi is not None and tokens[vi] == "install":
            return _supply_ask(
                "'pod install' fetches CocoaPods dependencies, requiring human confirmation",
                "F7", vi + 1, literal_argv=literal_argv,
            )

    # dbt (head itself ships with E5; the matrix row is live from TK-51)
    if head == "dbt":
        vi = _first_positional(tokens)
        if vi is not None and tokens[vi] == "deps":
            return _supply_ask(
                "'dbt deps' fetches packages from git/package registries, requiring human confirmation", "F7", vi + 1,
            )

    return None
