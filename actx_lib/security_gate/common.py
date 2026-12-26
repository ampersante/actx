"""actx security gate - shared primitives (TK-59 package split).

SecurityDecision result type, the allow sentinel, the argv-unwrapping
helpers used by every T-level check module (actx-prefix / wrapper-command /
run-prefix stripping), and the regexes + tables shared by T-level modules.
"""

from collections import namedtuple
import os
import re
import shlex

from actx_lib import cli_families


SecurityDecision = namedtuple("SecurityDecision", ["decision", "reason", "category"])

_DECISION_ALLOW = SecurityDecision(decision="allow", reason=None, category=None)


Confirmation = namedtuple("Confirmation", ["operation", "rule", "decision", "public_reason"])


class _AskDecision(SecurityDecision):
    """The first decision stays available through the public three-field API."""

    def __new__(cls, decision, reason, category, confirmations=()):
        result = super().__new__(cls, decision, reason, category)
        result.confirmations = tuple(confirmations)
        return result


def _record_ask(asks, decision, *operation, rule=None, public_reason=None):
    nested = getattr(decision, "confirmations", ())
    if nested:
        asks.extend(
            Confirmation(operation + item.operation, item.rule, item.decision, item.public_reason)
            for item in nested
        )
    else:
        reason = decision.reason if public_reason is None else public_reason
        asks.append(Confirmation(operation, rule or decision.category, decision, reason))


def _confirmed_asks(asks):
    if not asks:
        return None
    confirmations = tuple(dict.fromkeys(asks))
    return _AskDecision(*confirmations[0].decision, confirmations=confirmations)


_WRAPPER_COMMANDS = {
    "env",
    "command",
    "builtin",
    "noglob",
    "exec",
    "nohup",
    "nice",
    "time",
    "timeout",
    "stdbuf",
    "ionice",
    "xargs",
    "parallel",
    "systemd-run",
}

# `env` options that take the next token as their value (that token is not
# the command). -S is absent on purpose: its value is a command string.
_ENV_VALUE_OPTIONS = {"-u", "-C", "-P", "--unset", "--chdir"}

# Pre-compiled fast regexes
_RE_STRIP_REDIRECTION = re.compile(r"^[0-9]*[<>]>?&?|[&;]+$")
_RE_PIPE_TO_SHELL = re.compile(
    r"\|\s*(env(\s+-[a-zA-Z]+|\s+[a-zA-Z_0-9]+=[\S]+)*\s+|command\s+|sudo\s+|/bin/|/usr/bin/|/usr/local/bin/|\S+/)?(sh|bash|zsh|dash|ksh|csh|tcsh|fish|python|python3|python\d+\.\d+|perl|ruby|node|nodejs|bun|deno|php|lua|tclsh|Rscript)(\s|$)",
    re.IGNORECASE,
)
_RE_FORK_BOMB = re.compile(r"([:a-zA-Z0-9_]+)\s*\(\s*\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1")
_RE_EXFIL_VARS = re.compile(
    r"\$\{?(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PASSWORD|AUTH|CREDENTIAL|OPENAI|ANTHROPIC|AWS|GITHUB|DATABASE_URL|STRIPE)[A-Z0-9_]*)\}?",
    re.IGNORECASE,
)
_SENSITIVE_HINT_LITERALS = (
    ".env", ".ssh", "id_", "credentials", "shadow", "gshadow", "sudoers",
    "passwd", "password", "token", "key", "cert", ".pem", ".pfx", ".p12",
    ".pkcs12", ".kdbx", ".netrc", ".npmrc", ".pypirc", ".codex-global-state",
    ".kube", "~", "$", "/etc", "/proc/", "pgpass", "my.cnf", "snowsql",
    "databrickscfg", "mcp.json", "key.properties", "wrangler", "gcloud",
    "vercel", "netlify", "supabase", "flyctl", ".fly", "railway", "clerk",
    "tfstate", "tfvars", "auth.json", "claude_desktop_config", "claude.json",
    "config/mcp",
)
_SENSITIVE_HINT_PATTERNS = (
    r"\benv\b", r"\.e[\w?*]{2}", r"\[[a-z0-9]\]", r"application[ /]support/claude",
)
_RE_SENSITIVE_QUICK_CHECK = re.compile(
    "|".join((*map(re.escape, _SENSITIVE_HINT_LITERALS), *_SENSITIVE_HINT_PATTERNS)),
    re.IGNORECASE,
)

# TK-57 S1 (STEP-01, REQ-01/A1): quick-check reachability for the new
# secret-name records ('key' already covers apikey/api_key/.keychain*,
# 'token' already covers .vault-token - confirmed by pin, not by this
# comment). A plain substring scan, not folded into the regex above: that
# regex is the hottest path in the gate (every token of every command),
# and benchmarking showed adding these ~12-16 alternatives there costs
# ~20-30% extra time on a wide multi-file command (test_perf.py's 150-file
# case) vs ~7-8% for a separate short-circuited substring pass (TK-57
# session evidence). This is a coarse, permissive pre-filter like the
# regex above - it may over-match; precision is enforced later (the
# basename/extension tables, and check_secret_keywords gating in
# _is_sensitive_path for the broad keyword class).
_NEW_SECRET_QUICK_CHECK_SUBSTRINGS = (
    ".p8", "ppk", "ovpn", "boto", "s3cfg", "dockercfg", "kubeconfig",
    "secring", "wp-config",
    "secret", "apikey", "api_key", "api-key", "adminsdk",
    "service-account", "service_account",
)


def _matches_new_secret_substrings(text: str) -> bool:
    low = text.lower()
    return any(kw in low for kw in _NEW_SECRET_QUICK_CHECK_SUBSTRINGS)


# The ASCII prefilter searches fixed strings directly. Only hints with
# character classes or word boundaries need a regular expression. The
# IGNORECASE expression still handles Unicode folding for both callers.
_RE_SENSITIVE_QUICK_CHECK_LOWER = re.compile("|".join(_SENSITIVE_HINT_PATTERNS))
_SENSITIVE_HINT_LITERALS_LOWER = _SENSITIVE_HINT_LITERALS + _NEW_SECRET_QUICK_CHECK_SUBSTRINGS


def _quick_check_hit(text: str) -> bool:
    if text.isascii():
        low = text.lower()
        if any(kw in low for kw in _SENSITIVE_HINT_LITERALS_LOWER):
            return True
        return any(marker in low for marker in ("env", ".e", "[", "application")) and bool(
            _RE_SENSITIVE_QUICK_CHECK_LOWER.search(low)
        )
    return bool(_RE_SENSITIVE_QUICK_CHECK.search(text)) or _matches_new_secret_substrings(text)


def _strip_redirection(token: str) -> str:
    """Strip leading/trailing shell redirection and background symbols."""
    if token and (token[0] in "0123456789<>" or token[-1] in "&;\n"):
        token = _RE_STRIP_REDIRECTION.sub("", token)
    return token.strip("&; \t")


_RE_SHLEX_SPECIAL = re.compile(r"""['"\\\x0b\x0c\x1c-\x1f]""")


def _split_shell_words(text: str) -> list[str]:
    """Equivalent to POSIX shlex.split for ASCII without quoting or escapes."""
    if text.isascii() and _RE_SHLEX_SPECIAL.search(text) is None:
        return text.split()
    return shlex.split(text, posix=True)


def _strip_actx_prefix(tokens: list[str]) -> list[str] | None:
    """Slice a leading ``actx`` invocation off an exec-array.

    Form (data in cli_families, mirroring cli.py): ``actx [global flags]
    [run [leading run flags]] ...``. The skip lists are closed literal sets -
    no generic ``startswith("-")``. ``actx rewrite`` / ``actx hook`` take a
    command string / stdin, not an argv, so their literals are absent from
    the skip lists and unwrapping stops at them (their argument is never
    treated as an executable command). Returns the remaining tokens (possibly
    empty) or None when the array is not actx-prefixed.
    """
    if not tokens or os.path.basename(tokens[0]) != "actx":
        return None
    idx = 1
    n = len(tokens)
    while idx < n and tokens[idx] in cli_families.ACTX_GLOBAL_FLAGS:
        idx += 1
    if idx < n and tokens[idx] == cli_families.ACTX_RUN_LITERAL:
        idx += 1
        while idx < n and tokens[idx] in cli_families.ACTX_RUN_FLAGS:
            idx += 1
    return tokens[idx:]


class _GateTokens(list):
    """One operation's argv, with the unwrapped argv shared by its checks."""

    __slots__ = ("unwrapped", "argv")

    def __init__(self, tokens):
        super().__init__(tokens)
        self.unwrapped = None
        self.argv = None


def _unwrap_tokens(tokens: list[str]) -> list[str]:
    """Strip actx invocations, wrapper commands and env assignments."""
    original = tokens if isinstance(tokens, _GateTokens) else None
    if original is not None and original.unwrapped is not None:
        return original.unwrapped
    stripped = _strip_actx_prefix(tokens)
    if stripped is not None:
        tokens = stripped
    # TK-55 (F4): run-prefixes (`uv run <argv>`, `xcrun [flags] simctl
    # <argv>`) hide the effective head from every consumer of this helper,
    # so they are unwrapped inside the same loop - wrapper chains then
    # work in any order (`nice uv run rm`, `uv run env rm`). Unlike
    # _WRAPPER_COMMANDS tokens (dropped), consumed run-prefix tokens are
    # kept and appended at the end: file-valued flags (`uv run --env-file
    # .env`) must stay visible to the token-level scans (T1).
    # cli_families.run_prefix_split fails open (None) on unknown flags or
    # a missing inner command, and each split strictly shortens the
    # scanned list, so the loop terminates.
    consumed_prefix: list[str] = []
    idx = 0
    while True:
        while idx < len(tokens):
            tok = tokens[idx]
            base = os.path.basename(tok)
            if base in _WRAPPER_COMMANDS:
                idx += 1
                while idx < len(tokens) and (
                    tokens[idx].startswith("-")
                    or "=" in tokens[idx]
                    or tokens[idx].isdigit()
                    or bool(re.match(r"^\d+[smhd]?$", tokens[idx]))
                ):
                    if base == "env" and tokens[idx] in _ENV_VALUE_OPTIONS:
                        idx += 1
                    idx += 1
                continue
            if "=" in tok and not tok.startswith("-"):
                idx += 1
                continue
            break
        rest = tokens[idx:] if idx < len(tokens) else []
        split = cli_families.run_prefix_split(rest)
        if split is None:
            unwrapped = rest + consumed_prefix if consumed_prefix else rest
            if original is not None:
                original.argv = rest
                original.unwrapped = unwrapped
            return unwrapped
        inner_argv, consumed = split
        consumed_prefix += consumed
        tokens = inner_argv
        idx = 0


def _operation_tokens(tokens):
    """The effective program argv, without values belonging to its wrappers."""
    shared = tokens if isinstance(tokens, _GateTokens) else _GateTokens(tokens)
    _unwrap_tokens(shared)
    return shared.argv
