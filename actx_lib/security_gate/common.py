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


ConfirmationFacts = namedtuple(
    "ConfirmationFacts", ("family", "effect", "alternative", "project_files", "requirements", "executable", "remote"),
    defaults=("protected", (), (), "", "", ""),
)
Confirmation = namedtuple("Confirmation", ["operation", "rule", "decision", "public_reason", "facts"], defaults=(None,))


class _AskDecision(SecurityDecision):
    """The first decision stays available through the public three-field API."""

    def __new__(cls, decision, reason, category, confirmations=()):
        result = super().__new__(cls, decision, reason, category)
        result.confirmations = tuple(confirmations)
        return result


def _record_ask(asks, decision, *operation, rule=None, public_reason=None, facts=None, argument_offset=0):
    nested = getattr(decision, "confirmations", ())
    if nested:
        for item in nested:
            location = item.operation
            # Only the immediate argv belongs to this wrapper. Locations
            # below a nested operation retain their own coordinate system.
            if argument_offset and location and location[0][0] == "argument":
                location = (("argument", location[0][1] + argument_offset), *location[1:])
            asks.append(Confirmation(operation + location, item.rule, item.decision, item.public_reason, item.facts))
    else:
        reason = decision.reason if public_reason is None else public_reason
        asks.append(Confirmation(operation, rule or decision.category, decision, reason, facts))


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
_WRAPPER_VALUE_OPTIONS = {
    "env": _ENV_VALUE_OPTIONS,
    "exec": {"-a"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "xargs": {"-n", "-P", "-I", "-L", "-s", "-d", "-E", "-a"},
    "parallel": {"-j", "-n", "-N", "-a"},
}
_RE_WRAPPER_DURATION = re.compile(r"\d+[smhd]?\Z")


def _wrapper_operand_start(tokens, start, head):
    """First operand after wrapper options and, for timeout, its duration."""
    value_options = _WRAPPER_VALUE_OPTIONS.get(head, ())
    needs_duration = head == "timeout"
    end_of_options = False
    i = start + 1
    while i < len(tokens):
        word = tokens[i]
        if word == "--" and not end_of_options:
            end_of_options = True
            i += 1
            continue
        if not end_of_options and word.startswith("-") and word != "-":
            takes_value = word in value_options
            if head == "exec" and re.fullmatch(r"-[cl]*a", word):
                takes_value = True  # grouped builtin options, with -a last
            if head in ("timeout", "nice") and word.startswith("--") and len(word) > 2 and "=" not in word:
                takes_value = takes_value or any(option.startswith(word) for option in value_options if option.startswith("--"))
            i += 2 if takes_value else 1
            continue
        if needs_duration:
            needs_duration = False
            i += 1
            continue
        if not end_of_options and (
            "=" in word or _RE_WRAPPER_DURATION.fullmatch(word) or word.isdigit()
        ):
            # Preserve the legacy handling of wrapper-specific numeric
            # operands and assignments whose formats are not modeled here.
            i += 1
            continue
        break
    return i

_RE_REDIRECTION_FD = re.compile(r"(?P<fd>[0-9]+|\{[^}]+\})?(?P<op>[&<>|]+[!-]?)")


def _redirection_fd(redirection):
    match = _RE_REDIRECTION_FD.fullmatch(redirection.operator)
    if match is None:
        return None, None
    operator = match["op"]
    text = match["fd"]
    if text is None:
        return (0 if operator.startswith("<") else 1), operator
    return (int(text) if text.isascii() and text.isdecimal() else None), operator


def _stdin_binding(redirections, sources):
    """Track known fd 0 input across ordered assignments and copies."""
    bound = {}
    for redirection in redirections:
        fd, operator = _redirection_fd(redirection)
        if fd is None:
            return None
        if redirection.pos in sources:
            bound[fd] = sources[redirection.pos]
        elif operator in ("<&", ">&"):
            target = redirection.target.value
            source = target.removesuffix("-")
            if not redirection.target.expands and source.isascii() and source.isdecimal():
                source_fd = int(source)
                body = bound.get(source_fd)
                if target.endswith("-"):
                    bound.pop(source_fd, None)
                if fd != source_fd or target == source:
                    bound[fd] = body
            else:
                bound.pop(fd, None)
        else:
            bound.pop(fd, None)
    return bound.get(0)


def _shell_stdin_status(argv):
    """Does this shell invocation read commands from stdin? Unknown is None."""
    if argv[0].rsplit("/", 1)[-1] == "busybox":
        if argv[1:2] not in (["sh"], ["ash"], ["hush"]):
            return None
        argv = argv[1:]
    read_stdin = False
    i = 1
    while i < len(argv):
        word = argv[i]
        if word == "--":
            i += 1
            break
        if not word.startswith(("-", "+")) or word == "-":
            break
        if re.fullmatch(r"-[cesuvx]+", word):
            if "c" in word:
                return False
            read_stdin = read_stdin or "s" in word
        else:
            return None
        i += 1
    return read_stdin or i == len(argv) or argv[i] == "-"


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


# Curl's single-letter options that consume a value terminate their cluster.
# Keep the canonical names for the options whose values affect these rules.
_CURL_SHORT_VALUES = {
    "A": "user-agent", "b": "cookie", "c": "cookie-jar", "C": "continue-at",
    "d": "data", "D": "dump-header", "e": "referer", "E": "cert", "F": "form",
    "H": "header", "K": "config", "m": "max-time", "o": "output",
    "P": "ftp-port", "Q": "quote", "r": "range", "t": "telnet-option",
    "T": "upload-file", "u": "user", "U": "proxy-user", "w": "write-out",
    "x": "proxy", "X": "request", "Y": "speed-limit", "y": "speed-time",
    "z": "time-cond",
}
_CURL_AT_FILE = frozenset({
    "data", "data-ascii", "data-binary", "header", "json", "proxy-header", "url",
})
_CURL_VALUE_OPTIONS = frozenset(_CURL_SHORT_VALUES.values()) | _CURL_AT_FILE | {
    "abstract-unix-socket", "alt-svc", "aws-sigv4", "cacert", "capath",
    "cert-type", "connect-timeout", "connect-to", "crlfile", "data-raw",
    "data-urlencode", "delegation", "dns-interface", "dns-ipv4-addr",
    "dns-ipv6-addr", "dns-servers", "doh-url", "egd-file", "engine",
    "etag-compare", "etag-save", "expect100-timeout", "form-string",
    "ftp-account", "ftp-alternative-to-user", "happy-eyeballs-timeout-ms",
    "hsts", "interface", "ip-tos", "keepalive-cnt", "keepalive-time",
    "key", "key-type", "knownhosts", "limit-rate", "local-port", "login-options",
    "max-filesize", "max-redirs", "netrc-file", "noproxy", "oauth2-bearer",
    "output-dir", "parallel-max", "pass", "pinnedpubkey", "preproxy", "proto",
    "proto-default", "proto-redir", "proxy-cacert", "proxy-capath", "proxy-cert",
    "proxy-cert-type", "proxy-ciphers", "proxy-crlfile", "proxy-key",
    "proxy-key-type", "proxy-pass", "proxy-pinnedpubkey", "proxy-service-name",
    "proxy-tls13-ciphers", "proxy-tlsauthtype", "proxy-tlspassword",
    "proxy-tlsuser", "pubkey", "rate", "request-target", "resolve", "retry",
    "retry-delay", "retry-max-time", "sasl-authzid", "service-name", "socks4",
    "socks4a", "socks5", "socks5-gssapi-service", "socks5-hostname", "ssl-sessions",
    "stderr", "tcp-keepcnt", "tls-max", "tls13-ciphers", "tlsauthtype",
    "tlspassword", "tlsuser", "trace", "trace-ascii", "trace-config",
    "unix-socket", "url-query", "variable", "vlan-priority",
}
_CURL_AUTH_SWITCHES = frozenset({
    "compressed", "connect-timeout", "data", "data-ascii", "data-binary",
    "data-raw", "data-urlencode", "disable", "fail", "fail-with-body", "form",
    "form-string", "get", "globoff", "head", "header", "http1.0", "http1.1",
    "http2", "http2-prior-knowledge", "ipv4", "ipv6", "json", "max-time",
    "no-buffer", "output", "output-dir", "request", "retry", "retry-delay",
    "retry-max-time", "show-error", "silent", "upload-file", "url-query",
    "user-agent", "write-out",
    "-4", "-6", "-f", "-g", "-G", "-I", "-N", "-q", "-S", "-s",
})

# Additional switches with fixed arity, used only to prove operand roles.
_CURL_KNOWN_SWITCHES = _CURL_AUTH_SWITCHES | {
    "insecure", "location", "next", "verbose", "version", "-:", "-k", "-L", "-v", "-V",
}


def _curl_operands(argv, *, known_prefix=False):
    """Yield names, values and argv indices. Proof mode stops at unknown arity."""
    args = iter(enumerate(argv))
    scanning = True
    for index, arg in args:
        if scanning and arg == "--":
            scanning = False
        elif scanning and arg.startswith("--"):
            name, separator, value = arg[2:].partition("=")
            takes_value = name.removeprefix("expand-") in _CURL_VALUE_OPTIONS
            if known_prefix and (separator or (not takes_value and name not in _CURL_KNOWN_SWITCHES)):
                return
            if takes_value and not separator:
                index, value = next(args, (index, ""))
            yield name, value, index
        elif scanning and arg.startswith("-") and len(arg) > 1:
            for offset, flag in enumerate(arg[1:], 2):
                name = _CURL_SHORT_VALUES.get(flag)
                if name is None:
                    if known_prefix and "-" + flag not in _CURL_KNOWN_SWITCHES:
                        return
                    yield "-" + flag, "", index
                    continue
                value = arg[offset:]
                if not value:
                    index, value = next(args, (index, ""))
                yield name, value, index
                break
        else:
            yield "url", arg, index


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


_RE_BARE_WORD = re.compile(r"[A-Za-z0-9._+@%,=:/-]+")


class _GateTokens(list):
    """One operation's argv, with the unwrapped argv shared by its checks."""

    __slots__ = ("unwrapped", "argv", "structured_shell_body", "uv_dependencies", "source_words", "raw")

    def __init__(self, tokens):
        super().__init__(tokens)
        self.unwrapped = None
        self.argv = None
        self.structured_shell_body = False
        self.uv_dependencies = ()
        self.source_words = ()
        self.raw = ""

    def literal_argv(self):
        """Only admit words whose value and position are known at this occurrence."""
        if self.source_words:
            if any(w.expands or w.glob or w.raw.startswith(("=", "~")) or w.value != token
                   for w, token in zip(self.source_words, self)):
                return None
        elif (not self.raw or self.raw.split() != self
              or not all(_RE_BARE_WORD.fullmatch(t) and not t.startswith("=") for t in self)):
            return None
        return tuple(self)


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
    # Each split strictly shortens the scanned list. Dependency positions
    # are relative to the original operation, even across several wrappers.
    consumed_prefix: list[str] = []
    dependencies = ()
    legacy_stop = None
    idx = 0
    while True:
        while idx < len(tokens):
            tok = tokens[idx]
            base = os.path.basename(tok)
            if base in _WRAPPER_COMMANDS:
                idx = _wrapper_operand_start(tokens, idx, base)
                continue
            if "=" in tok and not tok.startswith("-"):
                idx += 1
                continue
            break
        rest = tokens[idx:] if idx < len(tokens) else []
        if original is None:
            split = cli_families.run_prefix_split(rest)
        else:
            split, legacy, positions = cli_families.run_prefix_details(rest)
            if positions:
                offset = len(original) - len(rest)
                dependencies += tuple(offset + pos + 1 for pos in positions)
            if split is not None and not legacy and legacy_stop is None:
                legacy_stop = (rest, len(consumed_prefix))
        if split is None:
            # Use the wider uv syntax only for an explicit dependency, even
            # if that dependency belongs to an inner wrapper.
            if legacy_stop is not None and not dependencies:
                rest, keep = legacy_stop
                del consumed_prefix[keep:]
            unwrapped = rest + consumed_prefix if consumed_prefix else rest
            if original is not None:
                original.argv = rest
                original.unwrapped = unwrapped
                original.uv_dependencies = dependencies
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


def _plain_invocation(tokens, head_index):
    """For role exemptions, don't infer CLI semantics from a path's basename.

    Only transparent prefixes are covered. In particular, an assignment
    or a project launcher can select a different executable.
    """
    return (head_index < len(tokens) and "/" not in tokens[head_index]
            and tuple(tokens[:head_index]) in ((), ("env",), ("env", "-i"), ("actx",), ("actx", "run")))


def _literal_operation(raw_tokens, literal_argv=None):
    """Return literal argv for an invocation eligible for a role exemption."""
    if literal_argv is None and isinstance(raw_tokens, _GateTokens):
        literal_argv = raw_tokens.literal_argv()
    if not literal_argv:
        return []
    # The confirmation grammar may supply a different reading. Reuse the
    # unwrapped operation only when the complete argument lists agree.
    if isinstance(raw_tokens, _GateTokens) and tuple(raw_tokens) == literal_argv:
        argv = _operation_tokens(raw_tokens)
    else:
        argv = _operation_tokens(list(literal_argv))
    return argv if _plain_invocation(literal_argv, len(literal_argv) - len(argv)) else []
