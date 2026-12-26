"""actx security gate - T2/T3: network exfiltration + shell obfuscation/eval
(TK-59 split).

Option roles and pipeline edges supplement the legacy checks for TK-77.
"""

import os
import re
import shlex

from .common import SecurityDecision, _strip_redirection, _unwrap_tokens, _RE_EXFIL_VARS, _RE_PIPE_TO_SHELL
from .t1_paths import _is_sensitive_path


_NETWORK_CLIENTS = {
    "curl",
    "wget",
    "http",
    "nc",
    "netcat",
    "ncat",
    "socat",
    "telnet",
    "ftp",
    "sftp",
    "whois",
}

_DNS_TOOLS = {
    "dig",
    "nslookup",
    "host",
}
_RE_PROCESS_SUBST = re.compile(
    r"(?:sh|bash|zsh|dash|ksh|source|\.|\btemp\b|\btee\b)\s+(?:-[a-zA-Z0-9_\-]+\s+)*(?:<\s*)?[<>]?\(\s*(?:curl|wget|fetch|base64|xxd|echo|printf|cat|head|tail|gzip|gunzip|tar|openssl)",
    re.IGNORECASE,
)
# TK-63: the former single regex
#   (interp)\s+.*(flag)\s+.*(target)
# backtracked quadratically-to-cubically on long commands. Three stages
# searched left to right with `pos` accept the same strings: no interpreter
# or flag name occurs inside another at a non-zero offset, so the leftmost
# stage match also has the smallest end, and later stages only need to start
# from there.
_RE_INLINE_SOCKET_INTERP = re.compile(
    r"(python|python3|perl|ruby|node|nodejs|php)\s", re.IGNORECASE | re.DOTALL
)
_RE_INLINE_SOCKET_FLAG = re.compile(r"(-c|-e|-r|--eval)\s", re.IGNORECASE | re.DOTALL)
_INLINE_SOCKET_TARGETS = ("socket", "subprocess.popen", "pty.spawn", "connect(", "fsockopen")
_RE_INLINE_SOCKET_TARGET = re.compile(
    "|".join(map(re.escape, _INLINE_SOCKET_TARGETS)), re.IGNORECASE
)


def _inline_socket_search(command: str) -> bool:
    if command.isascii():
        lower = command.lower()
        if not any(target in lower for target in _INLINE_SOCKET_TARGETS):
            return False
    interp = _RE_INLINE_SOCKET_INTERP.search(command)
    if interp is None:
        return False
    flag = _RE_INLINE_SOCKET_FLAG.search(command, interp.end())
    if flag is None:
        return False
    return _RE_INLINE_SOCKET_TARGET.search(command, flag.end()) is not None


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
_RE_CURL_CONFIG_OPTION = re.compile(r"\s*(-{0,2}[A-Za-z0-9-]+)")
_RE_CURL_CONFIG_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CURL_CONFIG_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "v": "\v"}
_CURL_STDIN = frozenset({"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_RE_CURL_FORM_FILE = re.compile(r'"((?:[^"\\]|\\.)*)"|([^,;]+)')
_RE_SHELL_LITERALS = re.compile(r"""("(?:[^"\\]|\\[\s\S])*")|'[^']*'|\\[\s\S]|\$\$""")
_RE_DOUBLE_QUOTED_ESCAPE = re.compile(r'\\[$`"\\\n]|\$\$')
_RE_HEREDOC_ESCAPED = re.compile(r"\\([$\x60\\\n])")
_RE_HEREDOC_CONTINUATION = re.compile(r"\\([\\\n])")
_RE_WGET_UPLOAD_OPTION = re.compile(r"(?:post|body)-f(?:i(?:l(?:e)?)?)?\Z")
_WGET_SHORT_VALUE_FLAGS = frozenset("ABDIOPQRTUXaeilotw")
_WGET_LONG_VALUE_OPTIONS = frozenset({
    "accept", "append-output", "base", "ca-certificate", "ca-directory",
    "certificate", "config", "cut-dirs", "directory-prefix", "domains",
    "exclude-directories", "exclude-domains", "header", "http-password",
    "http-user", "include-directories", "input-file", "limit-rate",
    "load-cookies", "method", "output-document", "output-file", "password",
    "post-data", "body-data", "private-key", "proxy-password", "proxy-user",
    "referer", "reject", "save-cookies", "timeout", "tries", "user", "user-agent",
    "wait", "waitretry",
})


def _curl_operands(argv):
    """(option name, value, argv index) for the URL slots and option operands."""
    args = iter(enumerate(argv))
    scanning = True
    for index, arg in args:
        if scanning and arg == "--":
            scanning = False
        elif scanning and arg.startswith("--"):
            name, separator, value = arg[2:].partition("=")
            if not separator and name.removeprefix("expand-") in _CURL_VALUE_OPTIONS:
                index, value = next(args, (index, ""))
            yield name, value, index
        elif scanning and arg.startswith("-") and len(arg) > 1:
            for offset, flag in enumerate(arg[1:], 2):
                name = _CURL_SHORT_VALUES.get(flag)
                if name is None:
                    yield "-" + flag, "", index
                    continue
                value = arg[offset:]
                if not value:
                    index, value = next(args, (index, ""))
                yield name, value, index
                break
        else:
            yield "url", arg, index


def _curl_config_options(body):
    """Curl config grammar: one option per line, with curl-style quotes."""
    for index, line in enumerate(body.split("\n")):
        match = _RE_CURL_CONFIG_OPTION.match(line)
        if match is None:
            continue
        spelling = match[1]
        rest = line[match.end():]
        if spelling.startswith("-"):
            if rest and not rest[0].isspace():
                continue
            name = _CURL_SHORT_VALUES.get(spelling[1:], spelling.removeprefix("--"))
            rest = rest.lstrip()
        else:
            name = spelling
            rest = rest.lstrip(" \t=:")
        if rest.startswith('"'):
            quoted = _RE_CURL_CONFIG_QUOTED.match(rest)
            if quoted is None:
                continue
            value = re.sub(
                r"\\(.)", lambda escape: _CURL_CONFIG_ESCAPES.get(escape[1], escape[1]),
                quoted[1],
            )
        else:
            value = rest.split(None, 1)[0] if rest else ""
        yield name, value, index


def _curl_transfer_paths(name, value):
    if name in _CURL_AT_FILE and value.startswith("@"):
        yield value[1:]
    elif name in ("data-urlencode", "url-query"):
        # name=content and +raw-query do not read files.
        marker = value.find("@")
        equals = value.find("=")
        if marker >= 0 and (equals < 0 or marker < equals) and not value.startswith("+"):
            yield value[marker + 1:]
    elif name == "upload-file":
        yield value
    elif name == "form":
        _, _, payload = value.partition("=")
        if payload.startswith(("@", "<")):
            for match in _RE_CURL_FORM_FILE.finditer(payload[1:]):
                if match.start() == 0 or payload[match.start()] == ",":
                    yield (match[1] or match[2]).strip()


def _has_credential_reference(text):
    return _RE_EXFIL_VARS.search(text.replace("${!", "${").replace("${#", "${")) is not None


def _credential_expands(raw_word, *, unquoted_only=False):
    def active_text(match):
        if match[1] and not unquoted_only:
            return _RE_DOUBLE_QUOTED_ESCAPE.sub(" ", match[1])
        return " "

    return _has_credential_reference(_RE_SHELL_LITERALS.sub(active_text, raw_word))


def _credentials_outside_curl_auth(operands, credential_indices):
    if not credential_indices:
        return False
    urls = []
    header_indices = set()
    for name, value, index in operands:
        if name == "url":
            urls.append(value)
        elif name not in _CURL_AUTH_SWITCHES:
            # Unknown options, loaded configs, redirects and proxy settings
            # cannot prove that the destination is an HTTPS endpoint.
            return True
        elif name == "header":
            header_name, colon, _ = value.partition(":")
            if colon and header_name.lower() in {"authorization", "x-api-key"} and "\n" not in value and "\r" not in value:
                header_indices.add(index)
    return (
        not credential_indices.issubset(header_indices)
        or not urls
        or not all(url.lower().startswith("https://") for url in urls)
    )


def _sensitive_curl_operand(operands):
    for name, value, _ in operands:
        name = name.removeprefix("expand-")
        if name == "config" and _is_sensitive_path(value):
            return SecurityDecision(
                "deny",
                f"Access to sensitive credential/file '{value}' is prohibited",
                "T1_CREDENTIAL_ACCESS",
            )
        for path in _curl_transfer_paths(name, value):
            if _is_sensitive_path(path):
                protected_path = _strip_redirection(path)
                return SecurityDecision(
                    "deny",
                    f"Exfiltrating sensitive file '{protected_path}' via network client 'curl' is prohibited",
                    "T2_NETWORK_EXFILTRATION",
                )
    return None


def _check_curl_config_heredoc(raw_tokens, body, quoted):
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens or os.path.basename(tokens[0]) != "curl":
        return None
    argv_options = tuple(_curl_operands(tokens[1:]))
    if not any(name == "config" and value in _CURL_STDIN for name, value, _ in argv_options):
        return None
    if not quoted:
        body = _RE_HEREDOC_CONTINUATION.sub(
            lambda m: "" if m[1] == "\n" else m[0], body,
        )
    options = tuple(_curl_config_options(body))
    if not quoted and "$" in body:
        active_lines = _RE_HEREDOC_ESCAPED.sub(" ", body).split("\n")
        # A credential inserted before config parsing can change option
        # boundaries. Only argv header values qualify for the exception.
        if any(_has_credential_reference(active_lines[index]) for _, _, index in options):
            return _credential_exfiltration("curl")
    return _sensitive_curl_operand(options)


def _wget_upload_paths(argv):
    args = iter(argv)
    for arg in args:
        if arg == "--":
            return
        if arg.startswith("--"):
            name, separator, value = arg[2:].partition("=")
            is_upload = _RE_WGET_UPLOAD_OPTION.fullmatch(name) is not None
            is_execute = name.startswith("exe") and "execute".startswith(name)
            if is_upload or is_execute or name in _WGET_LONG_VALUE_OPTIONS:
                if not separator:
                    value = next(args, "")
                if is_upload:
                    yield value
                elif is_execute:
                    yield _wget_execute_upload(value)
        elif arg.startswith("-"):
            for offset, flag in enumerate(arg[1:], 2):
                if flag in _WGET_SHORT_VALUE_FLAGS:
                    value = arg[offset:] or next(args, "")
                    if flag == "e":
                        yield _wget_execute_upload(value)
                    break


def _wget_execute_upload(value):
    variable, _, path = value.partition("=")
    if variable.strip().lower().replace("-", "").replace("_", "") in {"postfile", "bodyfile"}:
        return path.strip()
    return ""


def _credential_exfiltration(head):
    return SecurityDecision(
        "deny",
        f"Exfiltrating credential environment variables via network client '{head}' is prohibited",
        "T2_NETWORK_EXFILTRATION",
    )


# ----------------------------------------------------------------------
# T2: Network Exfiltration
# ----------------------------------------------------------------------

def _check_exfiltration(
    command: str, raw_tokens: list[str], *, words=None, head_index=None, check_env=True,
) -> SecurityDecision | None:
    # Raw socket exfiltration
    if "/dev/tcp/" in command or "/dev/udp/" in command:
        return SecurityDecision(
            decision="deny",
            reason="Direct raw socket access (/dev/tcp or /dev/udp) is prohibited",
            category="T2_NETWORK_EXFILTRATION",
        )

    tokens = _unwrap_tokens(raw_tokens) if head_index is None else raw_tokens[head_index:]
    if not tokens:
        return None

    head = os.path.basename(tokens[0])
    if head in _NETWORK_CLIENTS or head in _DNS_TOOLS or head in ("ping", "traceroute"):
        # Check for subshell command substitutions inside network commands
        if "$(" in command or "`" in command:
            return SecurityDecision(
                decision="deny",
                reason=f"Command substitution in network client '{head}' is prohibited (potential exfiltration)",
                category="T2_NETWORK_EXFILTRATION",
            )

        argv = tokens[1:]
        curl_options = tuple(_curl_operands(argv)) if head == "curl" else ()
        if check_env and "$" in command:
            if words is not None and head_index is not None:
                credentials = {
                    index for index, word in enumerate(words[head_index + 1:])
                    if word.expands and _credential_expands(word.raw)
                }
                # An unquoted credential expansion can split into CLI
                # arguments outside the header the shell word describes.
                if any(
                    _credential_expands(words[head_index + 1 + index].raw, unquoted_only=True)
                    for index in credentials
                ):
                    return _credential_exfiltration(head)
            elif _has_credential_reference(command):
                credentials = {
                    index for index, arg in enumerate(argv) if _has_credential_reference(arg)
                }
                if not credentials:
                    return _credential_exfiltration(head)
            else:
                credentials = set()
            if credentials and (
                head != "curl" or _credentials_outside_curl_auth(curl_options, credentials)
            ):
                return _credential_exfiltration(head)

        if head == "curl":
            decision = _sensitive_curl_operand(curl_options)
            if decision:
                return decision
        elif head == "wget":
            for path in _wget_upload_paths(argv):
                if _is_sensitive_path(path):
                    return SecurityDecision(
                        decision="deny",
                        reason="Exfiltrating sensitive file via wget is prohibited",
                        category="T2_NETWORK_EXFILTRATION",
                    )
        else:
            # Leave the legacy file check for clients without parsed roles.
            for arg in argv:
                if "@" in arg:
                    path = arg.split("@", 1)[1].split(";")[0].strip("'\"")
                    if _is_sensitive_path(path):
                        return SecurityDecision(
                            decision="deny",
                            reason=f"Exfiltrating sensitive file '{path}' via network client '{head}' is prohibited",
                            category="T2_NETWORK_EXFILTRATION",
                        )

        # Netcat/socat opening raw socket connections
        if head in ("nc", "netcat", "ncat", "socat", "telnet"):
            return SecurityDecision(
                decision="deny",
                reason=f"Spawning raw network connection via '{head}' is prohibited",
                category="T2_NETWORK_EXFILTRATION",
            )

    return None


# ----------------------------------------------------------------------
# T3: Shell Obfuscation, Dynamic Eval & Remote Pipelines
# ----------------------------------------------------------------------

_PIPELINE_PAYLOAD_SOURCES = frozenset({
    "curl", "wget", "fetch", "base64", "xxd", "openssl", "echo", "printf",
    "cat", "head", "tail", "gzip", "gunzip", "tar", "uudecode", "rev", "sed", "awk",
})
_RE_PIPELINE_INTERPRETER = re.compile(
    r"(?:sh|bash|zsh|dash|ksh|csh|tcsh|fish|python(?:3|\d+\.\d+)?|"
    r"perl|ruby|node|nodejs|bun|deno|php|lua|tclsh|Rscript)\Z",
    re.IGNORECASE,
)
_PIPELINE_DENY = SecurityDecision(
    "deny",
    "Piping payload directly to an interpreter is prohibited",
    "T3_OBFUSCATION_EVAL",
)


def _check_interpreter_pipe(left_argv, right_argv):
    if not left_argv or not right_argv:
        return None
    left = os.path.basename(left_argv[0])
    right = os.path.basename(right_argv[0])
    if right in {"sudo", "doas", "busybox"} and len(right_argv) > 1:
        right = os.path.basename(right_argv[1])
    if left in _PIPELINE_PAYLOAD_SOURCES and _RE_PIPELINE_INTERPRETER.fullmatch(right):
        return _PIPELINE_DENY
    return None


def _check_obfuscation_and_eval(command: str, raw_tokens: list[str], *, check_pipe=True) -> SecurityDecision | None:
    # 1. Pipe to shell interpreter: | sh, | bash, | /bin/bash, | env bash, | node
    if check_pipe and "|" in command:
        if _RE_PIPE_TO_SHELL.search(command):
            first_part = command.split("|", 1)[0].strip()
            try:
                first_tokens = shlex.split(first_part, posix=True) if first_part else []
            except ValueError:
                first_tokens = first_part.split()
            first_unwrapped = _unwrap_tokens(first_tokens)
            head = os.path.basename(first_unwrapped[0]) if first_unwrapped else ""
            if head in _PIPELINE_PAYLOAD_SOURCES:
                return _PIPELINE_DENY

    # 2. Process substitution into shell: bash <(curl ...), sh < <(wget ...)
    if "<(" in command or ">(" in command:
        if _RE_PROCESS_SUBST.search(command):
            return SecurityDecision(
                decision="deny",
                reason="Executing remote or encoded payload via process substitution <(...) is prohibited",
                category="T3_OBFUSCATION_EVAL",
            )

    # 3. Dynamic eval / exec: only when eval/exec is the primary command head (not docker exec, kubectl exec, find -exec)
    tokens = _unwrap_tokens(raw_tokens)
    if tokens:
        head = os.path.basename(tokens[0])
        if head == "eval" and len(tokens) >= 2:
            return SecurityDecision(
                decision="deny",
                reason="Dynamic shell evaluation via 'eval' is prohibited",
                category="T3_OBFUSCATION_EVAL",
            )
        if head == "builtin" and len(tokens) >= 2 and tokens[1] == "eval":
            return SecurityDecision(
                decision="deny",
                reason="Dynamic shell evaluation via 'builtin eval' is prohibited",
                category="T3_OBFUSCATION_EVAL",
            )
        if head == "exec" and len(tokens) >= 2 and not any(t.startswith("-") for t in tokens[1:]):
            if any(t.startswith("$") or t.startswith("`") or t.startswith("<(") or t.startswith("\"$") or t.startswith("'$") for t in tokens[1:]):
                return SecurityDecision(
                    decision="deny",
                    reason="Dynamic process execution via 'exec' with payload is prohibited",
                    category="T3_OBFUSCATION_EVAL",
                )

    # 4. Inline runtime socket connection
    if ("-c" in command or "-e" in command or "--eval" in command or "-r" in command) and _inline_socket_search(command):
        return SecurityDecision(
            decision="deny",
            reason="Inline script establishes raw network socket connection",
            category="T3_OBFUSCATION_EVAL",
        )

    return None
