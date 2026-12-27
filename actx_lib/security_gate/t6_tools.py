"""actx security gate - T6: cargo / npm / swiftformat / gradlew / cloud-infra
CLI mutations (ask confirmation) (TK-59 split).

Bodies are the pre-split monolith's except where a later wave changed
behaviour deliberately (TK-63 dry-run grammars, TK-70 REQ-03 external
mutations and the `=`-spelling table match) - see tools/ast_identity_check.py
and ALLOWED_CHANGED_DEFS there.
"""

import getopt
import os
import re
import shlex

from actx_lib import cli_families

from .common import (
    ConfirmationFacts, SecurityDecision, _confirmed_asks, _literal_operation,
    _operation_tokens, _record_ask, _unwrap_tokens,
)
from .t5_supply import _first_positional
from .t6_git import _check_high_risk_git
from .t6_sql import _check_sql



# ----------------------------------------------------------------------
# T6: High-Risk Cargo Operations (Ask Confirmation)
# ----------------------------------------------------------------------

_CARGO_REGISTRY_MUTATE = frozenset({"publish", "yank", "owner", "login", "logout"})
_CARGO_GATE_1ARG_FLAGS = frozenset({
    "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose",
    "--offline", "--locked", "--frozen",
})
_CARGO_GATE_2ARG_FLAGS = frozenset({
    "--color", "--config", "-C", "-Z", "--manifest-path", "--target-dir",
})


def _parse_cargo_subcommand(raw_tokens: list[str]):
    """Extracts (subcmd, sub_args) for cargo commands, skipping wrapper and global options."""
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens or os.path.basename(tokens[0]) != "cargo":
        return None, []

    idx = 1
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            return None, []
        if tok.startswith("+"):
            idx += 1
            continue
        if tok in _CARGO_GATE_1ARG_FLAGS:
            idx += 1
            continue
        if tok in _CARGO_GATE_2ARG_FLAGS:
            idx += 2
            continue
        if tok.startswith("--color=") or tok.startswith("--config=") or tok.startswith("-C=") or tok.startswith("-Z="):
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        subcmd = tok
        sub_args = tokens[idx + 1 :]
        return subcmd, sub_args
    return None, []


# TK-63 §2.4: `cargo publish -n|--dry-run` performs every check without
# uploading (`cargo publish --help`). Closed grammar: `publish` directly
# after `cargo`, every other token from these sets; a -n/--dry-run consumed
# as an option value does not count. Anything else keeps the ask.
_CARGO_PUBLISH_DRY_RUN_FLAGS = frozenset({"-n", "--dry-run"})
_CARGO_PUBLISH_BOOL_FLAGS = frozenset({
    "--allow-dirty", "--no-verify", "--locked", "--offline", "--frozen",
    "-q", "--quiet", "-v", "--verbose", "--all-features",
    "--no-default-features", "--keep-going",
})
_CARGO_PUBLISH_VALUE_FLAGS = frozenset({"--registry", "-p", "--package"})


def _cargo_publish_dry_run(words: list[str] | None) -> bool:
    """`words`: the shell words of a single command inside the engine's
    closed grammar (None: no exemption)."""
    tokens = words
    if tokens is None or len(tokens) < 2 or tokens[0] != "cargo" or tokens[1] != "publish":
        return False
    dry_run = False
    i = 2
    while i < len(tokens):
        tok = tokens[i]
        if tok in _CARGO_PUBLISH_DRY_RUN_FLAGS:
            dry_run = True
        elif tok in _CARGO_PUBLISH_VALUE_FLAGS:
            if i + 1 >= len(tokens):
                return False
            i += 1  # the value token, whatever it looks like
        elif tok in _CARGO_PUBLISH_BOOL_FLAGS:
            pass
        elif not ("=" in tok and tok.split("=", 1)[0] in _CARGO_PUBLISH_VALUE_FLAGS):
            return False
        i += 1
    return dry_run


def _cargo_install_list(words: list[str] | None) -> bool:
    """List at the default install root. Cargo may initialize tracking files there."""
    if not words or words[0] != "cargo":
        return False
    i = 1
    while i < len(words) and words[i] in _CARGO_GATE_1ARG_FLAGS:
        i += 1
    if i == len(words) or words[i] != "install":
        return False
    args = words[i + 1:]
    if args[-1:] == ["--"]:
        args = args[:-1]
    listed = False
    for token in args:
        if token == "--list":
            listed = True
        elif token not in _CARGO_GATE_1ARG_FLAGS:
            return False
    return listed


def _check_high_risk_cargo(command: str, raw_tokens: list[str], words: list[str] | None = None,
                           *, literal_argv=None) -> SecurityDecision | None:
    subcmd, sub_args = _parse_cargo_subcommand(raw_tokens)
    if subcmd is None:
        return None

    if subcmd == "clean":
        return _t6_ask(
            "cargo", "Executing cargo clean deletes build artifacts and caches, requiring human confirmation",
            "F12",
        )
    if subcmd == "publish" and _cargo_publish_dry_run(words):
        return None
    if subcmd in _CARGO_REGISTRY_MUTATE:
        return _t6_ask(
            "cargo", f"Executing cargo {subcmd} modifies remote registry state or credentials, requiring human confirmation",
            "F17",
        )
    # TK-51: installing binaries or adding registry dependencies asks.
    # `install --list` has its own local inspection mode.
    if subcmd == "install" and not _cargo_install_list(words):
        return _t6_ask(
            "cargo", "cargo install downloads, builds and installs crates.io binaries, requiring human confirmation",
            "F9",
        )
    if subcmd == "add":
        return _t6_ask(
            "cargo", "cargo add adds registry dependencies to Cargo.toml, requiring human confirmation", "F8",
        )

    return None


# ----------------------------------------------------------------------
# T6: swiftformat mutating mode (Ask Confirmation) — N-F11
# ----------------------------------------------------------------------

_SWIFTFORMAT_READONLY_FLAGS = ("--lint", "--dryrun", "--dry-run", "--version", "--help")


def _check_swiftformat(command: str, raw_tokens: list[str], *, literal_argv=None) -> SecurityDecision | None:
    """Bare `swiftformat` (or with paths/flags but no lint/dry mode) rewrites
    Swift source files in place - a mutator. The absence of a lint/dry flag
    is not expressible in the T6 verb table, hence this dedicated check in
    the `_check_high_risk_cargo` style."""
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens or os.path.basename(tokens[0]) != "swiftformat":
        return None
    if any(tok in _SWIFTFORMAT_READONLY_FLAGS for tok in tokens[1:]):
        return None
    return _t6_ask(
        "swiftformat", "Bare swiftformat rewrites Swift files in place, requiring human confirmation",
        "F13", effect="bounded" if literal_argv in {("swiftformat",), ("swiftformat", ".")} else "protected",
    )


# ----------------------------------------------------------------------
# T6: High-Risk npm Registry Operations (Ask Confirmation) — TK-51
# ----------------------------------------------------------------------

_NPM_REGISTRY_MUTATE = frozenset({"owner", "access", "org", "team"})


def _check_high_risk_npm(command: str, raw_tokens: list[str], *, literal_argv=None) -> SecurityDecision | None:
    """T6 registry-mutation gate for npm, precedent ``_check_high_risk_cargo``.

    `npm publish` uploads to the public registry; `owner`/`access`/`org`/
    `team` mutate registry ownership and access metadata — all ask.
    `publish --dry-run` performs no upload and stays allow. `npm token ...`
    is denied earlier by the T1 credential gate (explicit regression test).
    """
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens or os.path.basename(tokens[0]) != "npm":
        return None

    vi = _first_positional(tokens)
    if vi is None:
        return None
    verb = tokens[vi]

    if verb == "publish":
        if "--dry-run" in tokens[vi + 1:]:
            return None
        return _t6_ask(
            "npm", "npm publish uploads a package to the public registry, requiring human confirmation", "F17",
        )
    if verb in _NPM_REGISTRY_MUTATE:
        return _t6_ask(
            "npm", f"npm {verb} mutates registry ownership or access metadata, requiring human confirmation", "F17",
        )
    return None


# ----------------------------------------------------------------------
# T6: High-Risk Cloud/Infra CLI Mutations (Ask Confirmation)
# ----------------------------------------------------------------------

# Declarative verb table: tool -> tuple of specs; each spec is a token
# subsequence that must appear in order among the command arguments.
# A spec ending in a "--" token additionally requires that flag verbatim
# (e.g. vercel deploy --prod; preview deploys stay allow).
# Token equality is exact: "--rm" never matches "rm", "delete-target"
# never matches "delete".
# TK-70 REQ-03: before the match a token starting with "-" and carrying
# "=" is reduced to its flag part (`--prod=false` -> `--prod`,
# `-out=false` -> `-out`); the value never becomes a scan token and the
# flag is never removed. This is the only normalization - whether a value
# means on or off belongs to the tool's own parser (vercel reads
# `--prod=false` as prod; bq's dry-run literal is handled by its
# predicate), so every `=`-spelling counts as the flag being present
# (safe side).
# Where a literal invocation provides argument roles (see below), actual
# tool actions and value operands are distinguished before table matching.
#
# Cloud/infra family specs are generated from the declarative cli_families
# table (TK-39): the 6 pre-existing cloud entries live there byte-identically;
# flyctl was new in TK-39. docker moved to FAMILIES in TK-41, kubectl/helm in
# TK-40 and terraform in TK-43 (N-F1): a stale entry here would shadow the
# family ask_specs through the setdefault loop below — a record must live in
# exactly one place. Non-cloud entries stay verbatim below.
_T6_NON_CLOUD_ASK_TABLE: dict[str, tuple[tuple[str, ...], ...]] = {
    "simctl": (("erase",), ("delete",)),
    "flutter": (("clean",),),
    "xcodebuild": (("clean",),),
    "pod": (("deintegrate",),),
    # TK-70 REQ-03: heads without a rewrite family - ask only, never
    # rewritten (INV-05). Firebase colon-form subcommands are single tokens.
    "firebase": (("deploy",), ("functions:secrets:set",)),
    "gsutil": (("rm",),),
    "twine": (("upload",),),
    "gem": (("push",),),
    "poetry": (("publish",),),
    "pnpm": (("publish",),),
    "yarn": (("publish",),),
    "bun": (("publish",),),
    "uv": (("publish",),),
    # Heroku's documented spelling is the colon form; the two-token form
    # stays as the REQ-03 spec. `config:unset` is the deletion sibling.
    "heroku": (("config", "set"), ("config:set",), ("config:unset",)),
    # Stripe CLI verbs that change remote payment objects.
    "stripe": (("create",), ("update",), ("delete",), ("cancel",),
               ("refund",), ("capture",), ("confirm",)),
}

T6_ASK_TABLE: dict[str, tuple[tuple[str, ...], ...]] = dict(_T6_NON_CLOUD_ASK_TABLE)
for _head, _spec in cli_families.FAMILIES.items():
    T6_ASK_TABLE.setdefault(_head, _spec["ask_specs"])
del _head, _spec

# Gate-only aliases preserve the existing effect category and hook explanation.
_T6_HEAD_ALIASES = {"fly": "flyctl", "wget2": "wget"}

# These commands use the first operand as their verb. A later verb-like
# argument is often a package name, release, or configuration value.
_EXTERNAL_EFFECT_VERBS = {
    "twine": {"register": "register"},
    "firebase": {"functions:secrets:destroy": "functions:secrets:destroy"},
    "helm": {"delete": "uninstall", "del": "uninstall", "un": "uninstall"},
    "bq": {"mk": "mk", "load": "load"},
}
_EXTERNAL_GLOBAL_VALUES = {
    "firebase": frozenset({"-P", "--project", "-c", "--config", "--token", "--account"}),
    "helm": frozenset({
        "--burst-limit", "--color", "--colour", "--content-cache", "--kube-apiserver",
        "--kube-as-group", "--kube-as-user", "--kube-ca-file", "--kube-context",
        "--kube-tls-server-name", "--kube-token", "--kubeconfig", "-n", "--namespace",
        "--qps", "--registry-config", "--repository-cache", "--repository-config",
    }),
    "bq": frozenset({
        "--alpha", "--api", "--api_version", "--apilog", "--bigqueryrc", "--bigquery_discovery_api_key",
        "--ca_certificates_file", "--dataset_id", "-d", "--discovery_file", "--format",
        "--httplib2_debuglevel", "--job_id", "-j", "--job_property", "--location",
        "--max_rows_per_request", "--project_id", "--proxy_address", "--proxy_port",
        "--proxy_username", "--proxy_password", "--request_reason", "--request_timeout",
        "--trace", "--universe_domain",
    }),
}


def _gem_yank(args: list[str]) -> bool:
    # RubyGems 3.0: GemRunner removes build args, ConfigFile consumes
    # global options, then CommandManager dispatches the first operand.
    rest = iter(args[:args.index("--")] if "--" in args else args)
    command = []
    for token in rest:
        if token == "--config-file":
            next(rest, None)
        elif not token.startswith("--config-file=") and token not in {"--backtrace", "--traceback", "--debug"}:
            command.append(token)
    if not command or command[0].lower() not in {"y", "ya", "yan", "yank"}:
        return False
    try:
        options, _ = getopt.gnu_getopt(command[1:], "v:k:hVq", (
            "version=", "platform=", "host=", "key=", "otp=", "help", "verbose",
            "no-verbose", "quiet", "silent", "backtrace", "debug", "norc",
        ))
    except getopt.GetoptError:
        return True
    return not any(name in {"-h", "--help"} for name, _ in options)


def _external_effect_verb(head: str, args: list[str]) -> str | None:
    if args and args[0] in {"-h", "--help"}:
        return None
    index = _first_positional(args, start=0, value_options=_EXTERNAL_GLOBAL_VALUES.get(head, ()))
    if index is None or args[index] not in _EXTERNAL_EFFECT_VERBS[head]:
        return None
    verb = _EXTERNAL_EFFECT_VERBS[head][args[index]]
    # Only treat an unambiguous option as help. After -- it is an
    # operand, and immediately after a flag it may be that flag's value.
    for i in range(index + 1, len(args)):
        if args[i] == "--":
            break
        if args[i] in {"--help", "-h"} and not args[i - 1].startswith("-"):
            return None
    return verb


def _t6_table_token(token: str) -> str:
    """The table-match spelling of one argv token: a `-`-prefixed token
    carrying `=` keeps only its flag part (`--prod=false` -> `--prod`);
    every other token is unchanged."""
    if token.startswith("-") and "=" in token:
        return token.split("=", 1)[0]
    return token


def _pflag_option(args, index, values, booleans):
    """A proven Docker/Cobra option, with its argv width."""
    token = args[index]
    if token.startswith("--"):
        name, equals, _ = token.partition("=")
        if name in booleans or (name in values and equals):
            return name, 1
        if name not in values:
            return None
    else:
        for offset, letter in enumerate(token[1:], start=2):
            name = "-" + letter
            tail = token[offset:]
            if name in values:
                if tail:
                    return name, 1
                break
            if name not in booleans:
                return None
            if not tail or tail.startswith("="):
                return name, 1
        else:
            return None
    if index + 1 < len(args) and not args[index + 1].startswith("-"):
        return name, 2
    return None


def _docker_logs_path(args):
    # Docker documents `container logs` as the same command as `logs`.
    i = 0
    while i < len(args) and args[i].startswith("-"):
        option = _pflag_option(args, i, cli_families.DOCKER_GLOBAL_VALUE_FLAGS, cli_families.DOCKER_GLOBAL_BOOL_FLAGS)
        if option is None:
            return False
        i += option[1]
    return args[i:i + 1] == ["logs"] or args[i:i + 2] == ["container", "logs"]


def _kubectl_get_namespace_values(args):
    kubectl = cli_families.FAMILIES["kubectl"]
    value_positions = set()
    has_get = False
    i = 0
    while i < len(args):
        if args[i].startswith("-"):
            option = _pflag_option(args, i, kubectl["value_flags"], kubectl["global_flags"])
            if option is None:
                break
            name, width = option
            if width == 2 and name in {"-n", "--namespace"}:
                value_positions.add(i + 1)
            i += width
            continue
        if not has_get and args[i] != "get":
            break
        has_get = True
        i += 1
    return value_positions if has_get else None


def _xcodebuild_settings_query(args):
    """Apple's settings query with literal selection options and no actions."""
    display = False
    i = 0
    while i < len(args):
        token = args[i]
        if token == "-showBuildSettings":
            display = True
        elif token in {"-project", "-workspace", "-scheme", "-destination", "-configuration"}:
            if i + 1 == len(args) or args[i + 1].startswith("-"):
                return False
            i += 1
        elif token not in {"-json", "-quiet", "-verbose"}:
            return False
        i += 1
    return display


def _tool_action_args(head, args, operation):
    if not operation or operation[0] != head:
        return args
    literal_args = operation[1:]
    if not literal_args or args[:len(literal_args)] != literal_args:
        return args
    if head == "docker" and _docker_logs_path(literal_args):
        return ()
    if head == "kubectl":
        namespace_values = _kubectl_get_namespace_values(literal_args)
        if namespace_values:
            return [token for i, token in enumerate(args) if i not in namespace_values]
    if head == "xcodebuild" and _xcodebuild_settings_query(literal_args):
        return ()
    return args


# ----------------------------------------------------------------------
# TK-70 REQ-03: external-mutation predicates (heads whose ask condition is
# not a fixed token subsequence, or whose parser has a semantic exception)
# ----------------------------------------------------------------------

def _t6_ask(head: str, reason: str, family="F29", *, effect="protected", alternative=(),
            position=(), public_reason=None) -> SecurityDecision:
    decision = SecurityDecision(
        decision="ask",
        reason=reason,
        category="T6_HIGH_RISK_" + head.upper(),
    )
    asks = []
    _record_ask(asks, decision, *position, rule=head + " " + family, public_reason=public_reason,
                facts=ConfirmationFacts(family, effect, alternative))
    return _confirmed_asks(asks)


# aws/az: default-ask; allow only when every operand after the service name
# starts with an observational verb. Global value-taking options are from
# `aws help` (AWS CLI v2: --endpoint-url, --output, --query, --profile,
# --region, --color, --ca-bundle, --cli-read-timeout, --cli-connect-timeout,
# --cli-binary-format, --cli-error-format) and `az --help` (--output/-o,
# --query, --subscription); every other `-` token is a one-token boolean.
_AWS_GLOBAL_VALUE_FLAGS = frozenset({
    "--endpoint-url", "--output", "--query", "--profile", "--region",
    "--color", "--ca-bundle", "--cli-read-timeout",
    "--cli-connect-timeout", "--cli-binary-format", "--cli-error-format",
})
_AZ_GLOBAL_VALUE_FLAGS = frozenset({
    "--output", "-o", "--query", "--subscription",
})
_AWS_AZ_RO_PREFIX = re.compile(
    r"^(?:get|list|describe|show|head|ls|view|check|status|whoami|help|version)",
    re.IGNORECASE,
)


def _aws_az_operands(args: list[str], value_flags: frozenset) -> list[str]:
    """Positional operands of an aws/az argv: flags and their space-form
    values are skipped; `--` ends option parsing."""
    operands = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            operands.extend(args[i + 1:])
            break
        if tok.startswith("-") and tok != "-":
            if "=" not in tok and tok in value_flags and i + 1 < len(args):
                i += 1
            i += 1
            continue
        operands.append(tok)
        i += 1
    return operands


def _aws_az_mutation(head: str, args: list[str]) -> bool:
    """The first operand is the service/namespace; any later operand that
    does not start with an observational verb marks the command as a
    mutation (rare false asks are the safe direction, A4)."""
    value_flags = _AWS_GLOBAL_VALUE_FLAGS if head == "aws" else _AZ_GLOBAL_VALUE_FLAGS
    operands = _aws_az_operands(args, value_flags)
    return any(not _AWS_AZ_RO_PREFIX.match(tok) for tok in operands[1:])


# curl: data/form/upload flags ask in every spelling; -X/--request asks when
# its method mutates. `curl --help all` (curl 8.x) is the short-option
# source: the data/method letters are checked before the value-consuming
# table, so attached values (-dfoo, -XPOST) still count while `-Hd` (header
# value "d") does not.
_CURL_DATA_LONG_FLAGS = frozenset({
    "--data", "--data-ascii", "--data-binary", "--data-raw",
    "--data-urlencode", "--form", "--form-string", "--json",
    "--upload-file",
})
_CURL_REQUEST_LONG_FLAGS = frozenset({"--request"})
_CURL_VALUE_SHORT_LETTERS = frozenset("AbcCdDeEFHKmoPQrtTuUwxXyYz")
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _short_cluster_forms(body: str, tracked: str, value_letters: frozenset):
    """The first tracked letter of a short-option cluster and its attached
    rest; scanning stops at the first value-taking letter, whose rest is
    that option's attached value (`-Hd` is header "d", not -d)."""
    for idx, ch in enumerate(body):
        if ch in tracked:
            return ch, body[idx + 1:]
        if ch in value_letters:
            return None
    return None


def _method_is_mutating(method: str) -> bool:
    return method.lstrip("=").strip().upper() in _MUTATING_HTTP_METHODS


def _curl_asks(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            if name in _CURL_DATA_LONG_FLAGS:
                return True
            if name in _CURL_REQUEST_LONG_FLAGS:
                if sep:
                    if _method_is_mutating(value):
                        return True
                elif i + 1 < len(args) and _method_is_mutating(args[i + 1]):
                    return True
                i += 1
        elif tok.startswith("-") and len(tok) > 1:
            found = _short_cluster_forms(tok[1:], "dFTX", _CURL_VALUE_SHORT_LETTERS)
            if found is not None:
                letter, rest = found
                if letter != "X":
                    return True
                method = rest
                if not method and i + 1 < len(args):
                    method = args[i + 1]
                if _method_is_mutating(method):
                    return True
        i += 1
    return False


# wget: GNU getopt_long resolves a unique long-option prefix, so the
# minimal unambiguous prefix of the two post options (both data flags, so
# their shared prefix is safe) and of --method match as well. GNU wget has
# no short spelling for any of them. A non-GET --method asks, GET does not.
_WGET_DATA_LONG_FLAGS = ("--post-data", "--post-file")
_WGET_METHOD_LONG_FLAG = "--method"
_WGET_DATA_MIN_PREFIX = "--post"
_WGET_METHOD_MIN_PREFIX = "--meth"
_WGET2_DATA_LONG_FLAGS = frozenset((*_WGET_DATA_LONG_FLAGS, "--body-data", "--body-file"))
# Wget2 src/options.c: value-taking options consume the next argv word
# even when it starts with a dash. Preserve that binding before scanning.
_WGET2_VALUE_SHORT_LETTERS = frozenset("ABDIOPQRTUXaeilnotw")
_WGET2_VALUE_LONG_FLAGS = frozenset("""
--accept --accept-regex --append-output --backups --base --bind-address --bind-interface --ca-certificate
--ca-directory --certificate --certificate-type --chunk-size --config --connect-timeout --cookie-suffixes
--crl-file --cut-dirs --default-http-port --default-https-port --default-page --directory-prefix
--dns-cache-preload --dns-timeout --domains --egd-file --exclude-directories --exclude-domains --filter-mime-type
--follow-tags --header --hpkp-file --hsts-file --hsts-preload-file --http-password --http-proxy --http-proxy-password
--http-proxy-user --http-user --http2-request-window --https-enforce --https-proxy --ignore-tags --include-directories
--input-encoding --input-file --level --limit-rate --load-cookies --local-encoding --local-plugin --max-redirect
--max-threads --n --netrc-file --ocsp-file --ocsp-server --output-document --output-file --password --plugin
--plugin-dirs --plugin-opt --prefer-family --private-key --private-key-type --progress --quota --random-file
--read-timeout --referer --regex-type --reject --reject-regex --remote-encoding --report-speed --restrict-file-names
--retry-on-http-error --save-content-on --save-cookies --secure-protocol --signature-extensions --start-pos
--stats-dns --stats-ocsp --stats-server --stats-site --stats-tls --timeout --tls-session-file --tries --use-askpass
--user --user-agent --wait
""".split())


def _wget_form(name: str) -> str | None:
    if len(name) >= len(_WGET_DATA_MIN_PREFIX) and any(
        flag.startswith(name) for flag in _WGET_DATA_LONG_FLAGS
    ):
        return "data"
    if len(name) >= len(_WGET_METHOD_MIN_PREFIX) and _WGET_METHOD_LONG_FLAG.startswith(name):
        return "method"
    return None


def _wget2_execute_asks(setting: str) -> bool:
    key, equals, value = setting.partition("=")
    if not equals:
        return False
    # Wget2's -e/--execute reads wgetrc-style keys, ignoring case and
    # hyphen/underscore differences (set_long_option in src/options.c).
    key = key.upper().replace("-", "").replace("_", "")
    if key in {"BODYDATA", "BODYFILE", "POSTDATA", "POSTFILE"}:
        return True
    return key == "METHOD" and value.strip().upper() not in {"", "GET", "HEAD", "OPTIONS"}


def _wget_asks(args: list[str], *, wget2: bool = False) -> bool:
    effect = False
    i = 0
    while i < len(args):
        tok = args[i]
        if wget2 and tok == "--":
            break
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            form = _wget_form(name) if not wget2 else None
            if form == "data":
                return True
            if wget2 and name in {"--help", "--version"}:
                return False
            if wget2 and name in _WGET2_DATA_LONG_FLAGS:
                effect = True
                i += 1 if sep else 2
                continue
            if form == "method" or (wget2 and name == _WGET_METHOD_LONG_FLAG):
                method = value if sep else (args[i + 1] if i + 1 < len(args) else "")
                observe = ("", "GET", "HEAD", "OPTIONS") if wget2 else ("", "GET")
                if method.lstrip("=").strip().upper() not in observe:
                    if not wget2:
                        return True
                    effect = True
                i += 1 if sep else 2
                continue
            if wget2 and name in {"--execute", "--no-execute", "--no_execute"}:
                setting = value if sep else (args[i + 1] if i + 1 < len(args) else "")
                effect |= _wget2_execute_asks(setting)
                i += 1 if sep else 2
                continue
            if wget2 and not sep and name in _WGET2_VALUE_LONG_FLAGS:
                i += 2
                continue
        elif wget2 and tok.startswith("-"):
            option = next((j for j in range(1, len(tok)) if tok[j] in _WGET2_VALUE_SHORT_LETTERS), None)
            if any(ch in "hV" for ch in tok[1:option]):
                return False
            if option is not None:
                inline = tok[option + 1:]
                if tok[option] == "e":
                    setting = inline or (args[i + 1] if i + 1 < len(args) else "")
                    effect |= _wget2_execute_asks(setting)
                i += 1 if inline else 2
                continue
        i += 1
    return effect


# gsutil 5.37 getopt syntax (gslib/utils/arg_helper.py, commands/cp.py,
# commands/mv.py and commands/rsync.py). The destination is the final
# operand, including for cp/mv -I, which takes source URLs on stdin.
_GSUTIL_GLOBAL_SHORT = "dDvo:?h:i:u:mq"
_GSUTIL_GLOBAL_LONG = (
    "debug", "detailedDebug", "version", "option", "help", "header",
    "impersonate-service-account=", "multithreaded", "quiet",
    "testexceptiontraces", "trace-token=", "perf-trace-token=",
)
_GSUTIL_COPY_OPTS = "a:AcDeIL:MNnpPrRs:tUvz:Zj:J"
_GSUTIL_RSYNC_OPTS = "a:cCdenpPriRuUx:y:j:J"


def _gsutil_transfer_effect(args: list[str]) -> str | None:
    try:
        global_opts, tail = getopt.getopt(args, _GSUTIL_GLOBAL_SHORT, _GSUTIL_GLOBAL_LONG)
        if not tail or tail[0] not in {"cp", "mv", "rsync"}:
            return None
        if any(opt in {"-?", "--help", "-v", "--version"} for opt, _ in global_opts):
            return None
        verb, *operands = tail
        options, operands = getopt.getopt(operands, _GSUTIL_RSYNC_OPTS if verb == "rsync" else _GSUTIL_COPY_OPTS)
    except getopt.GetoptError:
        return None
    flags = {opt for opt, _ in options}
    if not operands or (len(operands) < 2 and "-I" not in flags):
        return None
    if verb == "rsync" and "-n" in flags:
        return None
    if verb == "mv" or "-M" in flags:
        return f"gsutil {verb} removes source files or objects after copying"
    if verb == "rsync" and "-d" in flags:
        return "gsutil rsync -d may delete files or objects at the destination"
    if operands[-1].startswith(("gs://", "s3://")):
        return f"gsutil {verb} writes to a remote destination"
    return None


# mysql -e/--execute and mongosh --eval payloads: a mutating statement or
# JS call in the inline payload asks. SQL verbs are word-boundary matched,
# case-insensitively; the mongosh pattern covers `db.<collection>.<verb>`
# and the getCollection(...) accessor form.
_MYSQL_SQL_MUTATORS = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|REPLACE|TRUNCATE|SET"
    r"|GRANT|REVOKE)\b",
    re.IGNORECASE,
)
# mysql short options consuming a value (mysql --help): -u user, -h host,
# -p password, -P port, -S socket, -D database, -e execute, -O variable.
_MYSQL_VALUE_SHORT_LETTERS = frozenset("uhpPSDeO")
_MONGOSH_JS_MUTATORS = re.compile(
    r"\bdb\b[^\n;]*\.(?:insert|insertOne|insertMany|update|updateOne"
    r"|updateMany|replaceOne|delete|deleteOne|deleteMany|drop|dropDatabase"
    r"|renameCollection|bulkWrite)\b",
    re.IGNORECASE,
)
# mongosh's arg-parser CLI schema: string/array options consume a value,
# including file's -f alias. Short groups are disabled. Once a connection
# operand is consumed, remaining positionals are script paths.
_MONGOSH_VALUES = frozenset({
    "--apiVersion", "--authenticationDatabase", "--authenticationMechanism", "--awsAccessKeyId",
    "--awsIamSessionToken", "--awsSecretAccessKey", "--awsSessionToken", "--browser", "--csfleLibraryPath",
    "--cryptSharedLibPath", "--db", "--eval", "--file", "-f", "--gssapiServiceName",
    "--gssapiHostName", "--sspiHostnameCanonicalization", "--sspiRealmOverride", "--host",
    "--jsContext", "--keyVaultNamespace", "--kmsURL", "--locale", "--oidcFlows", "--oidcRedirectUri",
    "--oidcRedirectUrl", "--password", "-p", "--port", "--username", "-u", "--tlsCAFile",
    "--tlsCertificateKeyFile", "--tlsCertificateKeyFilePassword", "--tlsCertificateSelector",
    "--tlsCRLFile", "--tlsDisabledProtocols", "--sslCAFile", "--sslPEMKeyFile",
    "--sslPEMKeyPassword", "--sslCertificateSelector", "--sslCRLFile", "--sslDisabledProtocols",
})
_MONGOSH_CONTROL_FLAGS = frozenset({"help", "version", "nodb"})


def _mysql_eval_payload(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--execute" or tok.startswith("--execute="):
            if "=" in tok:
                return tok.split("=", 1)[1]
            return args[i + 1] if i + 1 < len(args) else ""
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            found = _short_cluster_forms(tok[1:], "e", _MYSQL_VALUE_SHORT_LETTERS)
            if found is not None:
                _, rest = found
                return rest if rest else (args[i + 1] if i + 1 < len(args) else "")
        i += 1
    return None


def _mongosh_checks(args: list[str]) -> SecurityDecision | None:
    controls = {}
    effects = []
    positionals = []
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            positionals.extend(enumerate(args[i + 1:], i + 3))
            break
        name, sep, value = token.partition("=")
        control = "help" if name == "-h" else name.removeprefix("--").removeprefix("no-")
        if name in _MONGOSH_VALUES:
            position = i + 2
            if not sep and i + 1 < len(args) and not args[i + 1].startswith("-"):
                value = args[i + 1]
                i += 1
            if name in {"--file", "-f"} and value:
                effects.append((position, "file"))
            if name == "--eval" and _MONGOSH_JS_MUTATORS.search(value):
                effects.append((position, "eval"))
        elif name.startswith("-") and control in _MONGOSH_CONTROL_FLAGS:
            if not sep and args[i + 1:i + 2] in (["false"], ["true"]):
                i += 1
                value = args[i]
            controls[control] = not name.startswith("--no-") and value != "false"
        elif not token.startswith("-"):
            positionals.append((i + 2, token))
        i += 1
    if controls.get("help") or controls.get("version"):
        return None
    for index, (position, token) in enumerate(positionals):
        if index or controls.get("nodb") or (
            not token.startswith(("mongodb://", "mongodb+srv://")) and token.endswith((".js", ".mongodb"))
        ):
            effects.append((position, "file"))
    asks = []
    for position, effect in sorted(effects):
        reason = ("mongosh executes a JavaScript file and requires human confirmation" if effect == "file"
                  else "mongosh --eval payload carries a mutating JavaScript call and requires human confirmation")
        location = (("argument", position),) if len(effects) > 1 else ()
        _record_ask(asks, _t6_ask("mongosh", reason, position=location))
    return _confirmed_asks(asks)


# Wrapper targets: make, npm run/run-script and just recipes whose name
# carries a deploy/release/publish marker. For make and just every
# positional is scanned (the first may be a value of `-f`/`-C`; a marker on
# a recipe argument is the safe-direction false positive), for npm the
# token right after `run`/`run-script`.
_DEPLOY_MARKERS = ("deploy", "release", "publish")


def _has_deploy_marker(token: str) -> bool:
    low = token.lower()
    return any(marker in low for marker in _DEPLOY_MARKERS)


def _positional_marker_asks(args: list[str]) -> bool:
    return any(
        not tok.startswith("-") and "=" not in tok and _has_deploy_marker(tok)
        for tok in args
    )


def _npm_run_target_asks(args: list[str]) -> bool:
    for idx, tok in enumerate(args):
        if tok not in ("run", "run-script"):
            continue
        for candidate in args[idx + 1:]:
            if candidate.startswith("-"):
                continue
            return _has_deploy_marker(candidate)
        return False
    return False


# gh api: the whole mutating HTTP class - a mutating -X/--method/--request
# or any POST-implying field/input flag asks. -R/--repo/--hostname are the
# only value-taking globals before the `api` verb; inside, -H/-q are the
# value-taking shorts that stop a cluster scan.
_GH_API_METHOD_LONG_FLAGS = frozenset({"--method", "--request"})
_GH_API_POST_LONG_FLAGS = frozenset({"--field", "--raw-field", "--input"})
_GH_API_VALUE_SHORT_LETTERS = frozenset("Hq")


def _gh_api_args(args: list[str]) -> list[str] | None:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-R", "--repo", "--hostname"):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return args[i + 1:] if tok == "api" else None
    return None


def _gh_api_mutation(args: list[str]) -> bool:
    api_args = _gh_api_args(args)
    if api_args is None:
        return False
    i = 0
    while i < len(api_args):
        tok = api_args[i]
        if tok.startswith("--"):
            name, sep, value = tok.partition("=")
            if name in _GH_API_POST_LONG_FLAGS:
                return True
            if name in _GH_API_METHOD_LONG_FLAGS:
                method = value if sep else (api_args[i + 1] if i + 1 < len(api_args) else "")
                if _method_is_mutating(method):
                    return True
                i += 1
        elif tok.startswith("-") and len(tok) > 1:
            found = _short_cluster_forms(tok[1:], "fFX", _GH_API_VALUE_SHORT_LETTERS)
            if found is not None:
                letter, rest = found
                if letter in ("f", "F"):
                    return True
                method = rest
                if not method and i + 1 < len(api_args):
                    method = api_args[i + 1]
                if _method_is_mutating(method):
                    return True
        i += 1
    return False


# bq: query/rm/update ask; the only exemption is a dry-run query, and it is
# a POSITIVE list (E-007): a bare --dry_run/--dry-run or =true|=1|=t (case-
# insensitive). Every other value - including false/0/f/no/n/off - and the
# absence of the flag ask.
_BQ_MUTATING_VERBS = frozenset({"query", "rm", "update"})
_BQ_DRY_RUN_NAMES = frozenset({"--dry_run", "--dry-run"})
_BQ_DRY_RUN_TRUE = frozenset({"", "true", "1", "t"})


def _bq_query_asks(args: list[str]) -> bool:
    verb = next((tok for tok in args if tok in _BQ_MUTATING_VERBS), None)
    if verb is None:
        return False
    if verb != "query":
        return True
    dry_run = None
    for tok in args:
        name, sep, value = tok.partition("=")
        if name in _BQ_DRY_RUN_NAMES:
            dry_run = value if sep else ""
    if dry_run is None:
        return True
    return dry_run.strip().lower() not in _BQ_DRY_RUN_TRUE


_GH_COLLABORATION = frozenset({
    (kind, action) for kind in ("pr", "issue") for action in ("create", "comment", "edit", "close")
})
_GH_COLLABORATION_VALUES = {
    "title": ("-t", "--title"), "body": ("-b", "--body"), "head": ("-H", "--head"),
    "base": ("-B", "--base"), "repo": ("-R", "--repo"),
}
_RE_GH_REPOSITORY = re.compile(r"(?:[A-Za-z0-9.-]+/)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_RE_GH_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*")
_RE_GH_HEAD = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9-]*:)?" + _RE_GH_BRANCH.pattern)
_RE_GH_NUMBER = re.compile(r"[1-9][0-9]*")
_RE_LOCAL_MANIFEST = re.compile(r"(?:\./)?(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml")
_RE_SIMULATOR_UDID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_TK70_INFRA_ACTIONS = frozenset({
    ("gcloud", "deploy"), ("gcloud", "storage", "rm"), ("helm", "install"), ("helm", "upgrade"),
    ("kubectl", "patch"), ("kubectl", "rollout", "restart"), ("kubectl", "edit"), ("kubectl", "debug"),
    ("kubectl", "cp"), ("kubectl", "label"), ("kubectl", "annotate"), ("kubectl", "set"),
    ("kubectl", "create"), ("kubectl", "replace"), ("kubectl", "drain"), ("terraform", "import"),
    ("vercel", "env", "pull"), ("vercel", "env", "add"), ("wrangler", "secret", "put"),
})


def _gh_value(args, index, names):
    token = args[index]
    name, equals, value = token.partition("=")
    if name in names:
        if equals:
            return value, index + 1
        if index + 1 < len(args):
            return args[index + 1], index + 2
    if token.startswith(names[0]) and len(token) > len(names[0]):
        return token[len(names[0]):], index + 1
    return "", index


def _gh_operation(words):
    if not words or words[0] != "gh":
        return (), 0, ""
    repo, index = _gh_value(words, 1, _GH_COLLABORATION_VALUES["repo"]) if len(words) > 1 else ("", 1)
    return words[index:index + 2], index, repo


def _gh_add_only(words, operation, index, repo):
    """Proof for the documented create/append forms, consuming option values first."""
    if operation not in _GH_COLLABORATION or operation[1] not in {"create", "comment"}:
        return False
    kind, action = operation
    values = {} if index == 1 else {"repo": repo}
    index += 2
    fields = {"body", "repo"}
    if action == "create":
        fields.add("title")
    if (kind, action) == ("pr", "create"):
        fields.update(("head", "base"))

    number = None
    other_flags = set()
    while index < len(words):
        token = words[index]
        if action == "comment" and number is None and _RE_GH_NUMBER.fullmatch(token):
            number = token
            index += 1
            continue
        if (kind, action) == ("pr", "create") and token in {
            "--draft", "-d", "--no-maintainer-edit", "--no-maintainer-edit=true",
        }:
            flag = "draft" if token in {"--draft", "-d"} else "no-maintainer-edit"
            if flag in other_flags:
                return False
            other_flags.add(flag)
            index += 1
            continue
        for field in fields:
            value, next_index = _gh_value(words, index, _GH_COLLABORATION_VALUES[field])
            if next_index != index:
                if field in values:
                    return False
                values[field] = value
                index = next_index
                break
        else:
            return False

    if "repo" in values and not _RE_GH_REPOSITORY.fullmatch(values["repo"]):
        return False
    if "body" not in values or (action == "comment" and (not number or not values["body"].strip())):
        return False
    if action == "create" and not values.get("title", "").strip():
        return False
    if "base" in values and not _RE_GH_BRANCH.fullmatch(values["base"]):
        return False
    if (kind, action) == ("pr", "create"):
        head = values.get("head", "")
        if not _RE_GH_HEAD.fullmatch(head) or (":" in head and "no-maintainer-edit" not in other_flags):
            return False
    return True


def _bounded_kubectl_preview(words):
    if len(words) != 5 or words[:2] != ("kubectl", "apply"):
        return False
    args = words[2:]
    if args[0] == "--dry-run=server":
        args = args[1:]
    elif args[-1] == "--dry-run=server":
        args = args[:-1]
    else:
        return False
    return args[0] in {"-f", "--filename"} and bool(_RE_LOCAL_MANIFEST.fullmatch(args[1]))


def _table_facts(head, spec, args, literal_argv):
    words = tuple(literal_argv or ())
    if head == "gh":
        action, index, repo = _gh_operation(words)
        if _gh_add_only(words, action, index, repo):
            return "F20", "add-only", ()
        if action in _GH_COLLABORATION or (not action and spec in _GH_COLLABORATION):
            return "F20", "protected", ()
        if spec in {("repo", "clone"), ("gist", "clone"), ("pr", "checkout"), ("repo", "set-default")}:
            if (words[:3] == ("gh", "repo", "set-default") and len(words) == 4
                    and _RE_GH_REPOSITORY.fullmatch(words[3])):
                return "F19", "bounded", ()
            return "F19", "protected", ()
        return ("F29" if spec[0] in {"secret", "variable"} else "F21"), "protected", ()
    if head == "docker":
        if spec == ("push",):
            return "F29", "protected", ()
        docker_verbs = cli_families.effective_verbs((head, *args), cli_families.DOCKER_GLOBAL_VALUE_FLAGS)
        first_verb = next((tok for tok in docker_verbs if tok not in cli_families.DOCKER_GLOBAL_BOOL_FLAGS), "")
        volume_flag = any(
            tok.partition("=")[0] == "--volumes" or (tok.startswith("-") and not tok.startswith("--") and "v" in tok)
            for tok in args
        )
        return ("F16" if first_verb == "volume" or volume_flag else "F15"), "protected", ()

    if head in {"flutter", "xcodebuild"} and spec == ("clean",):
        return "F12", "bounded" if words == (head, "clean") else "protected", ()
    if head == "pod" and spec == ("deintegrate",):
        return "F13", "bounded" if words == ("pod", "deintegrate") else "protected", ()
    if head == "simctl":
        sim = words[1:] if words[:1] == ("xcrun",) else words
        bounded = sim == ("simctl", "delete", "unavailable") or (
            len(sim) == 3 and sim[:2] == ("simctl", "erase") and _RE_SIMULATOR_UDID.fullmatch(sim[2])
        )
        return "F14", "bounded" if bounded else "protected", ()

    if head == "terraform" and spec == ("plan", "-out"):
        if (len(words) == 4 and words[:3] == ("terraform", "plan", "-out")) or (
            len(words) == 3 and words[:2] == ("terraform", "plan") and words[2].startswith("-out=")
        ):
            return "F18b", "protected", ("terraform", "plan")
        return "F18b", "protected", ()
    if head == "vercel" and spec == ("deploy", "--prod"):
        return "F18a", "protected", ()
    if words == ("terraform", "state", "list") or (head == "kubectl" and _bounded_kubectl_preview(words)):
        return "F18c", "bounded", ()
    if (head, *spec) in _TK70_INFRA_ACTIONS:
        return "F29", "protected", ()
    if head in {"terraform", "kubectl", "helm", "gcloud", "vercel", "netlify", "railway", "wrangler",
                "supabase", "flyctl", "redis-cli"}:
        if (words[:2] in {("wrangler", "deploy"), ("flyctl", "deploy"), ("fly", "deploy"), ("netlify", "deploy")}
                or words[:3] == ("supabase", "db", "reset") or words[:3] == ("terraform", "state", "list")):
            return "F18c", "protected", ()
        return "F18", "protected", ()
    return "F29", "protected", ()


def _check_high_risk_tools(command: str, raw_tokens: list[str], *, literal_argv=None) -> SecurityDecision | None:
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens:
        return None
    head = os.path.basename(tokens[0])
    lookup = _T6_HEAD_ALIASES.get(head, head)
    args = tokens[1:]

    specs = T6_ASK_TABLE.get(lookup)
    if specs:
        action_args = args
        if lookup in {"docker", "kubectl", "xcodebuild"}:
            action_args = _tool_action_args(lookup, args, _literal_operation(raw_tokens, literal_argv))
        scan_args = [_t6_table_token(tok) for tok in action_args]
        for spec in specs:
            # Ordered subsequence scan: interleaved flags/args are skipped;
            # spec tokens must match exactly and in order. A trailing "--"
            # element is a mandatory flag matched by the same exact equality.
            cursor = 0
            for spec_tok in spec:
                while cursor < len(scan_args) and scan_args[cursor] != spec_tok:
                    cursor += 1
                if cursor == len(scan_args):
                    break
                cursor += 1
            else:
                family, effect, alternative = _table_facts(lookup, spec, args, literal_argv)
                public_reason = None
                if family == "F20":
                    action, _, _ = _gh_operation(tuple(literal_argv or ()))
                    if action in _GH_COLLABORATION and action != spec:
                        public_reason = f"Executing gh {' '.join(action)} requires human confirmation"
                return _t6_ask(
                    lookup, f"Executing {lookup} {' '.join(spec)} requires human confirmation",
                    family, effect=effect, alternative=alternative,
                    position=(("argument", 1),), public_reason=public_reason,
                )

    if lookup in _EXTERNAL_EFFECT_VERBS:
        verb = _external_effect_verb(lookup, _operation_tokens(raw_tokens)[1:])
        if verb:
            return _t6_ask(
                lookup, f"Executing {lookup} {verb} requires human confirmation",
                "F18" if lookup == "helm" else "F29",
            )
    if lookup == "gem" and _gem_yank(_operation_tokens(raw_tokens)[1:]):
        return _t6_ask(lookup, "Executing gem yank requires human confirmation")
    if lookup == "gsutil":
        effect = _gsutil_transfer_effect(_operation_tokens(raw_tokens)[1:])
        if effect:
            return _t6_ask(lookup, f"{effect} and requires human confirmation")
    elif lookup in ("aws", "az"):
        if _aws_az_mutation(lookup, args):
            return _t6_ask(
                lookup,
                f"{lookup} command with a mutating verb requires human confirmation",
            )
    elif lookup == "curl":
        if _curl_asks(args):
            return _t6_ask(
                "curl",
                "curl request that sends data or uses a mutating method requires human confirmation",
            )
    elif lookup == "wget":
        wget2 = head == "wget2"
        if _wget_asks(_operation_tokens(raw_tokens)[1:] if wget2 else args, wget2=wget2):
            return _t6_ask(
                "wget",
                f"{lookup} request that sends data or uses a mutating method requires human confirmation" if wget2
                else "wget request that sends data or uses a non-GET method requires human confirmation",
            )
    elif lookup == "mysql":
        payload = _mysql_eval_payload(args)
        if payload is not None and _MYSQL_SQL_MUTATORS.search(payload):
            return _t6_ask(
                "mysql",
                "mysql -e/--execute payload carries a mutating SQL statement and requires human confirmation",
            )
    elif lookup == "mongosh":
        return _mongosh_checks(_operation_tokens(raw_tokens)[1:])
    elif lookup == "make":
        if _positional_marker_asks(args):
            return _t6_ask(
                "make",
                "make target with a deploy/release/publish marker requires human confirmation",
            )
    elif lookup == "npm":
        if _npm_run_target_asks(args):
            return _t6_ask(
                "npm",
                "npm run script with a deploy/release/publish marker requires human confirmation",
            )
    elif lookup == "just":
        if _positional_marker_asks(args):
            return _t6_ask(
                "just",
                "just recipe with a deploy/release/publish marker requires human confirmation",
            )
    elif lookup == "gh":
        if _gh_api_mutation(args):
            return _t6_ask(
                "gh",
                "gh api request with a mutating method or body field requires human confirmation",
            )
    elif lookup == "bq":
        if _bq_query_asks(args):
            return _t6_ask(
                "bq",
                "bq command mutates remote state and requires human confirmation",
            )

    return None


# TK-63 §2.4: closed grammar of local-only tasks that carry an ask marker.
# signingReport prints the signing configs (developer.android.com/studio/
# publish/app-signing); publishToMavenLocal and
# publish<Name>PublicationToMavenLocal write only the local Maven cache
# (docs.gradle.org/current/userguide/publishing_maven.html, "Tasks");
# assemble<Variant>Release / bundle<Variant>Release build local APK/AAB
# outputs (developer.android.com/build/build-variants).
# A marker inside the variant/publication name keeps the ask
# (assembleSignedRelease, publishReleasePublicationToMavenLocal). Limit:
# any gradle task can run build-script logic, as allowed assembleDebug can.
_RE_GRADLE_MAVEN_LOCAL = re.compile(r"publish([a-z0-9]*)publicationtomavenlocal")


def _gradle_local_task(token: str) -> bool:
    segment = token.rsplit(":", 1)[-1].lower()
    if segment in ("signingreport", "publishtomavenlocal"):
        return True
    m = _RE_GRADLE_MAVEN_LOCAL.fullmatch(segment)
    if m:
        middle = m.group(1)
    else:
        prefix = next((p for p in ("assemble", "bundle") if segment.startswith(p)), None)
        if prefix is None or not segment.endswith("release") or len(segment) < len(prefix) + len("release"):
            return False
        middle = segment[len(prefix):-len("release")]
    return not any(marker in middle for marker in cli_families.GRADLE_ASK_MARKERS)


def _gradle_local_words(words: list[str] | None) -> set:
    """Positional task words of a single gradlew command inside the engine's
    closed grammar that _gradle_local_task exempts; empty when `words` is
    None. Flags are walked as in _check_gradlew."""
    out = set()
    if words is None or os.path.basename(words[0]) != "gradlew":
        return out
    idx = 1
    while idx < len(words):
        word = words[idx]
        if word in cli_families.GRADLE_VALUE_FLAGS:
            idx += 2
            continue
        if not word.startswith("-") and _gradle_local_task(word):
            out.add(word)
        idx += 1
    return out


def _check_gradlew(command: str, raw_tokens: list[str], words: list[str] | None = None,
                    *, literal_argv=None) -> SecurityDecision | None:
    """T6 ask for gradlew publish-class tasks (TK-55 F5), precedent
    ``_check_high_risk_cargo``.

    The exact-token T6 verb table cannot express ``:module:publish`` task
    addressing, so positional task tokens are classified by
    cli_families.gradle_task_class (last ``:``-segment): a
    publish/clean-class marker asks. RO bases and unknown tasks stay
    allow - the rewriter only rewrites an all-RO argv and unknown verbs
    defer to the native permission layer (the gate is fail-open).
    Flag handling follows the shared gradle tables: value flags skip
    their value token, ``-P*``/``-D*`` attached forms and boolean flags
    skip whole, and an unrecognized ``-`` token is skipped too - an
    unknown flag is a reason for neither an ask nor a scan stop."""
    tokens = _unwrap_tokens(raw_tokens)
    if not tokens or os.path.basename(tokens[0]) != "gradlew":
        return None
    local_tasks = _gradle_local_words(words)
    asks = []
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in cli_families.GRADLE_VALUE_FLAGS:
            idx += 2  # the flag and its separate value token
            continue
        if tok.startswith(cli_families.GRADLE_ATTACHED_VALUE_PREFIXES):
            idx += 1  # -Pprop=v / -Dprop=v: the value stays inside the token
            continue
        if tok.startswith("-"):
            idx += 1  # bool or unknown flag: skip, keep scanning
            continue
        if tok in local_tasks:
            idx += 1
            continue
        if cli_families.gradle_task_class(tok) == "ask":
            decision = SecurityDecision(
                decision="ask",
                reason=f"Executing gradlew {tok} mutates remote artifacts or deletes build outputs, requiring human confirmation",
                category="T6_HIGH_RISK_GRADLEW",
            )
            _record_ask(
                asks, decision, ("Gradle argument", idx + 1), rule="Gradle restricted task",
                public_reason="The Gradle task mutates remote artifacts or deletes build outputs",
                facts=ConfirmationFacts("F12" if tok.rsplit(":", 1)[-1].lower() == "clean" else "F17"),
            )
        idx += 1
    return _confirmed_asks(asks)


def looks_irreversible(command: str) -> bool:
    """Best-effort mirror of the T6 dispatch for the gate's failure paths
    (TK-70 REQ-04): True when any T6 checker would ask on any chunk of
    `command`, or when this function itself fails. Tokenization is
    best-effort (shlex in a try); the engine's closed-grammar exemptions
    are not available here, so each checker runs in its stricter form
    (None words) - the safe side on an error path."""
    try:
        if not isinstance(command, str):
            return True
        from .engine import _split_into_chunks

        for chunk in _split_into_chunks(command):
            chunk = chunk.strip()
            if not chunk:
                continue
            tokens = shlex.split(chunk, posix=True)
            if not tokens:
                continue
            if _check_high_risk_git(chunk, tokens, None):
                return True
            if _check_high_risk_cargo(chunk, tokens, None):
                return True
            if _check_swiftformat(chunk, tokens):
                return True
            if _check_high_risk_npm(chunk, tokens):
                return True
            if _check_high_risk_tools(chunk, tokens):
                return True
            if _check_gradlew(chunk, tokens, None):
                return True
            if _check_sql(chunk, tokens, None):
                return True
        return False
    except Exception:
        return True
