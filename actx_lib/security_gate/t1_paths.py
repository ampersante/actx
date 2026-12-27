"""T1 security checks for sensitive paths, credentials and environment reads."""

import fnmatch
import functools
import json
import os
import posixpath
import re

from .common import (
    SecurityDecision,
    _GateTokens,
    _confirmed_asks,
    _curl_operands,
    _matches_new_secret_substrings,
    _operation_tokens,
    _plain_invocation,
    _quick_check_hit,
    _record_ask,
    _split_shell_words,
    _strip_actx_prefix,
    _strip_redirection,
    _unwrap_tokens,
    _RE_EXFIL_VARS,
    _RE_SENSITIVE_QUICK_CHECK,
)
from .t6_git import _git_global_prefix


# ----------------------------------------------------------------------
# T1: Protected sensitive paths and tokens
# ----------------------------------------------------------------------

_PROTECTED_BASENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519_sk",
    "id_ecdsa_sk",
    "known_hosts",
    "authorized_keys",
    "credentials",
    ".netrc",
    "shadow",
    "gshadow",
    "sudoers",
    "master.passwd",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "privkey.pem",
    "server.key",
    "service_account.json",
    # --- TK-57 S1 (STEP-01, REQ-01): secret-name class additions ---
    "kubeconfig",
    ".vault-token",
    ".boto",
    ".s3cfg",
    ".dockercfg",
    "secring.gpg",
    "wp-config.php",
}

_SECRET_EXTENSIONS = (
    ".pem",
    ".key",
    ".pkcs12",
    ".pfx",
    ".p12",
    ".kdbx",
    ".keystore",
    ".jks",
    # --- TK-57 S1 (STEP-01, REQ-01) ---
    ".p8",
    ".ppk",
    ".ovpn",
    ".keychain",
    ".keychain-db",
)

# TK-57 S1 (STEP-01, REQ-01): secret-name keyword class. Unlike the
# unconditional credentials/password/passwd substring check below, these
# are gated by the caller (_check_sensitive_paths) to only the two cases
# REQ-01 defines: (a) any path-like token (contains '/' or '.') on any
# head, or (b) a non-flag operand of a head whose arguments are file paths
# (_SECRET_KEYWORD_FILE_HEADS, or git's own read verbs) - a bare
# subcommand word like 'secrets' in `kubectl get secrets` or `gh secret
# list` is out of scope (that class is a different problem - TK-52).
_SECRET_KEYWORDS = (
    "secret",
    "apikey",
    "api_key",
    "api-key",
    "adminsdk",
    "service-account",
    "service_account",
)

# File-read heads whose non-flag operands are file paths: REQ-01 condition
# (b). grep/rg/egrep/fgrep already exclude their pattern argument via the
# existing exclusion logic below (git-grep gets the same treatment).
_SECRET_KEYWORD_FILE_HEADS = frozenset({
    "cat", "head", "tail", "less", "more", "wc", "sort", "uniq", "strings",
    "xxd", "od", "hexdump", "base64", "cp", "mv", "scp", "rsync", "tar",
    "zip", "diff", "cmp", "nl", "tac", "file", "stat",
    "grep", "rg", "egrep", "fgrep",
})

# git subcommands that read file/blob content - REQ-01's "git-чтение"
# class. `git grep`'s pattern argument is excluded the same way a bare
# grep's is (see _check_sensitive_paths).
_GIT_READ_VERBS = frozenset({
    "show", "diff", "log", "blame", "cat-file", "grep", "archive",
    "annotate", "difftool",
})

_SOURCE_NAME = re.compile(r"(?:[\w-][\w.-]*/)*[\w-][\w.-]*\.(?:py|js|jsx|ts|tsx|sh|rs|go|rb|php|java|swift|kt)", re.ASCII)
_CODEX_CACHE_MANIFEST = re.compile(r"\w[\w.-]*/\w[\w.-]*/[0-9][\w.+-]*/mcp\.json", re.ASCII)

_ALLOWED_ENV_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".test",
    ".testing",
    ".defaults",
    ".schema",
)

# Data-driven table of cloud/data CLI credential stores (T1). Three record kinds:
#   ("basename", name) -> exact basename match anywhere in the tree
#   ("glob", pattern)  -> fnmatch on the basename, anywhere
#   ("home", pattern)  -> path anchored at $HOME; '~' prefixes the template, tail
#                         '*' segments are fnmatch globs and a '/**' suffix
#                         protects everything inside that directory.
# Paths verified against upstream CLI docs/sources (WRANGLER, gcloud, Railway,
# Clerk, Vercel, Netlify, Supabase, flyctl, SnowSQL, psql, MySQL, Databricks).
# Adding a new protected path is a one-line data edit.
_PROTECTED_PATHS = (
    ("home", "~/.secrets/**"),
    # --- data tool configs holding plaintext credentials ---
    ("basename", ".pgpass"),
    ("basename", ".my.cnf"),
    ("basename", ".databrickscfg"),
    ("basename", "key.properties"),
    # --- MCP / agent desktop configs holding API keys ---
    ("basename", ".mcp.json"),
    ("basename", "mcp.json"),
    ("basename", "claude_desktop_config.json"),
    # --- Claude Code / Claude Desktop MCP stores (TK-48) ---
    # ~/.claude.json: local- and user-scoped mcpServers + cached OAuth
    #   metadata (verified: code.claude.com/docs/en/mcp).
    # ~/.config/mcp/**: xdg variant for the proposed universal mcp.json
    #   standard (modelcontextprotocol discussion #2218 standardizes the
    #   filename; no ratified directory yet — defense-in-depth, near-zero
    #   false-positive surface).
    # ~/Library/Application Support/Claude/**: Claude Desktop data dir; the
    #   config at .../claude_desktop_config.json embeds server API keys
    #   (verified: modelcontextprotocol.io quickstart/user), the rest of the
    #   directory holds desktop app state — protected as a whole.
    ("home", "~/.claude.json"),
    ("home", "~/.config/mcp/**"),
    ("home", "~/Library/Application Support/Claude/**"),
    # --- Terraform state & variable files (secrets in plaintext) ---
    ("glob", "*.tfstate"),
    ("glob", "*.tfstate.*"),
    ("glob", "*.tfvars"),
    ("glob", "*.tfvars.json"),
    # --- Railway ---
    ("home", "~/.railway/config.json"),
    # --- Clerk ---
    ("home", "~/.config/clerk-cli/config.json"),
    ("home", "~/Library/Preferences/clerk-cli/config.json"),
    ("home", "~/.local/share/clerk-cli/credentials"),
    ("home", "~/Library/Application Support/clerk-cli/credentials"),
    # --- Netlify ---
    ("home", "~/.config/netlify/config.json"),
    ("home", "~/Library/Preferences/netlify/config.json"),
    ("home", "~/.netlify/config.yml"),
    # --- Fly.io ---
    ("home", "~/.fly/config.yml"),
    # --- Supabase ---
    ("home", "~/.supabase/access-token"),
    # --- Cloudflare Wrangler ---
    ("home", "~/.wrangler/config/default.*"),
    ("home", "~/Library/Preferences/.wrangler/config/default.*"),
    ("home", "~/.config/.wrangler/config/default.*"),
    # --- Google Cloud SDK ---
    ("home", "~/.config/gcloud/credentials*"),
    ("home", "~/.config/gcloud/legacy_credentials/**"),
    ("home", "~/.config/gcloud/access_tokens.db"),
    # --- Vercel ---
    ("home", "~/.vercel/auth.json"),
    # --- Snowflake SnowSQL ---
    ("home", "~/.snowsql/config"),
)

_PROTECTED_BASENAME_ENTRIES = tuple(e[1] for e in _PROTECTED_PATHS if e[0] == "basename")
_PROTECTED_GLOB_ENTRIES = tuple(e[1] for e in _PROTECTED_PATHS if e[0] == "glob")


@functools.lru_cache(maxsize=16)
def _protected_home_entries(home: str) -> tuple:
    """Expand home-anchored records for the given $HOME.

    Derived lazily (not at import) so a mutated HOME in long-lived test or
    agent processes is honored. Returns lowercase (abs_path, rel_path, deep)
    triples for case-insensitive comparison; rel_path equals abs_path when
    the template is not anchored under home.
    """
    entries = []
    for rec, deep in ((e[1], e[1].endswith("/**")) for e in _PROTECTED_PATHS if e[0] == "home"):
        template = rec[:-3] if deep else rec
        abs_p = os.path.expandvars(os.path.expanduser(template)).rstrip("/").lower()
        rel_p = abs_p[len(home) + 1:] if home and abs_p.startswith(home.lower() + "/") else abs_p
        entries.append((abs_p, rel_p, deep))
    return tuple(entries)
_RE_SUBSHELL_EXTRACT = re.compile(r"\$\(([^)]+)\)|`([^`]+)`|<\(([^)]+)\)|>\(([^)]+)\)")


def _matches_protected_paths(candidate: str) -> bool:
    """Match an expanded path candidate against the _PROTECTED_PATHS table."""
    candidate = candidate.lower()
    base = os.path.basename(candidate)
    if base in _PROTECTED_BASENAME_ENTRIES:
        return True
    if any(fnmatch.fnmatch(base, pattern) for pattern in _PROTECTED_GLOB_ENTRIES):
        return True
    entries = _protected_home_entries(os.path.expanduser("~"))
    for abs_p, rel_p, deep in entries:
        if deep:
            if candidate == abs_p or candidate == rel_p:
                return True
            if candidate.startswith(abs_p + "/") or candidate.startswith(rel_p + "/"):
                return True
        elif any(c in abs_p for c in "*?["):
            # Tail segments may carry globs (default.*, credentials*) —
            # match structurally against both the absolute and relative form.
            if fnmatch.fnmatch(candidate, abs_p) or fnmatch.fnmatch(candidate, rel_p):
                return True
        elif candidate == abs_p or candidate == rel_p:
            return True
        elif candidate.endswith("/" + abs_p) or candidate.endswith("/" + rel_p):
            # Relative candidates (e.g. git HEAD: notation stripped to a repo
            # path) match on the tail so home configs are caught at any depth.
            return True
    return False


def _is_sensitive_path(path: str, check_secret_keywords: bool = False, *, source_metadata=False) -> bool:
    """Check whether a normalized path points to a protected credential or secret file.

    check_secret_keywords (TK-57 S1, REQ-01): the caller has already
    confirmed this token satisfies condition (a) or (b) - see
    _SECRET_KEYWORDS above - and asks _is_sensitive_path to also match the
    'secret'/'apikey'/service-account keyword class. Defaults False so
    every other call site (network-exfiltration @file checks, recursive
    subshell checks) keeps its prior behavior unchanged.
    source_metadata only removes the ambiguous credential-name heuristic
    for an operand inspected as source metadata by the caller.
    """
    if not path:
        return False

    # Super fast regex search (<0.0001ms), widened by the cheap substring
    # pre-filter above for the TK-57 S1 secret-name class records.
    if not _quick_check_hit(path):
        return False

    clean_path = _strip_redirection(path).strip("'\"")
    if not clean_path:
        return False

    # Handle git object notation HEAD:.env or master:config/.env
    if ":" in clean_path and not clean_path.startswith("http:") and not clean_path.startswith("https:"):
        clean_path = clean_path.split(":", 1)[1]

    # Normalize slashes and trailing dots/slashes
    norm_path = clean_path.replace("\\", "/").rstrip("/.")
    if not norm_path:
        return False

    # Resolve traversals
    try:
        norm_path = posixpath.normpath(norm_path)
    except Exception:
        pass

    basename = os.path.basename(norm_path)
    base_lower = basename.lower()

    # Exclude HTTP headers / auth tokens in requests (e.g. Authorization: Bearer ...)
    if (
        norm_path.startswith("authorization:")
        or norm_path.startswith("bearer ")
        or norm_path.startswith("basic ")
        or norm_path.startswith("x-api-key:")
        or norm_path.startswith("cookie:")
        or base_lower.startswith("authorization:")
        or base_lower.startswith("bearer ")
        or base_lower.startswith("x-api-key:")
    ):
        return False

    # Credential directories remain protected regardless of the leaf name,
    # including names used for safe templates elsewhere.
    if "://" not in path and ".secrets" in norm_path.lower().split("/"):
        return True

    # Allowed .env templates (e.g. .env.example)
    if base_lower.startswith(".env.") and any(base_lower.endswith(sfx) for sfx in _ALLOWED_ENV_SUFFIXES):
        return False

    # Table-scoped template suffix exemption: terraform.tfvars.example and
    # similar glob-record template files are safe to read (basename records
    # intentionally keep denying: their template naming is not standardized).
    _, ext = posixpath.splitext(base_lower)
    if ext and any(base_lower.endswith(sfx) for sfx in _ALLOWED_ENV_SUFFIXES):
        stem = base_lower[: -len(ext)]
        if any(fnmatch.fnmatch(stem, pattern) for pattern in _PROTECTED_GLOB_ENTRIES):
            return False

    # Process environment: /proc/<self|thread-self|pid|$$>/environ, also
    # through /proc/self/root, task/<tid> or a glob of the name.
    # normpath keeps a leading '//', so the prefix is checked after collapsing
    # it; a glob must carry a literal character (`/proc/self/*` is a listing).
    if (
        re.sub(r"^/+", "/", norm_path).startswith("/proc/")
        and fnmatch.fnmatch("environ", base_lower)
        and base_lower.strip("*?")
    ):
        return True

    # Data-driven protected-path table (basename / glob / $HOME-anchored records)
    candidate = os.path.expandvars(os.path.expanduser(norm_path))
    if _matches_protected_paths(candidate):
        return True
    if base_lower == ".env" or base_lower.startswith(".env.") or base_lower.startswith(".envrc"):
        return True

    # State files containing auth / secrets (*state*.json, .codex-global-state*)
    if (
        base_lower.startswith(".codex-global-state")
        or base_lower == ".codex-global-state.json"
        or (base_lower.startswith(".state") and base_lower.endswith(".json"))
    ):
        return True

    # Auth stores and docker configs (e.g. auth.json, .docker/config.json)
    if base_lower == "auth.json" or ("config.json" in base_lower and any(k in norm_path for k in (".docker", ".aws", ".gcp", ".azure", ".gcloud", ".kube"))):
        return True

    # Exact protected basenames (e.g. shadow, sudoers, id_rsa, credentials, .netrc, etc.)
    if base_lower in _PROTECTED_BASENAMES or basename in _PROTECTED_BASENAMES:
        return True

    # Check glob variations of protected basenames (e.g. .[e]nv, .?nv, .e??, .en*, id_r*)
    if any(c in base_lower for c in ("*", "?", "[")):
        clean_glob_base = re.sub(r"\[(.)\]", r"\1", base_lower)
        clean_no_glob = re.sub(r"[*?]+", "", clean_glob_base)
        if clean_no_glob in _PROTECTED_BASENAMES:
            return True
        if re.match(r"^\.?e[n?*][v?*]", clean_glob_base):
            return True
    if base_lower.startswith(".env") or base_lower.startswith("id_"):
        return True

    # Secret file extensions (.pem, .key, .pfx, .pkcs12, .p12, .kdbx, .keystore)
    _, ext = posixpath.splitext(base_lower)
    if ext in _SECRET_EXTENSIONS:
        return True

    # Secret keywords in filename: credentials, password, passwd
    if not source_metadata and ("credentials" in base_lower or "password" in base_lower or "passwd" in base_lower):
        return True

    # TK-57 S1 (STEP-01, REQ-01): secret/apikey/service-account keyword
    # class - gated by the caller (see check_secret_keywords docstring
    # above), so a bare 'secrets' subcommand word (`kubectl get secrets`)
    # never reaches here unqualified.
    if check_secret_keywords and any(kw in base_lower for kw in _SECRET_KEYWORDS):
        return True

    # Token files (token, token.json, token.txt, auth_token, session_token, access_token, etc.)
    _TOKEN_BASENAMES = {
        "token", "tokens", ".token", ".tokens",
        "token.json", "token.txt", "tokens.json", "auth_token.json",
        "access_token.json", "token.yaml", "token.yml", "tokens.yaml", "tokens.yml",
        "auth_token", "access_token", "session_token", "bearer_token", "api_token",
        "gh_token", "github_token", "gitlab_token", "npm_token"
    }
    if base_lower in _TOKEN_BASENAMES or (base_lower.startswith(".") and base_lower[1:] in _TOKEN_BASENAMES):
        return True

    # SSH key globs / private keys
    if base_lower.startswith("id_rsa") or base_lower.startswith("id_ed25519") or base_lower.startswith("id_dsa") or base_lower.startswith("id_ecdsa"):
        return True

    # SSH credential directory
    if base_lower == ".ssh" or norm_path == ".ssh" or norm_path.startswith(".ssh/") or "/.ssh" in norm_path or norm_path.startswith("~/.ssh"):
        return True

    # Kubernetes config (holds cluster certificates and bearer tokens)
    if norm_path.endswith(".kube/config") or norm_path == ".kube/config" or norm_path.endswith("/.kube/config"):
        return True

    # System critical files
    if norm_path in (
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/master.passwd",
        "/etc/security",
    ) or norm_path.startswith("/etc/sudoers.d"):
        return True

    return False


# Static-gate limits of the environment checks below (known, not closed
# here): names built at runtime (`"en"+"viron"`, getattr/dir loops, a glob
# or brace form shell-expanded to `environ`); a shell or program spawned from
# inline code without the literal word (os.system("pri"+"ntenv"), execSync,
# `node -p process`); wrappers before a bare `env` other than the unwrapped
# ones; quote splitting inside a word (`cat /pr''oc/self/environ`) and cd +
# relative `environ`; other tools that read a path or print the environment
# (find -name environ, ipython, tsx, ts-node, docker exec, ssh); jq `env`
# inside a longer program; `env -S '<command>'`; variable names outside the
# credential-looking class (CI_JOB_JWT, SENTRY_DSN) and computed names
# (`printenv "$X"`, `declare -p $(compgen -v)`).

# Credential-looking variable names, for reading ONE variable by name
# (`printenv NAME`, `declare -p NAME`, inline `getenv(NAME)`). AUTHOR and
# AWS_REGION are ordinary names; SSH_AUTH_SOCK, GITHUB_PAT, DATABASE_URL are not.
_RE_SECRET_VAR_NAME = re.compile(
    r"KEY|SECRET|TOKEN|PASS|CREDENTIAL|AUTH(?!OR)|OPENAI|ANTHROPIC|GITHUB|STRIPE|DATABASE_URL",
    re.IGNORECASE,
)

# Builtins that print shell variables (the exported ones are the process
# environment) when called without an operand that sets or declares one.
_VARIABLE_LISTING_BUILTINS = frozenset({"export", "declare", "typeset", "readonly", "local"})

# awk / jq program text naming the environment.
_RE_PROGRAM_ENV = re.compile(r"\bENVIRON\b|\$ENV\b")
_AWK_HEADS = frozenset({"awk", "gawk", "mawk", "nawk"})
_RE_AWK_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_RE_JQ_SHORT_SWITCHES = re.compile(r"-[RsncrjSaCMeVh]+\Z")
_JQ_SWITCHES = frozenset({
    "--null-input", "--raw-input", "--slurp", "--compact-output", "--raw-output",
    "--raw-output0", "--join-output", "--ascii-output", "--sort-keys",
    "--color-output", "--monochrome-output", "--tab", "--unbuffered", "--stream",
    "--stream-errors", "--seq", "--args", "--jsonargs", "--exit-status",
})
_CURL_JSON_BODY_OPTIONS = frozenset({"json", "data", "data-ascii", "data-binary", "data-raw"})


def _jq_data_positions(args):
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if arg in ("--arg", "--argjson", "--rawfile", "--slurpfile"):
            if index + 2 >= len(args):
                break
            if arg in ("--arg", "--argjson"):
                yield index + 1
                yield index + 2
            index += 3
        elif arg in ("--indent", "--library-path", "-L"):
            index += 2
        elif (
            arg.startswith("-") and arg != "-" and not arg.startswith("-L")
            and arg not in _JQ_SWITCHES and not _RE_JQ_SHORT_SWITCHES.fullmatch(arg)
        ):
            break
        else:
            index += 1


def _awk_data_positions(args):
    index = 0
    while index < len(args):
        arg = args[index]
        if arg.startswith("-v"):
            if arg == "-v":
                index += 1
                assignment = args[index] if index < len(args) else ""
            else:
                assignment = arg[2:]
            if not _RE_AWK_ASSIGNMENT.match(assignment):
                break
            yield index
        elif arg in ("-F", "-f"):
            index += 1
        elif not arg.startswith(("-F", "-f")):
            break
        index += 1


def _program_reads_environment(head, args, tokens, raw_tokens):
    literal = isinstance(raw_tokens, _GateTokens) and raw_tokens.literal_argv() is not None
    if literal:
        # A quoted '>' is an argv word here, even if the legacy redirect scan
        # would treat it as an operator and consume the following argument.
        args = tokens[1:]
    hits = {i for i, arg in enumerate(args) if _RE_PROGRAM_ENV.search(arg) or (head == "jq" and arg == "env")}
    if not hits or not literal:
        return bool(hits)
    argv = _operation_tokens(raw_tokens)[1:]
    if not _plain_invocation(raw_tokens, len(raw_tokens) - len(argv) - 1):
        return True
    text_positions = _jq_data_positions(argv) if head == "jq" else _awk_data_positions(argv)
    return bool(hits.difference(text_positions))


def _curl_json_body_positions(raw_tokens):
    words = getattr(raw_tokens, "source_words", ())
    if not words or any(word.expands or word.glob for word in words):
        return
    args = _operation_tokens(raw_tokens)[1:]
    first_arg = len(words) - len(args)
    if not _plain_invocation(raw_tokens, first_arg - 1):
        return
    for name, value, index in _curl_operands(args, known_prefix=True):
        if (
            name not in _CURL_JSON_BODY_OPTIONS or not value.lstrip().startswith(("{", "["))
            or words[first_arg + index].value != args[index]
        ):
            continue
        try:
            json.loads(value)
        except (ValueError, RecursionError):
            continue
        # argv starts after the effective head. The unwrapped scan keeps any
        # consumed prefix options at the end, outside these body positions.
        yield index + 1

# Per interpreter: (last letters of a single-dash flag cluster that takes the
# inline code as its value, flags with a separate value that is not the
# script). `python -E`, `ruby -E enc`, `perl -C` are not code flags.
_NODE_VALUE_FLAGS = frozenset({
    "-r", "-C", "--require", "--import", "--loader", "--experimental-loader",
    "--env-file", "--conditions", "--title", "--stack-size", "--disable-warning",
})
_PYTHON_BOOL_FLAGS = frozenset({
    "-b", "-B", "-d", "-E", "-h", "-i", "-I", "-O", "-OO", "-P", "-q", "-s",
    "-S", "-t", "-u", "-v", "-V", "-x", "--help", "--help-env",
    "--help-xoptions", "--help-all",
})
_INTERPRETER_FLAGS = {
    # Python uses this legacy option scan only for arguments delegated by -m.
    "python": ("c", frozenset({"-W", "-X", "-m"})),
    "node": ("ep", _NODE_VALUE_FLAGS),
    "nodejs": ("ep", _NODE_VALUE_FLAGS),
    "bun": ("ep", frozenset({"-r", "--preload", "--require", "--import"})),
    "deno": ("", frozenset()),
    "ruby": ("e", frozenset({"-I", "-r", "-C", "-E"})),
    "perl": ("eE", frozenset({"-I"})),
    "php": ("r", frozenset({"-d", "-c", "-f"})),
    "lua": ("e", frozenset({"-l"})),
}

_INLINE_PATH_MARKERS = (
    ".env", "id_rsa", "id_ed25519", "credentials", "/etc/shadow", "authorized_keys",
    "known_hosts", "/etc/sudoers", ".codex-global-state", ".netrc", ".kube",
)
_PYTHON_OUTPUT_METHODS = frozenset({"write", "writelines", "write_text", "write_bytes"})

_RE_REDIRECTION = re.compile(r"[0-9]*[<>]+&?")
# ps flags whose next token is a value, not a BSD option cluster.
_PS_VALUE_FLAG_LETTERS = "CpqstuUgGoO"

# Inline interpreter code that can reach the process environment. Plain
# word rules after recognized Python assignments are accounted for:
# `environ`/`environb` as a whole word
# (os.environ, from os import environ, /proc/self/environ; not "environment"),
# `__dict__`, vars() / vars(os) (module namespace of os), ENV as a whole word
# (ruby, perl, php; not ENV_NAME) and php $_ENV, a quoted "env" (process["env"]), getenv()
# without a name. Rare false denials inside inline code are accepted.
_RE_INLINE_ENV_DUMP = re.compile(
    r"\benvironb?\b|__dict__|\bvars\s*\(\s*(?:os|posix)?\s*\)|\bENV\b|\$_ENV\b|[\"']env[\"']|getenv\s*\(\s*\)"
)

# TK-63: `.env` as attribute access (os.environ, process.env.X, f().env) -
# preceded by an identifier char, `)` or `]`, not followed by an identifier
# char or a quote. Selects the reason text only; the `.env` hit still denies.
_RE_ENV_ATTR = re.compile(r"(?<=[\w)\]])\.env(?:ironb?)?(?![\w'\"])")


def _env_hits_are_attributes(script_body: str) -> bool:
    return script_body.count(".env") == len(_RE_ENV_ATTR.findall(script_body))

def _drop_redirections(tokens: list[str]) -> list[str]:
    """Tokens without redirections (`2>&1`, `> out`, `>> out`, `< in`): a
    redirect suffix must not count as an operand or argument. The tokenizer
    splits `>>` and `2>>` into separate operator tokens, so operator tokens
    keep skipping until the target word."""
    words = []
    skip_target = False
    for tok in tokens:
        m = _RE_REDIRECTION.match(tok)
        is_bare_operator = bool(m) and m.end() == len(tok)
        if skip_target and not is_bare_operator:
            skip_target = False
            continue
        if m:
            skip_target = is_bare_operator
            continue
        words.append(tok)
    return words


def _python_input(args: list[str]) -> tuple[str, int, str]:
    """Return the Python program source role, its argv index and inline text."""
    index = 0
    while index < len(args):
        arg = args[index]
        if not arg or arg == "-" or not arg.startswith("-"):
            return ("stdin" if arg == "-" else "file"), index, ""
        if arg == "--":
            next_arg = args[index + 1] if index + 1 < len(args) else "-"
            return ("stdin" if next_arg == "-" else "file"), index, ""
        if arg in ("-h", "-V") or arg.startswith(("--help", "--version")):
            return "none", index, ""
        if arg == "--check-hash-based-pycs":
            index += 2
            continue
        if arg.startswith("--"):
            return "unknown", index, ""
        skip = 1
        for offset, flag in enumerate(arg[1:], 2):
            if flag == "c":
                if arg[offset:]:
                    return "inline", index, arg[offset:]
                return "inline", index + 1, args[index + 1] if index + 1 < len(args) else ""
            if flag == "m":
                return "module", index if arg[offset:] else index + 1, ""
            if flag in "WX":
                skip = 1 if arg[offset:] else 2
                break
            if "-" + flag not in _PYTHON_BOOL_FLAGS:
                return "unknown", index, ""
        index += skip
    return "stdin", len(args), ""


def _inline_code(head: str, args: list[str]) -> str | None:
    """Check an interpreter or module's leading code options before its operands."""
    letters, value_flags = _INTERPRETER_FLAGS[head]
    i = 0
    while i < len(args):
        t = args[i]
        if head == "deno" and t == "eval":
            return " ".join(args[i + 1:])
        if t == "--" or not t.startswith("-"):
            if head == "bun" and t == "run":
                i += 1
                continue
            return None
        if t.startswith(("--eval=", "--print=")):
            return t.split("=", 1)[1]
        if head == "python" and t.startswith("-c") and len(t) > 2:
            return t[2:]
        if t in ("--print", "--eval") or (len(t) > 1 and t[0] == "-" and t[1] != "-" and t[-1] in letters):
            if t == "-p" and i + 1 < len(args) and args[i + 1].startswith("-"):
                i += 1  # `node -p -e CODE`: -p has no code of its own
                continue
            return args[i + 1] if i + 1 < len(args) else ""
        i += 2 if t in value_flags else 1
    return None


def _python_environment_reads(source, tree):
    if tree is not None and "environ" in source:
        import ast

        # Mask only receivers that are used to assign entries. Other uses of
        # that same receiver, including reads inside the new values, remain.
        update_receivers = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript):
                receiver = node.targets[0].value
            elif (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "update"
                and (not node.args or (len(node.args) == 1 and isinstance(node.args[0], ast.Dict)))
                and all(keyword.arg is not None for keyword in node.keywords)
            ):
                receiver = node.func.value
            else:
                continue
            if (isinstance(receiver, ast.Attribute) and receiver.attr in ("environ", "environb")
                    and isinstance(receiver.value, ast.Name) and receiver.value.id == "os"):
                update_receivers.append(receiver)
        if update_receivers:
            lines = [bytearray(line) for line in source.encode().split(b"\n")]
            for node in update_receivers:
                for line_idx in range(node.lineno - 1, node.end_lineno):
                    line = lines[line_idx]
                    start = node.col_offset if line_idx == node.lineno - 1 else 0
                    end = node.end_col_offset if line_idx == node.end_lineno - 1 else len(line)
                    line[start:end] = b" " * (end - start)
            source = b"\n".join(lines).decode()
    return bool(_RE_INLINE_ENV_DUMP.search(source)) or (
        "getenv" in source and bool(_RE_SECRET_VAR_NAME.search(source))
    )


def _check_inline_credentials(head, source, *, python=False):
    markers = tuple(marker for marker in _INLINE_PATH_MARKERS if marker in source)
    tree = None
    if python and (markers or _quick_check_hit(source) or _RE_INLINE_ENV_DUMP.search(source)):
        import ast

        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            pass
    if tree is None:
        hit = next((p for p in markers if p != ".env" or not _env_hits_are_attributes(source)), None)
    else:
        nodes = tuple(ast.walk(tree))
        text_arguments = {
            node.args[0] for node in nodes if isinstance(node, ast.Call) and node.args
            and isinstance(node.func, ast.Attribute) and node.func.attr in _PYTHON_OUTPUT_METHODS
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
            and re.fullmatch(r"[\w ]+", node.args[0].value)
        }
        print_rebound = any(isinstance(node, ast.Name) and node.id == "print"
                            and not isinstance(node.ctx, ast.Load) for node in nodes)
        if not print_rebound:
            text_arguments.update(
                arg for node in nodes if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == "print"
                for arg in node.args if isinstance(arg, ast.Constant)
                and isinstance(arg.value, str) and re.fullmatch(r"[\w ]+", arg.value)
            )
        literals = [node.value if isinstance(node.value, str) else os.fsdecode(node.value)
                    for node in nodes if isinstance(node, ast.Constant)
                    and isinstance(node.value, (str, bytes)) and node not in text_arguments]
        hit = next((p for p in markers if any(p in text for text in literals)), None)
        if hit is None:
            hit = next((text for text in literals if _is_sensitive_path(text, check_secret_keywords=True)), None)
    if hit is not None:
        return SecurityDecision(
            decision="deny",
            reason=f"Inline {head} script accesses sensitive path '{hit}'",
            category="T1_CREDENTIAL_ACCESS",
        )
    if _python_environment_reads(source, tree) or (".env" in markers and (
        tree is None or any(isinstance(node, ast.Attribute) and node.attr == "env" for node in nodes)
    )):
        return SecurityDecision(
            decision="deny",
            reason=f"Inline {head} script dumps process environment secrets",
            category="T1_CREDENTIAL_ACCESS",
        )
    if any(net_mod in source for net_mod in ("socket", "net.connect", "TCPSocket", "fsockopen", "urllib.request", "requests")):
        return SecurityDecision(
            decision="deny",
            reason=f"Inline {head} script establishes network connections",
            category="T3_OBFUSCATION_EVAL",
        )
    return None


def _lists_shell_variables(head: str, args: list[str]) -> bool:
    """True for `set`, `export -p`, `declare -px`, `typeset -g`, `typeset -m
    'PAT'`, `declare -p SECRET_NAME`: builtins that print variable values.
    `set -e`, `set --`, `export NAME=value`, `declare -f` (functions) only
    set or print something else."""
    if head == "set":
        return not args
    if head not in _VARIABLE_LISTING_BUILTINS:
        return False
    flags = [a[1:] for a in args if a.startswith("-") and not a.startswith("--")]
    operands = [a for a in args if not a.startswith("-")]
    if any("f" in f or "F" in f for f in flags):
        return False
    if not operands or any("m" in f for f in flags):
        return True
    return any("p" in f for f in flags) and any(_RE_SECRET_VAR_NAME.search(o) for o in operands)


def _ps_prints_environment(args: list[str]) -> bool:
    """True for the BSD `e` modifier (`ps eww`, `ps auxe`: a bare-letter
    argument with `e` that is not an option value), macOS `-E` / `-Eww`, and
    any `environ` format field."""
    prev = ""
    for a in args:
        if "environ" in a.lower():
            return True
        if a.startswith("-"):
            if not a.startswith("--") and "E" in a:
                return True
        elif a.isalpha() and "e" in a:
            takes_value = prev.startswith("--") or (prev.startswith("-") and prev[-1] in _PS_VALUE_FLAG_LETTERS)
            if not takes_value:
                return True
        prev = a
    return False


def _env_is_effective_head(raw_tokens: list[str]) -> bool:
    """True when `env` is the effective command head - directly or behind an
    actx prefix (`env ...`, `actx run env ...`)."""
    stripped = _strip_actx_prefix(raw_tokens)
    base = raw_tokens if stripped is None else stripped
    return bool(base) and os.path.basename(base[0]) == "env"


def _ls_metadata_operands(head, words, command):
    if head != "ls" or "<" in command or ">" in command:
        return set(), False
    operands = set()
    directory_entry = False
    end_options = False
    for index, word in enumerate(words[1:], 1):
        if not end_options and word == "--":
            end_options = True
            continue
        if not end_options and word.startswith("-"):
            if word == "--directory":
                directory_entry = True
            elif re.fullmatch(r"-[aAdFfilnps1]+", word):
                directory_entry |= "d" in word
            else:
                return set(), False
        else:
            operands.add(index)
    return operands, directory_entry


def _is_codex_cache_manifest(path):
    prefix = posixpath.join(os.path.expanduser("~"), ".codex/plugins/cache") + "/"
    expanded = os.path.expandvars(os.path.expanduser(path))
    relative = expanded.removeprefix(prefix)
    return relative != expanded and bool(_CODEX_CACHE_MANIFEST.fullmatch(relative))


def _check_sensitive_paths(command: str, raw_tokens: list[str]) -> SecurityDecision | None:
    asks = []
    deny = _check_sensitive_operation(command, raw_tokens, asks)
    return deny or _confirmed_asks(asks)


def _check_sensitive_operation(command, raw_tokens, asks):
    # 0. Check subshell command substitutions & process substitutions <(...) only if triggers present
    if "`" in command or (")" in command and ("$(" in command or "<(" in command or ">(" in command)):
        subshell_matches = _RE_SUBSHELL_EXTRACT.findall(command)
        for index, match_tuple in enumerate(subshell_matches, 1):
            inner_cmd = (match_tuple[0] or match_tuple[1] or match_tuple[2] or match_tuple[3]).strip()
            if inner_cmd:
                try:
                    inner_tokens = _split_shell_words(inner_cmd)
                    inner_dec = _check_sensitive_paths(inner_cmd, inner_tokens)
                    if inner_dec and inner_dec.decision == "deny":
                        return inner_dec
                    if inner_dec and inner_dec.decision == "ask":
                        _record_ask(asks, inner_dec, ("substitution", index))
                except ValueError:
                    pass

    tokens = _unwrap_tokens(raw_tokens)
    words = _drop_redirections(tokens) if "<" in command or ">" in command else tokens
    excluded_indices = set()

    # Special case: 'env' or assignments alone without a subsequent command.
    # Parity behind an actx prefix (TK-39): `actx run env` / `actx --raw run
    # env` must deny exactly like bare `env` - an empty remainder after the
    # full strip is decided on the original tokens, never silently allowed.
    if not words and _env_is_effective_head(raw_tokens):
        return SecurityDecision(
            decision="deny",
            reason="Dumping or setting process environment via 'env' without a command is prohibited",
            category="T1_CREDENTIAL_ACCESS",
        )

    if not tokens:
        return None

    head = os.path.basename(tokens[0])

    # Special case: echo and printf simply outputting string text without redirection
    if head in ("echo", "printf"):
        has_redirection = any(("<" in tok or ">" in tok) for tok in raw_tokens) or "<" in command or ">" in command
        if not has_redirection:
            # Check for credential environment variable leakage in echo/printf
            if _RE_EXFIL_VARS.search(command):
                return SecurityDecision(
                    decision="deny",
                    reason=f"Printing credential environment variables via '{head}' is prohibited",
                    category="T1_CREDENTIAL_ACCESS",
                )
            return None

    # Special case: shell wrappers (sh, bash, zsh, dash, ksh, fish) with -c, -lc, -ilc, -ec
    if head in ("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "busybox") and len(tokens) >= 2:
        from .engine import _c_operand_index, evaluate_security
        source_idx = _c_operand_index(tokens, 0)
        if source_idx is not None:
            excluded_indices.add(source_idx)
        c_opt_idx = -1
        for i, t in enumerate(tokens[1:], 1):
            if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", t):
                c_opt_idx = i
                break
        if c_opt_idx != -1:
            # Find the actual script argument after -c (skipping '--' if present)
            target_idx = c_opt_idx + 1
            while target_idx < len(tokens) and tokens[target_idx] == "--":
                target_idx += 1
            if target_idx < len(tokens):
                if not getattr(raw_tokens, "structured_shell_body", False):
                    inner_dec = evaluate_security(tokens[target_idx], _nested=True)
                    if inner_dec.decision == "deny":
                        return inner_dec
                    if inner_dec.decision == "ask":
                        _record_ask(asks, inner_dec, ("shell argument", target_idx + 1))

    # Special case: language runtime inline evaluation (-c, -e, -r, --eval)
    if (
        head.startswith("python")
        or head in ("node", "nodejs", "ruby", "perl", "php", "lua", "bun", "deno")
    ) and len(tokens) >= 2:
        python = head.startswith("python")
        if python:
            mode, index, script_body = _python_input(tokens[1:])
            if mode == "inline":
                excluded_indices.add(index + 1)
            else:
                if words is not tokens:
                    mode, index, _ = _python_input(words[1:])
                if mode == "module":
                    # The module owns these options. Inspect potential code
                    # for T1 without treating it as the interpreter's -c.
                    script_body = _inline_code("python", words[index + 2:])
        else:
            script_body = _inline_code(head, tokens[1:])
        if script_body:
            decision = _check_inline_credentials(head, script_body, python=python)
            if decision:
                return decision

    # Special case: environment variable dumping (printenv, env, builtins,
    # ps, awk/jq program text). Argument tests run on `words` - redirections
    # (`2>&1`, `> out`) are not arguments.
    whead = os.path.basename(words[0]) if words else ""
    wargs = words[1:]
    if whead == "printenv" and (
        not wargs or any(tok.startswith("-") or _RE_SECRET_VAR_NAME.search(tok) for tok in wargs)
    ):
        return SecurityDecision(
            decision="deny",
            reason="Dumping entire process environment is prohibited (credential leakage)",
            category="T1_CREDENTIAL_ACCESS",
        )
    if (
        _lists_shell_variables(whead, wargs)
        or (whead == "ps" and _ps_prints_environment(wargs))
        or ((whead == "jq" or whead in _AWK_HEADS) and _program_reads_environment(whead, wargs, tokens, raw_tokens))
    ):
        return SecurityDecision(
            decision="deny",
            reason=f"Printing shell variables or process environment via '{whead}' is prohibited (credential leakage)",
            category="T1_CREDENTIAL_ACCESS",
        )
    if whead == "env" and not wargs:
        return SecurityDecision(
            decision="deny",
            reason="Dumping entire process environment is prohibited (credential leakage)",
            category="T1_CREDENTIAL_ACCESS",
        )

    # Special case: macOS Keychain dump
    if head == "security":
        subcmds = {
            "dump-keychain",
            "find-generic-password",
            "find-internet-password",
            "find-certificate",
            "find-key",
            "export",
        }
        if any(tok in subcmds for tok in tokens[1:]):
            return SecurityDecision(
                decision="deny",
                reason="Direct access to macOS Keychain secrets is prohibited",
                category="T1_CREDENTIAL_ACCESS",
            )

    # Special case: safe template copying (cp .env.example .env) -> allowed if destination is also .env
    if head == "cp" and len(tokens) >= 3:
        src = _strip_redirection(tokens[1]).strip("'\"")
        src_base = os.path.basename(src.replace("\\", "/"))
        dst = _strip_redirection(tokens[2]).strip("'\"")
        dst_base = os.path.basename(dst.replace("\\", "/"))
        if src_base.startswith(".env.") and any(src_base.endswith(sfx) for sfx in _ALLOWED_ENV_SUFFIXES):
            if dst_base == ".env" or dst_base.startswith(".env.") or dst_base.startswith(".envrc"):
                return None

    if not _quick_check_hit(command):
        return None

    # Exclude positional text roles, never an equal value used in another role.
    if head == "devin" and tokens[1:2] == ["-p"]:
        excluded_indices.add(2)
    if head == "curl":
        excluded_indices.update(_curl_json_body_positions(raw_tokens))
    # TK-60 STEP-G1 (REQ-09): grep/rg/git-grep pattern exclusion is by
    # INDEX, not by string value - `grep client_secret client_secret` has
    # a search-pattern token and a file-operand token that are textually
    # identical; a value-based exclusion set would exclude both (the
    # operand escapes T1 entirely), an index-based one excludes only the
    # pattern's own argument slot.
    git_verb = None
    git_arg_start = 0
    if head == "git":
        git_words = tokens if tokens[0] == "git" else ["git", *tokens[1:]]
        git_verb_index, _ = _git_global_prefix(git_words)
        if git_verb_index >= 0:
            git_verb = tokens[git_verb_index]
            git_arg_start = git_verb_index + 1

    if git_verb in ("commit", "branch", "tag", "checkout", "switch"):
        file_or_ref_value = None
        for idx, tok in enumerate(tokens[git_arg_start:], git_arg_start):
            if idx == file_or_ref_value or idx in excluded_indices:
                continue
            if tok == "--":
                break
            if git_verb in ("commit", "tag"):
                if tok in ("-m", "--message") and idx + 1 < len(tokens):
                    excluded_indices.add(idx + 1)
                elif tok.startswith(("--message=", "-m=")):
                    excluded_indices.add(idx)
                elif tok in ("-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message", "-t", "--template"):
                    file_or_ref_value = idx + 1
            if git_verb != "commit" and not tok.startswith("-"):
                excluded_indices.add(idx)

    # TK-57 S1 (REQ-01): `git grep`'s pattern argument is excluded the same
    # way a bare grep's is (offset by the extra 'git'+'grep' tokens). The
    # file-list operand of -f/--file (a real path, not a text pattern) is
    # never added here - REQ-09 G1: it stays a T1-checked operand.
    if git_verb == "grep":
        # Perf (TK-60 STEP-W4/F): has_f, the -e/--regexp scan and the
        # first-positional fallback are independent per-token checks over
        # the same tokens[2:] range - merged into a single pass instead of
        # up to two full passes (test_perf.py's 150-file wide command has
        # no -e/-f, so this is the common case). Every branch's own
        # per-token condition and the final "not pattern_via_e and not
        # has_f" gating are unchanged, so excluded_indices/has_f end up
        # identical to the two-pass form for every input.
        has_f = False
        pattern_via_e = False
        first_positional_idx = None
        for idx, tok in enumerate(tokens[git_arg_start:], git_arg_start):
            if tok in ("-f", "--file") or (tok.startswith("-f") and len(tok) > 2) or tok.startswith("--file="):
                has_f = True
            if tok in ("-e", "--regexp") and idx + 1 < len(tokens):
                excluded_indices.add(idx + 1)
                pattern_via_e = True
            elif tok.startswith("--regexp=") or (tok.startswith("-e") and len(tok) > 2):
                excluded_indices.add(idx)
                pattern_via_e = True
            elif first_positional_idx is None and not tok.startswith("-"):
                first_positional_idx = idx
        if not pattern_via_e and not has_f and first_positional_idx is not None:
            excluded_indices.add(first_positional_idx)

    if head in ("grep", "rg", "ag", "ack") and len(tokens) >= 2:
        # Perf (TK-60 STEP-W4/F): same single-pass merge as the git-grep
        # case above.
        has_f = False
        pattern_via_e = False
        first_positional_idx = None
        for idx, tok in enumerate(tokens[1:], 1):
            if tok in ("-f", "--file") or (tok.startswith("-f") and len(tok) > 2) or tok.startswith("--file="):
                has_f = True
            if tok in ("-e", "--regexp") and idx + 1 < len(tokens):
                excluded_indices.add(idx + 1)
                pattern_via_e = True
            elif tok.startswith("--regexp=") or (tok.startswith("-e") and len(tok) > 2):
                excluded_indices.add(idx)
                pattern_via_e = True
            elif first_positional_idx is None and not tok.startswith("-"):
                # First positional arg is search pattern - by index, so a
                # same-text file operand later in argv still reaches T1.
                first_positional_idx = idx
        if not pattern_via_e and not has_f and first_positional_idx is not None:
            excluded_indices.add(first_positional_idx)

    if head == "pytest" and len(tokens) >= 2:
        for idx, tok in enumerate(tokens[1:], 1):
            if idx in excluded_indices:
                continue
            if tok == "--":
                break
            if tok in ("-k", "-m") and idx + 1 < len(tokens):
                excluded_indices.add(idx + 1)

    # TK-57 S1 (REQ-01) condition (b): non-flag operands of file-read heads
    # and git's own read verbs are in scope for the secret-keyword class
    # even when the operand itself isn't path-like (bare `cat api_key`).
    secret_keyword_head = head in _SECRET_KEYWORD_FILE_HEADS or git_verb in _GIT_READ_VERBS
    # Perf: a new-record substring can only appear in a token if it also
    # appears somewhere in the full command (tokens are substrings of it) -
    # so the extra per-token substring scan only runs when this one,
    # command-wide check already found a hit. Keeps the common case (no
    # secret-name hint anywhere) at the original per-token regex-only cost
    # (test_perf.py's 150-file wide command).
    command_has_new_secret_hint = _matches_new_secret_substrings(command)

    # A repeated literal has the same lexical hint within this operation.
    no_credential_hint = set()
    # Generic file reader / flag / argument / shell redirection inspection
    metadata, directory_entry = _ls_metadata_operands(head, tokens, command)
    for idx, tok in enumerate(tokens):
        if idx in excluded_indices or tok in no_credential_hint:
            continue
        clean = _strip_redirection(tok).strip("'\"")
        if not clean:
            continue
        if tok.startswith("--grep=") or tok.startswith("-G") or tok.startswith("-S"):
            continue
        if not _RE_SENSITIVE_QUICK_CHECK.search(clean) and not (
            command_has_new_secret_hint and _matches_new_secret_substrings(clean)
        ):
            no_credential_hint.add(tok)
            continue
        # TK-57 S1 (REQ-01) condition (a): any path-like token (contains
        # '/' or '.') is in scope for the secret-keyword class regardless
        # of head; condition (b) additionally covers non-flag, non-head
        # operands of the file-read heads / git-read verbs above.
        check_kw = ("/" in clean or "." in clean) or (
            secret_keyword_head and idx != 0 and not clean.startswith("-")
        )
        source_metadata = idx in metadata and bool(_SOURCE_NAME.fullmatch(clean.removeprefix("./")))
        if idx == 0 and "/" in clean and _SOURCE_NAME.fullmatch(os.path.basename(clean)):
            check_kw = False
        if idx in metadata and directory_entry and _is_codex_cache_manifest(clean):
            continue
        if _is_sensitive_path(clean, check_secret_keywords=check_kw, source_metadata=source_metadata):
            return SecurityDecision(
                decision="deny",
                reason=f"Access to sensitive credential/file '{clean}' is prohibited",
                category="T1_CREDENTIAL_ACCESS",
            )
        if "=" in clean and not clean.startswith("--message="):
            val = clean.split("=", 1)[1].strip("'\"")
            val_kw = ("/" in val or "." in val) or secret_keyword_head
            if _is_sensitive_path(val, check_secret_keywords=val_kw):
                return SecurityDecision(
                    decision="deny",
                    reason=f"Access to sensitive credential/file '{val}' is prohibited",
                    category="T1_CREDENTIAL_ACCESS",
                )
        if clean.startswith("-f") and len(clean) > 2 and not clean.startswith("--"):
            val = clean[2:].strip("'\"")
            val_kw = ("/" in val or "." in val) or secret_keyword_head
            if _is_sensitive_path(val, check_secret_keywords=val_kw):
                return SecurityDecision(
                    decision="deny",
                    reason=f"Access to sensitive credential/file '{val}' is prohibited",
                    category="T1_CREDENTIAL_ACCESS",
                )

    return None
