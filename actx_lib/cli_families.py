"""Declarative table of CLI families (TK-39; docker TK-41, kubectl/helm TK-40).

Pure data + pure functions (effective_verbs, run_prefix_split, head_key,
gradle_task_class), zero imports: rewriter, security_gate and hang_policy
all read it directly, so the cheap hook/rewrite
import boundary must not gain transitive modules. Connecting a new CLI family
is a data edit here, not a new predicate. Not only cloud CLIs live here:
docker joined in TK-41, kubectl/helm in TK-40 and bq/terraform/redis-cli in
TK-43 (wave-2 plan); gh, RUN_PREFIXES and the gradle task tables joined in
TK-55; flag-sensitive streaming forms stay in dedicated
hang_policy predicates (`_is_docker`, `_is_kubectl`, `_is_redis_monitor`)
because a plain prefix table cannot express them.

Family record schema:
  global_flags  -- boolean-only global flags allowed between head and verb
                   (exact token equality). Value-taking flags are deliberately
                   NOT listed here: the scan skips them via value_flags below
                   or stops at the first unknown token, so `vercel --token
                   list` (flag value that looks like a verb) can never be
                   mistaken for `vercel list`.
  value_flags   -- OPTIONAL: value-taking flags of the family. The effective
                   verb scan skips the flag plus its following token
                   (`kubectl -n prod get pods`); `=`-forms
                   (`--namespace=prod`) are skipped whole via the part before
                   `=` (the value never leaves the token, so a value equal to
                   a verb cannot fake a match - rewriter.py cargo precedent).
                   Absent means "no value flags declared" and the scan treats
                   every token as significant.
  ro_verbs      -- full verb sequences that are purely observational; the
                   rewriter auto-prefixes them with "actx ".
  ask_specs     -- T6 ask specs (ordered token subsequences) merged verbatim
                   into security_gate.T6_ASK_TABLE.
  stream_specs  -- verb prefix -> reason for refusing capture (exit 125).
                   Reasons: stream, protected, interactive, or unknown.
  output        -- output class (TK-61) of a family whose rewrite spec is
                   generated from this table (rewrite_spec._family_spec):
                   "content" (bytes 1:1, secret values masked), "log"
                   (repeat collapse + ANSI strip, no cap) or "summary"
                   (the REGISTRY filter). Hand-authored specs (gh,
                   terraform) declare their classes in rewrite_spec.py.
  output_verbs  -- OPTIONAL {ro_verbs path: class} overrides for the verb
                   paths whose class differs from the family's `output`.

Qualification rule (N-F4): a verb is banned from ro_verbs when its family has
a sibling that writes a local file or prints secret values (`vercel env
pull`, `netlify env:get`, `wrangler secret put`, `fly secrets set`, `gcloud
secrets versions access`). Per the blocker review decision (Q2) every
env/variables/secret-like verb of every family goes to stream_specs: redaction
is pattern-based on key names and misses `KEY=postgres://prod:pw@host/db`.
Invariant: ro_verbs, ask_specs and stream_specs are pairwise disjoint as
tuple sets inside each family (tested).

Verb lists verified against the official CLI docs on 2026-09-05 (Vercel,
Netlify, Railway, Cloudflare Wrangler, Supabase, fly.io, gcloud); docker
joined in TK-41, kubectl and helm in TK-40 (wave-2 plan); the TK-70 REQ-03
ask_specs additions follow each tool's own subcommand docs. Additions stay
conservative - when in doubt, leave the verb out.
"""

FAMILIES = {
    # vercel docs: global options (--debug/-d, --no-color, --non-interactive
    # are boolean; --cwd/--token/--scope/--project/--team take values);
    # `vercel env pull <file>` writes a local env file -> `env` never in RO.
    "vercel": {
        "global_flags": ("-d", "--debug", "--no-color", "--non-interactive"),
        "ro_verbs": (("whoami",), ("list",), ("logs",)),
        # TK-70 REQ-03: `env pull` writes a local .env and `env add`
        # creates/updates remote environment variables.
        "ask_specs": (("deploy", "--prod"), ("remove",),
                      ("env", "pull"), ("env", "add")),
        "stream_specs": {
            ("env",): "protected",
            ("logs", "-f"): "stream", ("logs", "--follow"): "stream",
            ("dev",): "unknown",
        },
        "output": "summary",
        "output_verbs": {("logs",): "log"},
    },
    # netlify docs: `env:get` prints variable values and `env:export` writes
    # a local .env -> the whole env family is never-wrap; `watch` waits for a
    # deploy; no boolean global flags worth skipping.
    "netlify": {
        "global_flags": (),
        "ro_verbs": (("status",), ("sites:list",)),
        "ask_specs": (("deploy",), ("delete",)),
        "stream_specs": {
            ("env",): "protected",
            ("env:get",): "protected", ("env:list",): "protected",
            ("env:set",): "protected", ("env:unset",): "protected",
            ("env:import",): "protected", ("env:export",): "protected",
            ("env:clone",): "protected",
            ("watch",): "stream", ("logs",): "stream",
            ("dev",): "unknown",
        },
        "output": "summary",
    },
    # railway docs: `variables` prints environment values (secret-bearing),
    # `connect`/`ssh` are REPLs, `run` executes a local dev command, `logs`
    # follows deploy logs -> all never-wrap.
    "railway": {
        "global_flags": (),
        "ro_verbs": (("whoami",), ("status",), ("list",)),
        "ask_specs": (("up",), ("delete",), ("remove",), ("down",)),
        "stream_specs": {
            ("variables",): "protected", ("logs",): "stream",
            ("connect",): "interactive", ("ssh",): "interactive",
            ("run",): "unknown",
        },
        "output": "summary",
    },
    # wrangler docs: `secret put` writes secret values and `secret bulk`
    # reads them -> secret family never-wrap; `tail` and logins are already
    # covered by hang_policy (_is_wrangler_tail, _is_login) - not duplicated.
    "wrangler": {
        "global_flags": (),
        "ro_verbs": (
            ("whoami",),
            ("deployments", "list"),
            ("deployments", "status"),
        ),
        # TK-70 REQ-03: `secret put` writes a remote secret value (the
        # `secret` family stays never-wrap via stream_specs).
        "ask_specs": (("deploy",), ("publish",), ("delete",),
                      ("secret", "put")),
        "stream_specs": {("secret",): "protected", ("secret:bulk",): "protected"},
        "output": "summary",
    },
    # supabase docs: global boolean flags --debug/--experimental/--yes/
    # --create-ticket; `secrets set` mutates project secrets -> secrets
    # family never-wrap; `db reset` is a destructive ask (T6).
    "supabase": {
        "global_flags": ("--debug", "--experimental", "--yes", "--create-ticket"),
        "ro_verbs": (("status",), ("projects", "list")),
        "ask_specs": (("delete",), ("db", "reset")),
        "stream_specs": {("secrets",): "protected"},
        "output": "summary",
    },
    # fly.io docs: top-level destructive verbs are `fly deploy` and
    # `fly apps destroy` (no top-level `release`/`delete`/`destroy` exist);
    # `fly logs` follows live logs, `fly ssh console`/`fly console` are REPLs,
    # `fly proxy` tunnels forever, `fly secrets`/`fly tokens` print secrets.
    "flyctl": {
        "global_flags": ("-i", "--interactive", "--verbose", "--json"),
        "ro_verbs": (("status",), ("apps", "list"), ("releases",)),
        "ask_specs": (("deploy",), ("apps", "destroy")),
        "stream_specs": {
            ("logs",): "stream",
            ("ssh",): "interactive", ("console",): "interactive",
            ("proxy",): "unknown",
            ("secrets",): "protected", ("tokens",): "protected",
        },
        "output": "summary",
    },
    # gcloud docs: 2-token read-only sequences; `config` and `auth` families
    # are banned from RO by siblings (`config set` persists to a local file,
    # `auth print-access-token` prints a secret); `gcloud secrets versions
    # access` prints secret payloads -> secrets family never-wrap.
    "gcloud": {
        "global_flags": ("--quiet", "-q"),
        "ro_verbs": (("projects", "list"),),
        # TK-70 REQ-03: every `* deploy` (app/run/functions) and
        # `storage rm` mutate remote state.
        "ask_specs": (("delete",), ("undeploy",), ("deploy",),
                      ("storage", "rm")),
        "stream_specs": {("secrets",): "protected"},
        "output": "summary",
    },
    # docker (TK-41): global value flags (--context/-H/--host) are
    # deliberately NOT skipped here — the scan stops at the first unknown
    # token, so `docker --context prod ps` stays unrewritten (conservative;
    # the infra filter dispatches on effective verbs locally). Flag-sensitive
    # streaming forms (bare `docker stats`, `compose up` without -d,
    # `attach`, `logs -f`, `compose logs -f`) cannot be expressed as plain
    # prefixes and live in the dedicated hang_policy._is_docker predicate
    # (precedent: _is_wrangler_tail) — hence empty stream_specs.
    "docker": {
        "global_flags": (),
        "ro_verbs": (
            ("ps",), ("images",), ("logs",), ("inspect",),
            ("system", "df"),
            ("stats", "--no-stream"),
            ("compose", "ps"), ("compose", "logs"),
        ),
        # First 4 specs verbatim from the pre-TK-41 _T6_NON_CLOUD_ASK_TABLE
        # entry; volume rm/prune are new (TK-41); push is new (TK-70
        # REQ-03: it uploads an image to a remote registry).
        "ask_specs": (
            ("system", "prune"), ("rm",), ("rmi",), ("compose", "down"),
            ("volume", "rm"), ("volume", "prune"), ("push",),
        ),
        "stream_specs": {},
        "output": "summary",
        "output_verbs": {
            ("logs",): "log",
            ("compose", "logs"): "log",
            ("inspect",): "content",
        },
    },
    # kubectl (TK-40). RO verbs are the observational set; `logs` without -f
    # was already rewritten pre-TK-40 (N-F12b) - the -f form is refused by
    # hang_policy._is_kubectl, not by this table. Watch flags (-w/--watch)
    # and secret/configmap object types are likewise never-wrap in
    # _is_kubectl (N-F4/N-F3a): base64 secret values dodge pattern redaction.
    # `-A/--all-namespaces` are boolean globals; the rest of the listed
    # flags take a value (`-n prod`, `--context ctx`, `--namespace=prod`).
    # ask_specs: the 4 pre-TK-40 non-cloud specs verbatim + ("exec",)
    # (REQ-02: shell escape bypassing every actx gate). TK-70 REQ-03 adds
    # the mutating kubectl verbs (patch/edit/label/annotate/set/create/
    # replace/drain/debug/cp and rollout restart).
    "kubectl": {
        "global_flags": ("-A", "--all-namespaces"),
        "value_flags": ("-n", "--namespace", "--context", "--cluster",
                        "--kubeconfig"),
        "ro_verbs": (("get",), ("describe",), ("top",), ("events",), ("logs",)),
        "ask_specs": (("delete",), ("scale",), ("rollout", "undo"),
                      ("apply",), ("exec",),
                      ("patch",), ("rollout", "restart"), ("edit",),
                      ("debug",), ("cp",), ("label",), ("annotate",),
                      ("set",), ("create",), ("replace",), ("drain",)),
        "stream_specs": {},
        # `get` is wholly content (no flag-dependent class: the table form
        # is a few lines, -o json|yaml must reach the agent 1:1).
        "output": "summary",
        "output_verbs": {
            ("get",): "content",
            ("describe",): "content",
            ("logs",): "log",
        },
    },
    # helm (TK-40). `helm template` renders a local chart (a --set secret is
    # already visible in argv) -> RO; `helm get values` prints DEPLOYED
    # values - the standard home of credentials - so it goes to stream_specs
    # by the wave-1 N-F4 qualification rule, never-wrap. ask_specs are the
    # pre-TK-40 non-cloud specs verbatim; TK-70 REQ-03 adds install/upgrade
    # (they create or change the release state in the cluster).
    "helm": {
        "global_flags": (),
        "ro_verbs": (("template",), ("get", "metadata"), ("list",),
                     ("show", "values"), ("show", "chart"), ("status",),
                     ("history",)),
        "ask_specs": (("uninstall",), ("rollback",), ("install",),
                      ("upgrade",)),
        "stream_specs": {("get", "values"): "protected"},
        "output": "summary",
        "output_verbs": {
            ("template",): "content",
            ("get", "metadata"): "content",
            ("show", "values"): "content",
            ("show", "chart"): "content",
        },
    },
    # bq (TK-43). Only the single-token `=`-forms of --format are declared
    # as boolean globals (conservative: the two-token `--format json` form
    # stops the scan -> no rewrite, safe); --debug_mode is boolean. Summary
    # leaves run through the generic registry entry (_cloud_entry ->
    # runner.run: JSON is printed as its masked raw text, TK-61); `show`
    # and `head` print data and are content. `query` is RO only with
    # --dry_run - the executing form stays unwritten (TK-52 reviews an ask).
    "bq": {
        "global_flags": ("--format=json", "--format=prettyjson", "--debug_mode"),
        "ro_verbs": (("ls",), ("show",), ("head",), ("query", "--dry_run")),
        "ask_specs": (),
        "stream_specs": {},
        "output": "summary",
        "output_verbs": {("show",): "content", ("head",): "content"},
    },
    # terraform (TK-43). RO verbs are the plan-inspection set; `plan -out`
    # persists a plan file that a later `terraform apply` executes without
    # re-reading the diff, and `state` mutates/pulls state (credentials
    # live in it) -> ask. TK-70 REQ-03 adds `import` (writes an existing
    # resource into state). `-out=file` is an `=`-spelling of the `-out`
    # spec token and matches since the TK-70 table normalization.
    "terraform": {
        "global_flags": (),
        "ro_verbs": (("plan",), ("validate",), ("show",), ("version",),
                     ("graph",)),
        "ask_specs": (("apply",), ("destroy",), ("state",), ("plan", "-out"),
                      ("import",)),
        "stream_specs": {},
    },
    # redis-cli (TK-43). Real redis commands are upper-case but the
    # protocol is case-insensitive, so every entry carries its lower-case
    # twin (tested both ways) - a lowercase FLUSHALL/`config set` must not
    # evade the ask tier, a lowercase `get` must not dodge never-wrap.
    # GET prints arbitrary VALUES (Q2 wave-1 rule: pattern redaction
    # cannot catch value secrets) -> stream_specs, never-wrap; TK-52
    # reviews the reverse. MONITOR is NOT duplicated here - the dedicated
    # _is_redis_monitor predicate owns it (wrangler-tail precedent).
    "redis-cli": {
        "global_flags": (),
        "value_flags": ("-h", "--host", "-p", "--port", "-s", "--socket",
                        "-u", "--url", "-n"),
        "ro_verbs": (("EXISTS",), ("TTL",), ("TYPE",), ("SCAN",),
                     ("DBSIZE",), ("exists",), ("ttl",), ("type",),
                     ("scan",), ("dbsize",)),
        "ask_specs": (("FLUSHALL",), ("flushall",), ("FLUSHDB",),
                      ("flushdb",), ("config", "set"), ("CONFIG", "SET"),
                      ("Config", "Set")),
        "stream_specs": {("GET",): "protected", ("get",): "protected"},
        # Every admitted verb prints data (key facts) -> content.
        "output": "content",
    },
    # gh (TK-55 F2): every verb below verified against `gh <ns> --help`
    # (gh 2.100.0). ro_verbs are the observational sequences; ask_specs
    # carry every mutating subcommand of the covered namespaces. In NO
    # list (-> defer, never rewrite): `run download`/`release download`
    # write artifact files into cwd (N-F4 sibling rule), the `auth`/
    # `secret`/`variable` namespaces print or set credential material and
    # `api` is an arbitrary HTTP verb surface; the mixed read/write
    # sub-namespaces `repo autolink`/`repo deploy-key` stay out too.
    # `run watch` and `pr checks --watch` wait on remote state ->
    # stream_specs (never-wrap).
    "gh": {
        "global_flags": (),
        "value_flags": ("-R", "--repo"),
        "ro_verbs": (
            ("pr", "list"), ("pr", "view"), ("pr", "status"),
            ("pr", "diff"), ("pr", "checks"),
            ("issue", "list"), ("issue", "view"), ("issue", "status"),
            ("run", "list"), ("run", "view"),
            ("repo", "list"), ("repo", "view"),
            ("release", "list"), ("release", "view"),
            ("workflow", "list"), ("workflow", "view"),
            ("search",), ("gist", "list"),
        ),
        "ask_specs": (
            ("pr", "merge"), ("pr", "create"), ("pr", "close"),
            ("pr", "reopen"), ("pr", "comment"), ("pr", "edit"),
            ("pr", "review"), ("pr", "checkout"), ("pr", "ready"),
            ("pr", "lock"), ("pr", "unlock"),
            ("pr", "revert"), ("pr", "update-branch"),
            ("issue", "create"), ("issue", "comment"), ("issue", "close"),
            ("issue", "reopen"), ("issue", "delete"), ("issue", "edit"),
            ("issue", "transfer"), ("issue", "pin"), ("issue", "unpin"),
            ("issue", "lock"), ("issue", "unlock"), ("issue", "develop"),
            ("run", "delete"), ("run", "cancel"), ("run", "rerun"),
            ("repo", "create"), ("repo", "fork"), ("repo", "delete"),
            ("repo", "archive"), ("repo", "unarchive"), ("repo", "rename"),
            ("repo", "edit"), ("repo", "sync"), ("repo", "set-default"),
            ("repo", "clone"),
            ("release", "create"), ("release", "delete"),
            ("release", "edit"), ("release", "upload"),
            ("release", "delete-asset"),
            ("workflow", "run"), ("workflow", "enable"),
            ("workflow", "disable"),
            ("gist", "create"), ("gist", "edit"), ("gist", "delete"),
            ("gist", "rename"), ("gist", "clone"),
            # TK-70 REQ-03: secret/variable set and delete write remote
            # repository settings (the `secret`/`variable` namespaces stay
            # in NO list: their read forms print credential material).
            ("secret", "set"), ("secret", "delete"),
            ("variable", "set"), ("variable", "delete"),
        ),
        "stream_specs": {
            ("run", "watch"): "stream", ("pr", "checks", "--watch"): "stream",
        },
    },
}


# Hang-policy-only global option tables (TK-63). FAMILIES stays unchanged,
# so rewriting is unchanged; hang_policy uses these to find the verb behind
# global options.
# `docker --help` "Global Options" (https://docs.docker.com/reference/cli/docker/):
# value-taking ...
DOCKER_GLOBAL_VALUE_FLAGS = (
    "-H", "--host", "-c", "--context", "--config", "-l", "--log-level",
    "--tlscacert", "--tlscert", "--tlskey",
)
# ... and boolean.
DOCKER_GLOBAL_BOOL_FLAGS = ("-D", "--debug", "--tls", "--tlsverify")
# `kubectl options` valued globals not already in FAMILIES["kubectl"]
# ["value_flags"] (https://kubernetes.io/docs/reference/kubectl/generated/kubectl_options/).
KUBECTL_HANG_VALUE_FLAGS = (
    "-s", "--server", "--user", "--username", "--password", "--as",
    "--as-group", "--as-uid", "--token", "--request-timeout",
    "--certificate-authority", "--client-certificate", "--client-key",
    "--tls-server-name", "--cache-dir", "--profile", "--profile-output",
    "--log-flush-frequency", "--vmodule", "-v", "--v",
)


def effective_verbs(argv, extra_value_flags=()):
    """Effective verb tokens of an argv: everything after the head with the
    family's boolean global_flags skipped (exact token equality) and its
    value_flags skipped together with their value token; `=`-forms
    (`--namespace=prod`) are skipped whole by the part before `=`, so a flag
    value can never impersonate a verb. Returns None when the head is not a
    declared family; [] for a bare family head. `extra_value_flags` (hang
    policy, TK-63) are skipped like value_flags. Pure: no imports, no I/O."""
    spec = FAMILIES.get(argv[0]) if argv else None
    if spec is None:
        return None
    value_flags = tuple(spec.get("value_flags", ())) + tuple(extra_value_flags)
    out = []
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok in spec["global_flags"]:
            i += 1
            continue
        if tok in value_flags:
            i += 2  # the flag and its separate value token
            continue
        if "=" in tok and tok.split("=", 1)[0] in value_flags:
            i += 1  # --flag=value: the value stays inside the token
            continue
        out.append(tok)
        i += 1
    return out


# Head tokens that are lookup keys exactly as written (TK-61): a relative
# path that names the project-local wrapper, not a program on PATH.
LITERAL_HEAD_KEYS = ("./gradlew",)


def head_key(token):
    """The one head normaliser (TK-61) for lookups by cli.main dispatch,
    rewriter.output_class and hang_policy.classify: an exact literal key
    first (`./gradlew`), else the basename (`/usr/bin/docker` -> `docker`).
    Lookup only - the executed argv[0] is never rewritten. Zero imports."""
    if token in LITERAL_HEAD_KEYS:
        return token
    return token.rsplit("/", 1)[-1]


# Literal skip sets for unwrapping an `actx` prefix in security_gate
# (mirrors cli.py flag parsing: global flags, then an optional `run`
# literal, then leading run flags). Closed literal lists on purpose -
# NO generic startswith("-") skipping. `actx rewrite` / `actx hook` inputs
# are not argv of an executable command, so their literals are absent and
# unwrapping stops at them.
ACTX_GLOBAL_FLAGS = (
    "--raw", "--ultra-compact", "-v", "-vv", "-vvv", "--version", "--help", "-h",
)
ACTX_RUN_LITERAL = "run"
ACTX_RUN_FLAGS = ("--errors", "--failures", "--digest")


# Exec-prefixes whose argv continues with an inner command ("uv run tsc",
# "xcrun simctl erase"). Security gate unwraps these to the effective head;
# the rewriter uses the inner head for write-flag checks. Data only —
# both consumers share this table (single source, TK-55 F3/F4).
#
#   verb        -- required literal second token ("uv run ..."); None means
#                  the head invokes a tool directly (xcrun).
#   only_tool   -- when present, the inner head must equal it (xcrun is
#                  unwrapped only in front of simctl — conservative, the
#                  generic `xcrun <tool>` form stays opaque).
#   value_flags -- flags consuming the next token as their value.
#   bool_flags  -- single-token boolean flags.
# `--flag=value` forms of both are handled by the scanner itself.
_UV_LONG_DEPENDENCY_OPTIONS = ("--with", "--with-editable", "--with-requirements")
_UV_SHORT_DEPENDENCY_OPTION = "-w"

RUN_PREFIXES = {
    # `uv run --help` (uv 0.9.x): every flag below verified as a real
    # value-taking or boolean flag of the run subcommand.
    "uv": {
        "verb": "run",
        "value_flags": (
            "--extra", "--no-extra", "--group", "--no-group",
            "--only-group", "--env-file",
            *_UV_LONG_DEPENDENCY_OPTIONS,
            "--package",
            "--index", "--default-index", "-i", "--index-url",
            "--extra-index-url", "-f", "--find-links",
            "--index-strategy", "--keyring-provider",
            "-P", "--upgrade-package", "--resolution", "--prerelease",
            "--fork-strategy", "--exclude-newer",
            "--reinstall-package", "--link-mode",
            "-C", "--config-setting",
            "--no-build-isolation-package", "--no-build-package",
            "--no-binary-package",
            "--cache-dir", "--refresh-package",
            "-p", "--python",
            "--color", "--allow-insecure-host",
            "--directory", "--project", "--config-file",
        ),
        "bool_flags": (
            "--all-extras", "--no-dev", "--no-default-groups",
            "--all-groups", "-m", "--module", "--only-dev",
            "--no-editable", "--exact", "--no-env-file",
            "--isolated", "--active", "--no-sync", "--locked",
            "--frozen", "-s", "--script", "--gui-script",
            "--all-packages", "--no-project",
            "--no-index",
            "-U", "--upgrade", "--no-sources",
            "--reinstall", "--compile-bytecode",
            "--no-build-isolation", "--no-build", "--no-binary",
            "-n", "--no-cache", "--refresh",
            "--managed-python", "--no-managed-python",
            "--no-python-downloads",
            "-q", "--quiet", "-v", "--verbose", "--native-tls",
            "--offline", "--no-progress", "--no-config",
            "-h", "--help",
        ),
    },
    # `xcrun --help` (Xcode CLT): --sdk/--toolchain take a value; the rest
    # are boolean lookup/log selectors.
    "xcrun": {
        "verb": None,
        "only_tool": "simctl",
        "value_flags": ("--sdk", "--toolchain"),
        "bool_flags": (
            "-l", "--log", "-f", "--find", "-r", "--run",
            "-n", "--no-cache", "-k", "--kill-cache",
            "--show-sdk-path", "--show-sdk-version",
            "--show-sdk-build-version", "--show-sdk-platform-path",
            "--show-sdk-platform-version", "--show-toolchain-path",
            "-v", "--verbose", "--version", "-h", "--help",
        ),
    },
}


# uv 0.13.4 `uv help run` and `uv --help`. The additional spellings are
# used for dependency detection without widening the legacy wrapper grammar.
_UV_DEPENDENCY_OPTIONS = (*_UV_LONG_DEPENDENCY_OPTIONS, _UV_SHORT_DEPENDENCY_OPTION)
_UV_GLOBAL_VALUES = (
    "--cache-dir", "--color", "--allow-insecure-host", "--directory", "--project", "--config-file",
)
_UV_GLOBAL_BOOLS = (
    "-n", "--no-cache", "--managed-python", "--no-managed-python", "--no-python-downloads",
    "-q", "--quiet", "-v", "--verbose", "--system-certs", "--native-tls", "--offline",
    "--no-progress", "--no-config", "-h", "--help", "-V", "--version",
)
_UV_RUN_EXTRA_VALUES = (
    _UV_SHORT_DEPENDENCY_OPTION, "--no-editable-package", "--python-platform", "--upgrade-group",
    "--prerelease-package", "--exclude-newer-package", "--no-sources-package",
    "--config-settings-package",
)
_UV_RUN_EXTRA_BOOLS = ("--system-certs", "--require-build-hashes", "--no-require-build-hashes")


def _uv_short_option(tok, values, booleans):
    """Return a uv short cluster's final option and whether it has an attached value."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) < 2:
        return None
    for i, letter in enumerate(tok[1:], 2):
        name = "-" + letter
        if name in values:
            return name, i < len(tok)
        if name not in booleans:
            return None
        if name in ("-h", "-V"):
            return name, False
    return name, False


def run_prefix_details(tokens: list[str]):
    """Return the split, its legacy compatibility, and uv dependency positions.

    Positions are zero-based and survive an unknown option or missing inner
    command. A split keeps the consumed wrapper words available to path scans.
    """
    if not tokens:
        return None, False, ()
    # head_key (basename) covers `/usr/bin/uv run ...` alongside bare `uv`.
    head = head_key(tokens[0])
    spec = RUN_PREFIXES.get(head)
    if spec is None:
        return None, False, ()
    uv = head == "uv"
    idx = 1
    only_tool = spec.get("only_tool")
    value_flags = spec.get("value_flags", ())
    bool_flags = spec.get("bool_flags", ())
    verb = spec["verb"]
    before_verb = verb is not None and (len(tokens) < 2 or tokens[1] != verb)
    if before_verb:
        value_flags, bool_flags = _UV_GLOBAL_VALUES, _UV_GLOBAL_BOOLS
    elif verb is not None:
        idx = 2
    legacy = not before_verb
    positions = []
    reports_only = False
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if before_verb and tok == verb:
            before_verb = False
            value_flags, bool_flags = spec["value_flags"], spec["bool_flags"]
            idx += 1
            continue
        if tok == "--" and not before_verb:
            # POSIX end-of-options (honored by uv and xcrun): the inner
            # command follows it verbatim. Without this, `uv run -- rm -rf ~`
            # bails as an "unknown flag" and the inner head stays hidden.
            idx += 1
            break
        if tok.startswith("-"):
            name, equal, _ = tok.partition("=")
            takes_value = name in value_flags
            if not takes_value and name not in bool_flags:
                if not uv:
                    return None, False, ()
                extra_values = value_flags if before_verb else value_flags + _UV_RUN_EXTRA_VALUES
                extra_bools = bool_flags if before_verb else bool_flags + _UV_RUN_EXTRA_BOOLS
                if name not in extra_values and name not in extra_bools:
                    short = _uv_short_option(tok, extra_values, extra_bools)
                    if short is None:
                        return None, False, () if reports_only else tuple(positions)
                    name, equal = short
                takes_value = name in extra_values
                legacy = False
            takes_next = takes_value and not equal
            if uv:
                if name in ("-h", "--help", "-V", "--version"):
                    reports_only = True
                if name in _UV_DEPENDENCY_OPTIONS and (not takes_next or idx + 1 < n):
                    value = tokens[idx + 1] if takes_next else ""
                    if value == "-" or not value.startswith("-"):
                        positions.append(idx)
            idx += 2 if takes_next else 1
            continue
        # First positional token is the inner command's head.
        break
    if before_verb or (not legacy and reports_only):
        return None, False, ()
    dependencies = () if reports_only else tuple(positions)
    if idx >= n or (only_tool is not None and tokens[idx] != only_tool):
        return None, False, dependencies
    return (tokens[idx:], tokens[:idx]), legacy, dependencies


def run_prefix_split(tokens: list[str]) -> tuple[list[str], list[str]] | None:
    """Return (inner_argv, consumed) for the original run-prefix grammar."""
    split, legacy, _ = run_prefix_details(tokens)
    return split if legacy else None


# Gradle task grammar (TK-55 F5): tasks are positional tokens, addressable
# as `name` or `:module:taskVariant`; flags are consumed per these tables.
GRADLE_VALUE_FLAGS = (
    "--tests", "-p", "--project-dir", "-b", "--build-file",
    "-c", "--settings-file", "-I", "--init-script",
    "-g", "--gradle-user-home", "--project-cache-dir",
    "--console", "--warning-mode", "--max-workers", "--priority",
    "--exclude-task", "-x", "--include-build",
    "--dependency-verification", "--configuration-cache-problems",
    "-P", "--project-prop", "-D", "--system-prop",
)
# `-P`/`-D` are also used attached (`-Pprop=v`, `-Dprop=v`): a token merely
# STARTING with one of these prefixes is skipped whole.
GRADLE_ATTACHED_VALUE_PREFIXES = ("-P", "-D")
GRADLE_BOOL_FLAGS = (
    "--offline", "--daemon", "--no-daemon", "--parallel", "--no-parallel",
    "-q", "--quiet", "-w", "--warn", "-i", "--info", "-d", "--debug",
    "-s", "--stacktrace", "-S", "--full-stacktrace",
    "--scan", "--no-scan", "--watch-fs", "--no-watch-fs",
    "-t", "--continuous", "--build-cache", "--no-build-cache",
    "--configure-on-demand", "--no-configure-on-demand",
    "--configuration-cache", "--no-configuration-cache",
    "--profile", "-m", "--dry-run", "--rerun-tasks",
    "--continue", "--no-continue", "--fail-fast",
    "-a", "--no-rebuild", "-u", "--no-search-upward",
    "--refresh-dependencies", "-v", "--version", "-h", "--help",
)
# Deliberately NOT declared — they fail closed as unknown flags:
# daemon-action flags (`--stop`, `--status`, `--foreground`) and the
# mutating `--write-locks`, `--update-locks`, `--write-verification-metadata`
# (they rewrite lockfiles/verification metadata, so they must never
# decorate an RO task scan).
GRADLE_RO_BASES = (
    "assemble", "build", "test", "check", "lint", "tasks",
    "dependencies", "dependencyinsight", "help", "properties",
    "projects", "components", "model",
)
GRADLE_ASK_MARKERS = (
    "publish", "upload", "clean", "sign", "deploy", "release", "push",
)


def gradle_task_class(token: str) -> str:
    """Classify a positional gradle task token -> "ask" | "ro" | "unknown".

    Uses the last `:`-segment (":app:assembleDebug" -> "assembleDebug").
    ASK wins over RO: a segment containing a publish/clean-class marker
    (substring, case-insensitive) is ask even when it starts with an RO
    base ("assembleAndPublish"). RO = segment starts with an RO base.
    Anything else is "unknown"."""
    segment = token.rsplit(":", 1)[-1].lower()
    if any(marker in segment for marker in GRADLE_ASK_MARKERS):
        return "ask"
    if any(segment.startswith(base) for base in GRADLE_RO_BASES):
        return "ro"
    return "unknown"


# TK-60 STEP-G4 (REQ-09): canonical table of git's exec-argv flags per verb
# - --upload-pack/--receive-pack/--exec each run an arbitrary LOCAL program
# as the "git" side of a smart-HTTP/SSH transport (git-fetch(1)/git-push(1)/
# git-archive(1)). Value: the MINIMAL unambiguous long-option prefix for
# THAT VERB - git's own parse-options.c resolves any unambiguous prefix of
# a long option, and errors "ambiguous option" below the floor; a floor
# shorter than this would silently miss abbreviation bypasses, a floor
# looser than necessary would silently keep allowing them. Both the
# security gate (ask) and the rewriter (deny) read this one table.
# Live-verified against git 2.50.1, `/usr/bin/git <verb> -h`, 2026-09-27:
#   fetch/pull: only --upload-pack starts with "up" - but --update-head-ok
#     (fetch) / --update-shallow (fetch, pull) also start with "upd", so
#     "--up"/"--upd" are ambiguous; "--upl" is the shortest unique prefix.
#   clone/ls-remote: --upload-pack is the ONLY "up*" long option (neither
#     exposes --update-head-ok/--update-shallow) - "--up" alone resolves.
#   push: "--rec" is ambiguous (--recurse-submodules / --receive-pack);
#     "--rece" is the shortest unique prefix (they diverge at the 4th
#     letter, rec-E vs rec-U). --exec has no other "e*" long option on
#     push - "--e" alone resolves.
#   archive: --exec has no other "e*" long option - "--e" alone resolves.
GIT_EXEC_FLAGS = {
    "fetch": {"upload-pack": "upl"},
    "pull": {"upload-pack": "upl"},
    "clone": {"upload-pack": "up"},
    "ls-remote": {"upload-pack": "up"},
    "push": {"receive-pack": "rece", "exec": "e"},
    "archive": {"exec": "e"},
}


def git_exec_flag_match(verb: str, tok: str) -> bool:
    """True when `tok` (a `--...` or `--...=value` argv token) is one of
    `verb`'s GIT_EXEC_FLAGS entries spelled at or above its minimal
    unambiguous prefix (the full spelling always matches too - it is its
    own prefix). `--no-<flag>` (git's own negation form) never matches:
    its name is not itself a prefix of the bare flag."""
    flags = GIT_EXEC_FLAGS.get(verb)
    if not flags or not tok.startswith("--"):
        return False
    name = tok[2:].split("=", 1)[0]
    if not name:
        return False
    return any(
        len(name) >= len(floor) and full.startswith(name)
        for full, floor in flags.items()
    )
