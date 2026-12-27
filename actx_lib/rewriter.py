"""TK-60: closed-grammar rewrite engine.

Replaces the former "head allowed, dangerous flag denied by name" model
(open by construction: an unlisted flag was silently admitted) with a
closed one: a command rewrites only if EVERY token after the head matches
an explicit admission rule in `actx_lib.rewrite_spec.HEAD_SPECS` (data,
per plan `2026-09-27-gate-split-allowlist.md` S5.1). A head absent from
HEAD_SPECS, or any token the matching head-spec does not explicitly admit,
means "do not rewrite" - never a fallback to the old predicate-based
admission. This module is the engine only; the specs are pure data in
`rewrite_spec.py`.
"""
import shlex

from actx_lib import cli_families, rewrite_spec, sql_verbs

_FORBIDDEN = set("\n\r\t\0;&&|<>$`(){}#")

# Re-exported for `filters/git_filter.py` (`from actx_lib.rewriter import
# BRANCH_READ_ONLY`); rewrite_spec.py is the single source of the value.
BRANCH_READ_ONLY = rewrite_spec.BRANCH_READ_ONLY

# --- SQL CLIs (TK-43, REQ-06): the ONLY heads with the quote-aware guard ---
_SQL_HEADS = frozenset({"psql", "sqlite3", "duckdb"})


def _quoted_token(tok):
    """True when the token starts AND ends with a quote char (shlex
    posix=False keeps the quotes inside the token)."""
    return len(tok) >= 2 and tok[0] in "'\"" and tok[-1] in "'\""


def _c_payload_tokens(rest):
    """(index, token) of every -c/--command payload token; a missing value
    yields (index, None)."""
    out = []
    i = 0
    n = len(rest)
    while i < n:
        if rest[i] in ("-c", "--command"):
            out.append((i + 1, rest[i + 1] if i + 1 < n else None))
            i += 2
            continue
        i += 1
    return out


def _sql_guard_ok(command):
    """Quote-aware guard for SQL heads (TK-43, wave-2 plan section 3 /
    H-F1/N-F8). Replaces the raw metachar reject for `_SQL_HEADS` ONLY:

    - `shlex.split(command, posix=False)` keeps the quotes in the tokens;
      an unclosed quote raises ValueError -> reject.
    - Every `_FORBIDDEN` metacharacter of the command must sit inside a
      token that starts AND ends with a quote (shell-injected unquoted
      metachars like `psql -c SELECT 1; rm -rf /` reject).
    - The payload must be a SINGLE quoted token after `-c` (psql/duckdb,
      every occurrence) or the last positional at >=2 positionals
      (sqlite3) - else reject.

    Structural only; the SQL class (RO vs dangerous) is decided by the
    per-head spec's `sql_payload` hook below, so guard and hook both must
    pass."""
    try:
        toks = shlex.split(command, posix=False)
    except ValueError:
        return False  # unclosed quote
    if not toks or toks[0] not in _SQL_HEADS:
        return False
    for tok in toks:
        if any(ch in _FORBIDDEN for ch in tok) and not _quoted_token(tok):
            return False
    rest = toks[1:]
    payloads = _c_payload_tokens(rest)
    if payloads:
        return all(tok is not None and _quoted_token(tok) for _, tok in payloads)
    if toks[0] == "sqlite3":
        positionals = [tok for tok in rest if not tok.startswith("-")]
        return len(positionals) >= 2 and _quoted_token(positionals[-1])
    return False


# ---------------------------------------------------------------------
# Named semantic hooks (REQ-06). Each hook wraps an EXISTING function
# (cli_families.gradle_task_class, sql_verbs.sql_payloads/classify_payload)
# verbatim - no logic is duplicated here, only orchestrated.
# ---------------------------------------------------------------------

def _hook_gradle_task_ok(token):
    return cli_families.gradle_task_class(token) == "ro"


# Per-positional-token semantic classifiers (REQ-06): a level declaring one
# of these names has EVERY positional token it encounters (not its
# sub-levels' tokens) checked through the classifier instead of being
# accepted unconditionally. Each wraps an existing function verbatim
# (cli_families.gradle_task_class) or is a tiny, self-contained rule that
# has no separate "existing function" to reuse (cargo's "+toolchain"
# leading-token convention; ls's POSIX non-empty-path rule).
_POSITIONAL_HOOKS = {
    "gradle_task": _hook_gradle_task_ok,
    "cargo_toolchain": lambda tok: tok.startswith("+"),
    "nonempty_positional": lambda tok: tok != "",
}


def _hook_sql_payload_ok(head, argv):
    payloads = sql_verbs.sql_payloads(head, argv)
    if not payloads:
        return False  # bare REPL / no payload: hang_policy owns it, not us
    return all(sql_verbs.classify_payload(p) == "ro" for p in payloads)


# ---------------------------------------------------------------------
# Closed-grammar matcher
# ---------------------------------------------------------------------

def _own_flags(level):
    return (level["bool"], level["value"], level["optional"],
            level["cluster"], level["numeric"])


def _merge_flags(inner, outer):
    """`inner`'s admissions win on key overlap (value/optional domains)."""
    i_bool, i_value, i_optional, i_cluster, i_numeric = inner
    o_bool, o_value, o_optional, o_cluster, o_numeric = outer
    return (
        i_bool | o_bool,
        {**o_value, **i_value},
        {**o_optional, **i_optional},
        i_cluster or o_cluster,
        i_numeric or o_numeric,
    )


def _scanning_eff(level, ancestor_eff):
    """(bool, value, optional, cluster, numeric) admitted while scanning
    THIS level's own tokens - folds in `ancestor_eff` (the accumulated
    flags of every strict ancestor) only when `level["inherit"]` is True
    (pflag/Cobra persistent-flag semantics; git: False; an intermediate
    multi-token verb-path node: False, so no family flag can be interposed
    between the path's own tokens - see `_verb_tree`)."""
    own = _own_flags(level)
    if not level["inherit"] or ancestor_eff is None:
        return own
    return _merge_flags(own, ancestor_eff)


def _child_ancestor_eff(level, ancestor_eff):
    """What gets passed down to a matched verb-child as ITS `ancestor_eff`
    - ALWAYS accumulates this level's own flags, regardless of whether
    this level itself inherited from its own parent: "inherit=False" only
    means "I don't admit my ancestors' flags in MY OWN scanning zone", it
    must not also erase the ancestor chain for further descendants (a
    terminal leaf under a non-inheriting intermediate node still needs the
    family's root-level flags after the whole verb path completes)."""
    own = _own_flags(level)
    if ancestor_eff is None:
        return own
    return _merge_flags(own, ancestor_eff)


def _looks_like_signed_numeric_value(tok):
    """True for a POSIX-style signed numeric value token: an optional
    leading `+`/`-` immediately followed by a digit, then anything (`-1`,
    `+7`, `-1h30m`, `+10M`) - used ONLY to let a required-value flag
    accept a leading-sign numeric next token (`find ... -mtime -1`,
    `-size +10M`) without opening the general "value looks like the next
    flag" ambiguity: no declared flag of any head in this module is
    spelled with a digit immediately after its leading dash, so this can
    never be confused with an actual flag spelling."""
    return len(tok) >= 2 and tok[0] in "+-" and tok[1].isdigit()


def _match_value_flag(tok, next_tok, flag, domain):
    """Required-value flag `flag` against `tok` (+ `next_tok` for the
    separate-token form). Returns tokens-consumed (1 or 2) or None. A
    following token starting with "-" is never accepted as the value,
    EXCEPT a POSIX-style signed numeric token (see
    `_looks_like_signed_numeric_value`)."""
    if tok == flag:
        if next_tok is None:
            return None
        if next_tok.startswith("-") and not _looks_like_signed_numeric_value(next_tok):
            return None
        return 2 if _value_ok(domain, next_tok) else None
    if tok.startswith(flag + "="):
        return 1 if _value_ok(domain, tok[len(flag) + 1:]) else None
    if len(flag) == 2 and flag[0] == "-" and flag[1] != "-" and tok.startswith(flag) and len(tok) > 2:
        # glued short form: -fVALUE
        return 1 if _value_ok(domain, tok[2:]) else None
    return None


def _match_optional_flag(tok, flag, domain):
    """Optional-value flag: glued/`=` form only, or the bare flag with an
    empty value; a following bare token is never consumed."""
    if tok == flag:
        return 1
    if tok.startswith(flag + "="):
        return 1 if _value_ok(domain, tok[len(flag) + 1:]) else None
    if len(flag) == 2 and flag[0] == "-" and flag[1] != "-" and tok.startswith(flag) and len(tok) > 2:
        return 1 if _value_ok(domain, tok[2:]) else None
    return None


# Python warning-filter categories resolvable without importing arbitrary
# code: builtins, plus pytest's own (the pytest module is already loaded).
# A dotted category (`ignore::pkg.Mod`) makes Python IMPORT `pkg` - inline
# code-loading, excluded by the owner boundary (PRD §7).
_BUILTIN_WARNING_CATEGORIES = frozenset({
    "Warning", "UserWarning", "DeprecationWarning", "PendingDeprecationWarning",
    "SyntaxWarning", "RuntimeWarning", "FutureWarning", "ImportWarning",
    "UnicodeWarning", "BytesWarning", "ResourceWarning", "EncodingWarning",
})


def _warning_filter_ok(value):
    """action[:message[:category[:module[:lineno]]]] - only the category
    field can trigger an import; message and module are regexes."""
    parts = value.split(":")
    if len(parts) < 3 or not parts[2]:
        return True
    category = parts[2]
    return category in _BUILTIN_WARNING_CATEGORIES or (
        category.startswith("pytest.") and category.count(".") == 1)


def _value_ok(domain, value):
    if domain == "any":
        return True
    if domain == "int":
        return value.lstrip("+-").isdigit()
    if domain == "warning_filter":
        return _warning_filter_ok(value)
    return value in domain  # frozenset of allowed literal values


def _cluster_ok(bool_set, body):
    """A cluster of short boolean flags (`-la`): every character, prefixed
    with "-", must be an admitted single-dash boolean flag; any other
    character (unknown, or a value-flag's letter) fails closed."""
    for ch in body:
        if f"-{ch}" not in bool_set:
            return False
    return True


def _match_cluster_with_trailing_value(tok, next_tok, eff):
    """A short-flag cluster (`cluster=True`) whose LAST character is a
    declared single-char value flag, the rest boolean (`-am` == `-a -m`,
    getopt-style clustering where only the final flag in the group may
    take a value). Returns tokens-consumed (2, since the value is always
    the separate next token here) or None. Distinct from `_cluster_ok`
    (all-boolean clusters) and from `_match_value_flag`'s own glued-value
    form (`-mVALUE`, a single flag, not a cluster of several)."""
    bool_set, value_map, _optional_map, cluster, _numeric = eff
    if not cluster or len(tok) <= 2 or tok[1] == "-":
        return None
    body = tok[1:]
    prefix, last = body[:-1], body[-1]
    for ch in prefix:
        if f"-{ch}" not in bool_set:
            return None
    last_flag = f"-{last}"
    domain = value_map.get(last_flag)
    if domain is None:
        return None
    if next_tok is None or (
        next_tok.startswith("-") and not _looks_like_signed_numeric_value(next_tok)
    ):
        return None
    return 2 if _value_ok(domain, next_tok) else None


def _match_flag(tok, eff):
    """One flag token -> tokens-consumed, given as a 1-tuple (consumed,)
    when `tok` alone is the whole match, or None when unmatched. Caller
    supplies the next token separately for required-value flags."""
    bool_set, value_map, optional_map, cluster, numeric = eff
    if tok in bool_set:
        return 1
    if numeric and tok[1:].isdigit():
        return 1
    if cluster and len(tok) > 2 and tok[1] != "-" and _cluster_ok(bool_set, tok[1:]):
        return 1
    for flag, domain in optional_map.items():
        if tok == flag or tok.startswith(flag + "="):
            n = _match_optional_flag(tok, flag, domain)
            if n is not None:
                return n
    return None


def _match_level(level, tokens, ancestor_eff, trail=None, evidence=None):
    """True when `tokens` (everything after the head, or after the last
    matched verb token) fully satisfies `level`'s grammar. `ancestor_eff`
    is the accumulated (bool, value, optional, cluster, numeric) admission
    of every strict ancestor level, or None at the head.

    `trail` (optional list, TK-61): every level entered through a verb is
    appended in walk order, so its last element is the deepest matched
    node - also when the tokens are rejected further on (output_class).
    `evidence` collects verb, option and operand ownership for hook policy.
    Its contents are usable only after this walk succeeds."""
    if trail is not None:
        trail.append(level)
    if evidence is not None:
        matched_verbs, matched_options, matched_operands = evidence
    require_any_of = level["require_any_of"]
    if require_any_of and require_any_of.isdisjoint(tokens):
        # Checked against the WHOLE tail (including anything past a `--`
        # boundary this level forwards) so e.g. `cargo fmt -- --check`
        # satisfies fmt's "must carry --check somewhere" requirement the
        # same as the direct `cargo fmt --check` form does.
        return False
    if level["forbid_write_token"] and any(
        tok in ("--fix", "fix", "format") or tok.startswith("--fix-")
        for tok in tokens
    ):
        # Finding D (wave 2026-09-27): "--fix-" (with the trailing dash)
        # still catches every intentional variant this hook exists for
        # (--fix-only, --fix-dry-run, --fix-type - each individually RO
        # for ruff/eslint but deliberately still rejected, an accepted
        # loss per this file's own EXCLUDED comments) without also
        # rejecting ruff's separately-admitted, non-mutating --fixable
        # (a bare `tok.startswith("--fix")` swallowed it too - dead
        # admission, caught by tests/_rewrite_spec_data_driven.py).
        return False
    eff = _scanning_eff(level, ancestor_eff)
    bool_set, value_map, optional_map, cluster, numeric = eff
    verbs = level["verbs"]
    hook = level["hook"]
    i, n = 0, len(tokens)
    positionals = 0
    verb_matched = False
    while i < n:
        tok = tokens[i]
        if tok in level["dashdash_literals"]:
            return _match_after_dashdash(level, tokens[i + 1:])
        if not verb_matched and verbs and tok in verbs:
            verb_matched = True
            if evidence is not None:
                matched_verbs.append(tok)
            return _match_level(verbs[tok], tokens[i + 1:],
                                 _child_ancestor_eff(level, ancestor_eff), trail, evidence)
        if tok.startswith("-") and tok != "-":
            consumed = _match_flag(tok, eff)
            if consumed is not None:
                if evidence is not None:
                    matched_options.append((len(matched_verbs), tok, tok, None))
                i += consumed
                continue
            next_tok = tokens[i + 1] if i + 1 < n else None
            matched = None
            for flag, domain in value_map.items():
                c = _match_value_flag(tok, next_tok, flag, domain)
                if c is not None:
                    matched = c
                    break
            if matched is None:
                matched = _match_cluster_with_trailing_value(tok, next_tok, eff)
                flag = tok
            if matched is None:
                return False
            if evidence is not None:
                value = next_tok if matched == 2 else None
                matched_options.append((len(matched_verbs), flag, tok, value))
            i += matched
            continue
        # positional (or, for hook-bearing levels, a semantically
        # classified positional - REQ-06, e.g. gradle task tokens)
        classifier = _POSITIONAL_HOOKS.get(hook)
        if classifier is not None and not classifier(tok):
            return False
        cap = level["positional"]
        if cap == "none":
            return False
        if isinstance(cap, tuple) and positionals >= cap[1]:
            return False
        if evidence is not None:
            matched_operands.append(tok)
        positionals += 1
        i += 1
    if verbs and level["require_verb"] and not verb_matched:
        return False
    return True


def _match_after_dashdash(level, rest):
    mode = level["after_dashdash"]
    if mode == "forbid":
        return False
    if mode == "positional":
        cap = level["positional"]
        if cap == "none":
            return not rest
        if isinstance(cap, tuple):
            return len(rest) <= cap[1]
        return True
    if isinstance(mode, tuple) and mode[0] == "forward":
        forward_spec = rewrite_spec.FORWARD_SPECS[mode[1]]
        return _match_level(forward_spec, rest, None)
    return False


def _match_head(head_spec, argv, evidence=None):
    return _match_level(head_spec, argv, None, evidence=evidence)


def _sql_head_ok(head, argv):
    """SQL heads (psql/sqlite3/duckdb): the closed flag/positional grammar
    (file flags, admin flags like `-cmd`/`-init`/`-unsafe-testing` are
    closed simply by never being declared) plus the `sql_payload` hook."""
    head_spec = rewrite_spec.HEAD_SPECS.get(head)
    if head_spec is None or not _match_level(head_spec, argv, None):
        return False
    return _hook_sql_payload_ok(head, argv)


def _rewrite(command, *, for_hook=False):
    if not command:
        return None
    if command.startswith("actx "):
        return None
    if len(command) > 4096:
        return None
    if any(ch in _FORBIDDEN for ch in command):
        # TK-43: SQL heads swap the raw metachar reject for the
        # quote-aware guard (real SQL almost always carries `;`/`()`);
        # every other head keeps the strict byte-identical guard.
        parts = command.split()
        head = parts[0] if parts else ""
        if head not in _SQL_HEADS:
            return None
        if not _sql_guard_ok(command):
            return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if not tokens:
        return None

    # Run-prefixes (`uv run <inner>`, `xcrun simctl <inner>`, REQ-07): the
    # wrapper's OWN flags are validated by cli_families.run_prefix_details
    # (shared with the security gate, not duplicated here); the INNER
    # command is then validated against ITS OWN head-spec - a head without
    # a confirmed spec never rewrites, closing "uv run <anything>". The
    # head_key lookup mirrors run_prefix_split's own; a prefix written as
    # a path (`/tmp/x/uv`, `./uv`) is refused (TK-61): with path dispatch
    # in cli.main it would execute an arbitrary path-named program.
    if cli_families.head_key(tokens[0]) in cli_families.RUN_PREFIXES:
        if tokens[0] not in cli_families.RUN_PREFIXES:
            return None
        inner, legacy, uv_dependencies = cli_families.run_prefix_details(tokens)
        if not legacy or uv_dependencies:
            return None
        tokens, _consumed = inner
    elif tokens[0] in rewrite_spec.INNER_ONLY_HEADS:
        return None  # TK-61: bare `simctl` is no program on PATH

    # Dispatch keyed by the literal head token (no basename normalization),
    # matching the exact-string dispatch table this replaces.
    head, argv = tokens[0], tokens[1:]
    if head in _SQL_HEADS:
        if not _sql_head_ok(head, argv):
            return None
        return "actx " + command

    head_spec = rewrite_spec.HEAD_SPECS.get(head)
    if head_spec is None:
        return None
    evidence = ([], [], []) if for_hook and head in {"docker", "kubectl"} else None
    if not _match_head(head_spec, argv, evidence):
        return None
    if evidence is not None:
        from actx_lib import hang_policy

        if hang_policy.matched_stream_reason(head, *evidence) == "stream":
            return None
    return "actx " + command


def rewrite(command):
    """Apply the literal rewrite grammar used by the explicit rewrite CLI."""
    return _rewrite(command)


def rewrite_for_hook(command):
    """Defer proven ordinary streams to the client after the hook's gate."""
    return _rewrite(command, for_hook=True)


# ---------------------------------------------------------------------
# Output classes (TK-61): which runner path `actx <argv>` takes.
# ---------------------------------------------------------------------

# Heads that have a REGISTRY entry but no HEAD_SPECS entry. aws/read/smart
# are manual-only summary paths (never produced by rewrite()); uv/xcrun are
# run-prefixes: the inner command's class wins, this is the fallback when
# the argv is not a run-prefix form or its inner command has no class.
_REGISTRY_ONLY_CLASSES = {
    "aws": "summary",
    "read": "summary",
    "smart": "summary",
    "uv": "summary",
    "xcrun": "summary",
}


# Value-taking global options a manual invocation may put before a verb
# where the strict grammar does not admit them (`docker --context x
# inspect`, `git -C dir diff`, `docker compose -f x.yml logs`). Read ONLY by
# the lenient class walk below, which skips each together with its value:
# rewrite() admission, hang_policy and security_gate never see this table
# (cli_families value_flags are unchanged). Sources: `docker --help` and
# `docker compose --help` (29.8.1), `git help git` (2.56.0); helm, npm, pip,
# bq, vercel and cargo global options per their CLI docs. `=`-forms
# (`terraform -chdir=x`) need no entry: one token, skipped whole.
_CLASS_SKIP_VALUE_FLAGS = {
    "docker": frozenset({
        "--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
        "--tlscacert", "--tlscert", "--tlskey",
        # compose level
        "--ansi", "--env-file", "-f", "--file", "--parallel", "--profile",
        "--progress", "--project-directory", "-p", "--project-name",
    }),
    "git": frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace",
                      "--attr-source"}),
    "helm": frozenset({
        "--burst-limit", "--color", "--colour", "--content-cache",
        "--kube-apiserver", "--kube-as-group", "--kube-as-user",
        "--kube-ca-file", "--kube-context", "--kube-tls-server-name",
        "--kube-token", "--kubeconfig", "-n", "--namespace", "--qps",
        "--registry-config", "--repository-cache", "--repository-config",
    }),
    "npm": frozenset({"--prefix", "-C", "-w", "--workspace", "--registry",
                      "--userconfig", "--globalconfig", "--cache",
                      "--loglevel", "--tag", "--scope"}),
    "pip": frozenset({"--python", "--keyring-provider", "--retries",
                      "--timeout", "--use-feature", "--use-deprecated",
                      "--resume-retries", "--log", "--cache-dir", "--proxy",
                      "--trusted-host", "--cert", "--client-cert",
                      "--exists-action"}),
    "bq": frozenset({"--api", "--api_version", "--apilog", "--bigqueryrc",
                     "--ca_certificates_file", "--dataset_id", "--format",
                     "--job_id", "--location", "--max_rows_per_request",
                     "--project_id"}),
    "vercel": frozenset({"--cwd", "-A", "--local-config", "-Q",
                         "--global-config", "-S", "--scope", "-t", "--token",
                         "-T", "--team"}),
    "cargo": frozenset({"--config", "--color", "-Z", "-C"}),
}


def _lenient_trail(head, head_spec, tokens):
    """The levels a verb walk enters when every option before a verb is
    skipped: a `--flag=value` token or an undeclared flag skips one token,
    a value flag (declared on a walked level, or listed in
    _CLASS_SKIP_VALUE_FLAGS for the head) skips two; `--` or any other
    non-verb token ends the walk.

    Class resolution only (output_class): the class picks the output form
    of the unchanged argv, never what runs. A wrong skip can at worst move
    a summary form to content/log - both lossless - or leave the class the
    strict walk gave."""
    skip = _CLASS_SKIP_VALUE_FLAGS.get(head, frozenset())
    trail = [head_spec]
    level = head_spec
    values = set(level["value"])
    i, n = 0, len(tokens)
    while i < n and level["verbs"]:
        tok = tokens[i]
        if tok in level["verbs"]:
            level = level["verbs"][tok]
            trail.append(level)
            values |= set(level["value"])
            i += 1
        elif tok == "--" or not tok.startswith("-") or tok == "-":
            break
        elif "=" in tok:
            i += 1
        elif tok in values or tok in skip:
            i += 2
        else:
            i += 1
    return trail


def output_class(argv):
    """"content" | "log" | "summary" for `actx <argv>`, or None when the
    head has no class (cli.main: unknown command).

    The class is the nearest explicit `output` on the walk through the
    head's spec (global options skipped exactly as rewrite() does); a
    manual invocation the spec would reject gets the class of its deepest
    verb on the strict walk or on the lenient walk (_lenient_trail: global
    options before a verb skipped, `docker --context x inspect`), whichever
    went deeper. Run-prefixes are unwrapped: the inner command's class.
    Heads are looked up by cli_families.head_key; argv is never changed."""
    if not argv:
        return None
    head = cli_families.head_key(argv[0])
    if head in cli_families.RUN_PREFIXES:
        split = cli_families.run_prefix_split([head] + list(argv[1:]))
        if split is not None:
            inner = output_class(split[0])
            if inner is not None:
                return inner
        return _REGISTRY_ONLY_CLASSES.get(head)
    trail = _spec_trail(head, argv)
    if not trail:
        return _REGISTRY_ONLY_CLASSES.get(head)
    for level in reversed(trail):
        if level["output"] is not None:
            return level["output"]
    return None


def _spec_trail(head, argv):
    """The levels of `head`'s spec entered by `argv` (deepest last): the
    strict walk, or the lenient one (_lenient_trail) when it went deeper.
    [] when the head has no spec. Shared by output_class and is_mutator."""
    head_spec = rewrite_spec.HEAD_SPECS.get(head)
    if head_spec is None:
        return []
    trail = []
    if not _match_level(head_spec, list(argv[1:]), None, trail):
        lenient = _lenient_trail(head, head_spec, list(argv[1:]))
        if len(lenient) > len(trail):
            trail = lenient
    return trail


def _mutator_argv(argv):
    if not argv:
        return False
    head = cli_families.head_key(argv[0])
    if head in cli_families.RUN_PREFIXES:
        split = cli_families.run_prefix_split([head] + list(argv[1:]))
        return split is not None and _mutator_argv(split[0])
    trail = _spec_trail(head, argv)
    return bool(trail) and trail[-1]["mutator"] is True


def is_mutator(command):
    """True when the deepest spec node `command` reaches (run-prefixes
    unwrapped, the output_class walk) is marked `mutator` - the git verbs
    add/commit/push/pull/fetch (TK-65). hook.py uses it to leave such a
    command unrewritten for harnesses whose user rules match the typed
    string. Any exception -> True: fail toward the harness's own rules
    (the command is then not rewritten; this predicate never blocks)."""
    try:
        return _mutator_argv(shlex.split(command))
    except Exception:
        return True


def _git_push_argv(argv):
    if not argv:
        return False
    head = cli_families.head_key(argv[0])
    if head in cli_families.RUN_PREFIXES:
        split = cli_families.run_prefix_split([head] + list(argv[1:]))
        return split is not None and _git_push_argv(split[0])
    if head != "git":
        return False
    trail = _spec_trail(head, argv)
    return (bool(trail)
            and trail[-1] is rewrite_spec.HEAD_SPECS["git"]["verbs"]["push"])


def is_git_push(command):
    """True when `command` reaches the git `push` node on the is_mutator
    walk (run-prefixes unwrapped, the same strict-or-lenient spec trail).
    hook.py uses it to withhold every verdict on an ordinary push so the
    harness's own confirmation stays in force (TK-70 REQ-01). Like
    is_mutator, `git -C <dir> push` is True (the lenient walk skips the
    global value flag), but rewrite() returns None for it - the git spec
    admits no global options - so the hook's push branch, guarded by
    `rewritten is not None`, never sees that form. Any exception -> True:
    fail toward the user-facing confirmation (the push branch then emits
    no allow)."""
    try:
        return _git_push_argv(shlex.split(command))
    except Exception:
        return True
