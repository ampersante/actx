"""Evaluate security rules over shell operations and their input bindings."""

import os
import re
import shlex
from bisect import bisect_left
from collections import Counter, namedtuple

from actx_lib.cli_families import run_prefix_details

from .common import (
    SecurityDecision,
    _DECISION_ALLOW,
    _GateTokens,
    _confirmed_asks,
    _plain_invocation,
    _record_ask,
    _redirection_fd,
    _RE_BARE_WORD,
    _RE_FORK_BOMB,
    _RE_PIPE_TO_SHELL,
    _WRAPPER_COMMANDS,
    _WRAPPER_VALUE_OPTIONS,
    _strip_actx_prefix,
    _stdin_binding,
    _shell_stdin_status,
    _split_shell_words,
    _unwrap_tokens,
    _wrapper_operand_start,
)
from .t1_paths import _check_sensitive_paths, _curl_json_body_positions, _python_input
from .t2_t3 import (
    _DNS_TOOLS,
    _NETWORK_CLIENTS,
    _check_curl_config_heredoc,
    _check_exfiltration,
    _check_interpreter_pipe,
    _check_obfuscation_and_eval,
)
from .t4_destructive import _check_destructive_and_persistence, _check_find_exec_subcommands
from .t5_supply import _check_supply_chain, _check_uv_run_dependencies
from .t6_git import _check_high_risk_git
from .t6_tools import (
    _check_high_risk_cargo,
    _check_swiftformat,
    _check_high_risk_npm,
    _check_high_risk_tools,
    _check_gradlew,
    looks_irreversible,
)
from .t6_sql import _check_sql
from .t7_action import (
    _check_action_space,
    _check_python_heredoc,
    _extract_unquoted_redirection_targets,
    _is_disallowed_source_target,
)

_RE_CHUNK_SPLIT = re.compile(r";|&&|\|\||\||&|\r?\n")
_RE_NORM_ATTACHED_REDIR = re.compile(r"(?<![0-9])([<>])")


_RE_SIMPLE_TOKENS = re.compile(r"""[^\s"']+|"[^"\\]*"|'[^'\\]*'""")


def _fast_tokenize(chunk: str) -> list[str]:
    """Blazing fast tokenizer (<0.005ms) with fallback to regex and shlex."""
    if '"' not in chunk and "'" not in chunk and "\\" not in chunk and "`" not in chunk and "$" not in chunk and "<" not in chunk and ">" not in chunk and "=" not in chunk:
        return chunk.split()
    if "\\" not in chunk and "`" not in chunk and "$" not in chunk and "<" not in chunk and ">" not in chunk and "=" not in chunk:
        parts = chunk.split()
        if len(parts) > 4 and not any(p[0] in "\"'" or p[-1] in "\"'" for p in parts[3:]):
            # The remaining words have no boundary quotes.
            for i in range(3):
                p = parts[i]
                if p[0] in "\"'" and p[-1] == p[0]:
                    parts[i] = p[1:-1]
            return parts
        matches = _RE_SIMPLE_TOKENS.findall(chunk)
        if matches:
            return [
                m[1:-1] if (m.startswith('"') and m.endswith('"')) or (m.startswith("'") and m.endswith("'")) else m
                for m in matches
            ]
    norm_chunk = _RE_NORM_ATTACHED_REDIR.sub(r" \1 ", chunk)
    return _split_shell_words(norm_chunk)


def _curl_path_tokens(chunk, tokens, words):
    """Rejoin only a quoted JSON operand split from its short option.

    Other tokens keep their original path classification, including form
    uploads which have an independent network decision.
    """
    if any(w.expands or w.glob for w in words):
        return tokens
    argv = _GateTokens(w.value for w in words)
    argv.source_words = words
    bodies = set(_curl_json_body_positions(argv))
    if not bodies or shlex.split(chunk) != argv:
        return tokens
    result = _GateTokens([])
    index = 0
    for position, value in enumerate(argv):
        if index >= len(tokens):
            return tokens
        token = tokens[index]
        index += 1
        if position in bodies and token != value:
            if index < len(tokens) and token.startswith("-") and token + tokens[index] == value:
                index += 1
            elif _RE_NORM_ATTACHED_REDIR.sub(r" \1 ", value) != token:
                return tokens
            token = value
        elif token != value and _RE_NORM_ATTACHED_REDIR.sub(r" \1 ", value) != token:
            return tokens
        result.append(token)
    result.source_words = words
    return result if index == len(tokens) else tokens


def _evaluate_chunk(
    chunk: str, exempt: GrammarWords | None = None, *,
    source_words=None, exact_network: bool = False, literal_pipes: bool = False,
    sql_argv=None, literal_argv=None, parsed_argv=None, structured_shell_body=False,
    data_fragment=None,
) -> SecurityDecision:
    exempt_words = None if exempt is None else exempt.words
    if not any(c in chunk for c in ("<", ">", "$", "`", "/", "@", "-", ".", "~", ":", "(", ")", "\"", "'")):
        words = chunk.split()
        if words and words[0] in ("true", "false", "pwd", "whoami", "date", "clear"):
            return _DECISION_ALLOW

    tokens = _GateTokens(_fast_tokenize(chunk) if parsed_argv is None else parsed_argv)
    if not tokens:
        return _DECISION_ALLOW
    tokens.structured_shell_body = structured_shell_body
    tokens.raw = chunk if source_words is not None else ""
    path_tokens = tokens
    if source_words and len(tokens) == len(source_words) and all(
        token == word.value or (word.raw == "=" + token and not word.quoted)
        for token, word in zip(tokens, source_words)
    ):
        tokens.source_words = source_words
    elif source_words and tokens[0] == "curl":
        path_tokens = _curl_path_tokens(chunk, tokens, source_words)

    checks = (
        (_check_destructive_and_persistence,
         (chunk, tokens, exempt_words, exempt.globs if exempt else None)),
        (_check_find_exec_subcommands, (tokens,)),
        (_check_obfuscation_and_eval, (chunk, tokens)),
        (_check_exfiltration, (chunk, tokens)),
        (_check_sensitive_paths, (chunk, path_tokens)),
        (_check_supply_chain, (chunk, tokens)),
        (_check_uv_run_dependencies, (tokens,)),
        (_check_action_space, (chunk, tokens)),
        (_check_high_risk_git, (chunk, tokens, exempt_words)),
        (_check_high_risk_cargo, (chunk, tokens, exempt_words)),
        (_check_swiftformat, (chunk, tokens)),
        (_check_high_risk_npm, (chunk, tokens)),
        (_check_high_risk_tools, (chunk, tokens)),
        (_check_gradlew, (chunk, tokens, exempt_words)),
        (_check_sql, (chunk, tokens, exempt_words)),
    )
    asks = []
    error = None
    for check, args in checks:
        if exact_network and check is _check_exfiltration:
            continue
        if ((data_fragment == "python" and check is _check_destructive_and_persistence)
                or (data_fragment == "message" and check is _check_sensitive_paths)):
            continue
        try:
            if literal_pipes and check is _check_obfuscation_and_eval:
                result = check(*args, check_pipe=False)
            elif sql_argv is not None and check is _check_sql:
                result = check(chunk, _GateTokens(sql_argv), exempt_words, literal_argv=literal_argv)
                if result is None:
                    result = check(*args, literal_argv=literal_argv)
            elif literal_argv is not None and check in (
                _check_supply_chain, _check_high_risk_git, _check_high_risk_cargo,
                _check_swiftformat, _check_high_risk_npm, _check_high_risk_tools, _check_gradlew, _check_sql,
            ):
                result = check(*args, literal_argv=literal_argv)
            else:
                result = check(*args)
        except Exception as exc:
            # A failed check cannot hide a deny from another check.
            error = error or exc
            continue
        if result is not None:
            if result.decision == "deny":
                return result
            if result.decision == "ask":
                # A dependency-bearing wrapper and its inner program must
                # report argument positions in the same original argv.
                offset = 0
                if tokens.uv_dependencies and check is not _check_uv_run_dependencies:
                    offset = len(tokens) - len(tokens.argv)
                _record_ask(asks, result, rule=getattr(check, "__name__", result.category),
                            argument_offset=offset)
    if error is not None:
        if not asks:
            raise error
        if looks_irreversible(chunk):
            _record_ask(asks, _gate_error(error), public_reason="The gate could not finish checking this operation.")
    return _confirmed_asks(asks) or _DECISION_ALLOW
# Main Public Entrypoint
# ----------------------------------------------------------------------

# TK-57 S6 (STEP-05, REQ-06): a semicolon that is backslash-escaped or
# quoted is a literal shell argument, not a chunk separator - `find ...
# -exec ... \;` must stay one chunk so its own -exec/;/+' grammar (not the
# naive operator split) decides where each subcommand ends. _mask_literal_
# semicolons runs a single quote/escape-aware pass over the WHOLE command
# before any of the existing operator-detection logic sees it, replacing
# each literal ';' with a sentinel that contains none of the characters
# _split_into_chunks branches on (';', '&', '|', quotes, backslash); the
# rest of the function is unchanged and only ever sees real separators.
# _unmask_literal_semicolons restores ';' in the final chunk strings.
_CHUNK_SEMI_SENTINEL = "\x00ACTX_SEMI\x00"


def _mask_literal_semicolons(text: str) -> str:
    if ";" not in text:
        # TK-63 (perf): only ';' is ever replaced; every other char is
        # copied as is, so a text without ';' is returned unchanged.
        return text
    out = []
    i = 0
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
                out.append(ch)
            elif ch == ";":
                out.append(_CHUNK_SEMI_SENTINEL)
            else:
                out.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`"):
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
                out.append(ch)
            elif ch == ";":
                out.append(_CHUNK_SEMI_SENTINEL)
            else:
                out.append(ch)
            i += 1
            continue
        # Outside quotes
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == ";":
                out.append(_CHUNK_SEMI_SENTINEL)
            else:
                out.append(ch)
                out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _unmask_literal_semicolons(text: str) -> str:
    return text.replace(_CHUNK_SEMI_SENTINEL, ";")


_LineChunk = namedtuple("_LineChunk", "text pos end exact", defaults=(True,))


_RE_LINE_PART = re.compile(r"[^;&|]+")


def _line_chunks(command: str) -> list[_LineChunk]:
    """The legacy line-based checks, with exact spans where splitting preserves them."""
    masked = (
        _mask_literal_semicolons(command)
        if ";" in command and any(c in command for c in ("'", '"', "\\"))
        else command
    )
    lines = masked.splitlines(keepends=True)
    if len(lines) == 1 and not any(op in masked for op in (";", "|", "&")):
        return [_LineChunk(_unmask_literal_semicolons(masked), 0, len(command))]

    chunks = []
    offset = 0
    original = lines if masked is command else command.splitlines(keepends=True)
    for line, raw in zip(lines, original, strict=True):
        line_pos = offset
        offset += len(raw)
        exact = line == raw
        if exact:
            line_pos += len(line) - len(line.lstrip())
        line = line.strip()
        if not line:
            continue
        if not any(op in line for op in (";", "|", "&")):
            chunks.append(_LineChunk(_unmask_literal_semicolons(line), line_pos, offset, exact))
            continue
        if not any(c in line for c in ("'", '"', "\\", "\x60", "$")):
            for match in _RE_LINE_PART.finditer(line):
                part = match.group()
                trimmed = part.strip()
                if trimmed:
                    pos = line_pos + match.start() + len(part) - len(part.lstrip())
                    end = line_pos + match.start() + len(part.rstrip())
                    chunks.append(_LineChunk(
                        _unmask_literal_semicolons(trimmed),
                        pos if exact else line_pos,
                        end if exact else offset,
                        exact,
                    ))
            continue
        try:
            norm_line = re.sub(r"(?<![&|;'\"])([;&|]{1,2})(?![&|;'\"])", r" \1 ", line)
            raw_tokens = shlex.split(norm_line, posix=True)
        except ValueError:
            for fragment in _RE_CHUNK_SPLIT.split(line):
                chunks.append(_LineChunk(_unmask_literal_semicolons(fragment), line_pos, offset, False))
            continue
        curr = []
        for tok in raw_tokens:
            if tok in (";", "&&", "||", "|", "&"):
                if curr:
                    chunks.append(_LineChunk(_unmask_literal_semicolons(shlex.join(curr)), line_pos, offset, False))
                    curr = []
            elif tok.endswith(";") or tok.endswith("&"):
                stripped = tok.rstrip(";&")
                if stripped:
                    curr.append(stripped)
                if curr:
                    chunks.append(_LineChunk(_unmask_literal_semicolons(shlex.join(curr)), line_pos, offset, False))
                    curr = []
            else:
                curr.append(tok)
        if curr:
            chunks.append(_LineChunk(_unmask_literal_semicolons(shlex.join(curr)), line_pos, offset, False))
    return chunks


def _split_into_chunks(command: str) -> list[str]:
    return [chunk.text for chunk in _line_chunks(command)]


# TK-63: the closed grammar for a raw simple command. TK-83 also uses it
# for an rm occurrence when the surrounding chain proves it independent.
# The only expansions admitted here are a home anchor and a target's final
# glob component. Callers must establish that surrounding operations leave
# their meaning intact.
_EXEMPTION_HEADS = frozenset({
    "rm", "find", "chmod", "chown", "chgrp", "cargo", "git", "pg_restore",
})
_RE_DOUBLE_QUOTED_BODY = re.compile(r"[A-Za-z0-9._+@%,=:/ -]*")
_RE_SINGLE_QUOTED_BODY = re.compile(r"[A-Za-z0-9._+@%,=:/ *?\[\]-]*")
# Exact whole bare words outside the charset: find's placeholder, its
# escaped terminator and negation.
_BARE_WHOLE_WORDS = {"{}": "{}", "\\;": ";", "!": "!"}
_FIND_LEADING_FLAGS = frozenset({"-H", "-L", "-P", "-E", "-X", "-s", "-x", "-d"})


def _is_exemption_head(word: str) -> bool:
    # gradlew: every spelling _check_gradlew accepts (basename gradlew).
    return word in _EXEMPTION_HEADS or word.rsplit("/", 1)[-1] == "gradlew"


def _bare_word(raw: str) -> tuple[str, bool] | None:
    """(word, has a final `*` component) of an unquoted word inside the
    grammar, or None."""
    if raw in _BARE_WHOLE_WORDS:
        return _BARE_WHOLE_WORDS[raw], False
    if raw.startswith("="):
        return None
    body = raw
    if raw.startswith("~"):
        if raw != "~" and raw[1] != "/":
            return None
        body = raw[1:]
    glob = False
    if "*" in body:
        if not (body == "*" or body.endswith("/*")) or body.count("*") != 1:
            return None
        glob, body = True, body[:-1]
    if body and not _RE_BARE_WORD.fullmatch(body):
        return None
    return raw, glob


def _quoted_word(raw: str) -> str | None:
    body = raw[1:-1]
    if raw[0] == "'":
        return body if body == ";" or _RE_SINGLE_QUOTED_BODY.fullmatch(body) else None
    rest = body
    for anchor in ("$HOME/", "${HOME}/"):
        if body.startswith(anchor):
            rest = body[len(anchor):]
            break
    return body if _RE_DOUBLE_QUOTED_BODY.fullmatch(rest) else None


def _glob_target_indices(words: list[str]) -> set:
    """Word indices where a final `*` component is a T4 target or a find
    starting point; a glob anywhere else is outside the grammar."""
    head = words[0]
    if head == "find":
        out, i = set(), 1
        while i < len(words) and words[i] in _FIND_LEADING_FLAGS:
            i += 1
        while i < len(words) and not words[i].startswith("-") and words[i] != "!":
            out.add(i)
            i += 1
        return out
    if head not in ("rm", "chmod", "chown", "chgrp"):
        return set()
    operands, end_of_options = [], False
    for i in range(1, len(words)):
        if end_of_options or not words[i].startswith("-"):
            operands.append(i)
        elif words[i] == "--":
            end_of_options = True
    # chmod/chown/chgrp: the first operand is the mode/owner, not a target.
    return set(operands if head == "rm" else operands[1:])


# globs[i] indicates an unquoted trailing * component. A quoted * is literal.
GrammarWords = namedtuple("GrammarWords", "words globs")


def _closed_grammar_words(command: str) -> GrammarWords | None:
    """The shell words of a single simple command inside the closed grammar,
    or None. Words are separated by spaces; a quoted region is a whole
    word (single quotes: charset, space and `*?[]`, or exactly `';'`;
    double quotes: charset and space after an optional `$HOME/` or
    `${HOME}/`); an unquoted word uses the charset, a leading `~` before
    `/` or the end, one final `*` component, or is exactly `{}`, `\\;`, `!`,
    and never starts with `=`. The first word is an exemption head."""
    # Cheap prefilter only: a head word inside the grammar is bare (ends at
    # the first space) or one whole quoted region (ends at the closing
    # quote, spaces included), so this yields the parsed first word of
    # every command the grammar accepts; that word is validated again below.
    start = len(command) - len(command.lstrip(" "))
    if command[start:start + 1] in ("'", '"'):
        end = command.find(command[start], start + 1)
        first = command[start + 1:end] if end != -1 else ""
    else:
        first = command[start:].split(" ", 1)[0]
    if not _is_exemption_head(first):
        return None
    words, globs = [], []
    i, n = 0, len(command)
    while i < n:
        if command[i] == " ":
            i += 1
            continue
        if command[i] in ("'", '"'):
            end = command.find(command[i], i + 1)
            if end == -1 or (end + 1 < n and command[end + 1] != " "):
                return None
            word = _quoted_word(command[i:end + 1])
            if word is None:
                return None
            words.append(word)
            globs.append(False)
            i = end + 1
            continue
        end = command.find(" ", i)
        end = n if end == -1 else end
        bare = _bare_word(command[i:end])
        if bare is None:
            return None
        words.append(bare[0])
        globs.append(bare[1])
        i = end
    if not words or not _is_exemption_head(words[0]):
        return None
    allowed = _glob_target_indices(words)
    if any(g and idx not in allowed for idx, g in enumerate(globs)):
        return None
    try:
        if _split_shell_words(command) != words:
            return None
    except ValueError:
        return None
    return GrammarWords(words, tuple(globs))


_CHAIN_SEPARATORS = frozenset({"&&", "||", ";", "\n", "|", "|&"})
_PIPE_SEPARATORS = frozenset({"|", "|&"})


def _flat_operations(command, chunks, parsed):
    """Source operations of a complete flat chain."""
    if parsed is None:
        if not all(chunk.exact for chunk in chunks):
            return None
        positions = []
        for chunk in chunks:
            raw = command[chunk.pos:chunk.end]
            start = chunk.pos + len(raw) - len(raw.lstrip(" \t\n\r"))
            end = chunk.pos + len(raw.rstrip(" \t\n\r"))
            positions.append((start, end))
    else:
        if parsed.nested or parsed.function_names or parsed.heredocs:
            return None
        if any(u.end is None or u.redirections or u.dyn_head or u.variant_of is not None for u in parsed.units):
            return None
        positions = [(unit.pos, unit.end) for unit in parsed.units]
    if not positions or command[:positions[0][0]].strip(" \t\n"):
        return None
    # A single list terminator has no effect of its own. Reject background
    # execution, incomplete operators and ambiguous trailing syntax.
    if not re.fullmatch(r"[ \t]*;?[ \t\n]*", command[positions[-1][1]:]):
        return None

    out = []
    previous_end = None
    for start, end in positions:
        if previous_end is None:
            separator = None
        else:
            gap = command[previous_end:start]
            separator = gap.strip(" \t\n\r") or ("\n" if "\n" in gap else "")
            if separator not in _CHAIN_SEPARATORS:
                return None
        out.append((start, end, separator))
        previous_end = end
    return out


def _neutral_operation(raw, parsed_words=None):
    """Effects of literal-argument commands that only report or exit."""
    if parsed_words is None:
        candidates = raw.split()
        if any(_bare_word(word) is None for word in candidates):
            return False
        words = candidates
    else:
        # Literal output is not a path. Use shell provenance instead of
        # restricting punctuation to the target-path grammar.
        if any(word.expands or word.glob or word.raw.startswith("=")
               or (not word.quoted and _bare_word(word.raw) is None)
               for word in parsed_words):
            return False
        words = [word.value for word in parsed_words]
    if not words:
        return False
    head, *args = words
    if head in (":", "true", "false", "echo"):
        return True
    if head == "pwd":
        return all(arg in ("-L", "-P", "--") for arg in args)
    if head == "whoami":
        return not args
    if head == "printf":
        if args[:1] == ["--"]:
            args = args[1:]
        return not args or (
            not args[0].startswith("-") and re.fullmatch(r"(?:[^%]|%%|%[sdbq])*", args[0]) is not None
        )
    return False


_RM_PIPE_OPTIONS = frozenset({"--recursive", "--force"})
_RM_PIPE_SHORT = frozenset("rRf")


def _quiet_rm(words):
    options = []
    for arg in words[1:]:
        if arg == "--":
            break
        if arg.startswith("-"):
            options.append(arg)
    return (
        any(arg == "--force" or not arg.startswith("--") and "f" in arg for arg in options)
        and all(arg in _RM_PIPE_OPTIONS or arg.startswith("-") and set(arg[1:]) <= _RM_PIPE_SHORT for arg in options)
    )


def _single_source(parsed):
    """Find one operation. _evaluate_chunk verifies argv for each reading."""
    if not parsed.units or parsed.nested or parsed.function_names or parsed.heredocs:
        return None
    first = parsed.units[0]
    for unit in parsed.units:
        if unit.redirections or unit.dyn_head or unit.pos != first.pos or unit.end != first.end:
            return None
        if unit is not first and unit.variant_of != 0:
            return None
    return first


def _compound_grammar(raw, pipeline):
    grammar = _closed_grammar_words(raw)
    if grammar is None:
        return None
    argv = grammar.words
    if argv[0] == "rm":
        return grammar if not pipeline or _quiet_rm(argv) else None
    if not pipeline and (argv[0] in ("gradlew", "./gradlew") or argv[:2] == ["git", "clean"]):
        return grammar
    return None


def _compound_grammars(command, chunks, parsed, triggered, locations):
    """Share literal operands only up to the first non-neutral operation.

    A preceding effect could change the directory, PATH or command resolution.
    An empty tuple permits plain words in an exact unparsed chunk. An absent
    entry leaves all role-based exemptions off for that occurrence.
    """
    if triggered and parsed is None:
        return {}, {}, {}
    # A sequence of bare heads has no argument roles to prove.
    if parsed is None and not any(c.isspace() for c in command):
        return {}, {}, {}
    if parsed is None and len(chunks) == 1 and chunks[0].exact:
        return {}, {}, {chunks[0].pos: ()}
    if parsed is not None and (unit := _single_source(parsed)) is not None:
        return {}, {}, {unit.pos: unit.words}
    operations = _flat_operations(command, chunks, parsed)
    if not operations or len(operations) < 2:
        return {}, {}, {}

    by_chunk = {}
    by_position = {}
    sources = {}
    first = 0
    while first < len(operations):
        last = first + 1
        while last < len(operations) and operations[last][2] in _PIPE_SEPARATORS:
            last += 1
        pipeline = last > first + 1
        effects = []
        for index in range(first, last):
            start, end, _ = operations[index]
            words = parsed.units[index].words if parsed is not None else None
            if not pipeline:
                sources[start if parsed is not None else chunks[index].pos] = words or ()
            if not _neutral_operation(command[start:end], words):
                effects.append(index)
        if not effects:
            first = last
            continue
        if len(effects) > 1:
            break
        index = effects[0]
        start, end, _ = operations[index]
        grammar = _compound_grammar(command[start:end], pipeline)
        if grammar is not None:
            by_position[start] = grammar
            if parsed is None:
                by_chunk[index] = grammar
        break
    if parsed is not None and by_position:
        # Non-exact fragments may recover rm targets only, and only
        # when the source span contains one possible rm occurrence.
        rm_positions = []
        for unit in parsed.units:
            argv = _unwrap_tokens([word.value for word in unit.words])
            if argv and os.path.basename(argv[0]) == "rm":
                rm_positions.append(unit.pos)
        for index, chunk in enumerate(chunks):
            exact = locations[index][2]
            if exact is not None:
                if exact in by_position:
                    by_chunk[index] = by_position[exact]
                continue
            left = bisect_left(rm_positions, chunk.pos)
            right = bisect_left(rm_positions, chunk.end)
            if right - left == 1:
                grammar = by_position.get(rm_positions[left])
                if grammar is not None:
                    by_chunk[index] = grammar
    return by_chunk, by_position, sources


# TK-73: the structural parser (shell_parse) only ADDS evaluations to the
# line-based path of evaluate_security. _needs_parse is a pure cost
# optimisation: the line-based path always runs, so a missed trigger only
# skips the extra closures and never changes today's verdict.
#
# shell_parse is imported on first use: a command without a trigger never
# loads it, which keeps the hook's start-up cost on ordinary commands.
def parse_command(text):
    from . import shell_parse
    return shell_parse.parse_command(text)


def extract_substitutions(text, *, with_offsets=False):
    from . import shell_parse
    return shell_parse.extract_substitutions(text, with_offsets=with_offsets)


_RE_PARSE_TRIGGER = re.compile(r"""['"$`<({#\\\n]|>>?[!|]""")

# Same set as the shell-wrapper branch of t1_paths._check_sensitive_paths
# (a test compares them).
_SHELL_HEADS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "busybox"})
# Heads whose string argument is a command line run by another shell.
_COMMAND_RUNNERS = frozenset({
    "ssh", "mosh", "sshpass", "docker", "podman", "kubectl", "oc", "watch", "script", "su", "runuser",
})
_STRING_EXECUTORS = frozenset({"eval", "source", "."})
_ARGV_EXECUTORS = frozenset({"xargs", "find", "parallel", "sudo", "doas"})
_RE_C_FLAGS = re.compile(r"[-+][A-Za-z]*c[A-Za-z]*$")
_RE_NEWLINE_LIKE = re.compile("[\n\r\x0b\x0c\x85  ]")
_RE_REDIRECT_WORD = re.compile(r"[0-9]*[<>]")
_RE_DURATION_WORD = re.compile(r"\d+[smhd]?$")
_RE_ASSIGN_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_MALFORMED_DENY_PATTERNS = (
    r"\.env\b",
    r"/\.ssh\b",
    r"/\.aws\b",
    r"\beval\s",
    r"\brm\s+-rf\s+/",
    r"\bbase64\s+-d\s*\|",
)
_RDYN_ASK = SecurityDecision(
    decision="ask",
    reason="Nested shell text runs a command word known only at run time (substitution or variable)",
    category="T3_OBFUSCATION_EVAL",
)
_UNPARSED_ASK = SecurityDecision(
    decision="ask",
    reason="actx security gate could not parse the shell structure (unparsed shell structure)",
    category="T6_GATE_ERROR",
)


# Words the parser strips or reads differently while no trigger character
# appears (`coproc rm -rf ~`, `=rm -rf /`, `if x; then rm -rf /; fi`).
_PARSE_KEYWORDS = frozenset(
    "! if then elif else while until do for select case function coproc repeat nocorrect noglob ssh watch".split()
)
_WORD_SEPARATORS = str.maketrans({c: " " for c in ";&|()"})


def _has_parse_word(command: str) -> bool:
    # A word-level scan (split) is several times cheaper than a regex on
    # long inputs. Separators count on both sides (a harmless superset).
    words = command.translate(_WORD_SEPARATORS).split()
    if not _PARSE_KEYWORDS.isdisjoint(words):
        return True
    if ("ssh" in command or "watch" in command) and any(w.endswith(("/ssh", "/watch")) for w in words):
        return True
    return "=" in command and any(
        w[0] == "=" and len(w) > 1 and (w[1].isalnum() or w[1] == "_") for w in words
    )


def _needs_parse(command: str) -> bool:
    return _RE_PARSE_TRIGGER.search(command) is not None or _has_parse_word(command)


_RE_PLAIN_QUOTED = re.compile(r"(?<!\S)([\'\"])([A-Za-z0-9_./=:,@%+-]+)\1(?!\S)")


# TK-74 п.6(а): heads that read a heredoc body as data, not as a command line
# (an inline interpreter or cat). Only when every unit with a heredoc feeds
# one of them does a quoted body line's shlex failure drop the gate-error ask;
# any other head keeps today's ask, so the list grows only by the owner's word.
_DATA_SINK_HEADS = frozenset({
    "python3", "python", "pypy", "pypy3", "node", "deno", "bun", "ruby",
    "perl", "php", "lua", "luajit", "Rscript", "cat",
})
# A heredoc redirection as a whole token of a unit's canonical text (`<<`,
# `<<-`, with an optional fd prefix); a here-string `<<<` does not match.
_RE_HEREDOC_TOKEN = re.compile(r"\d*(<<|<<-)$")


def _heredoc_covers(chunk: str, parsed, which: str = "body", pos=None) -> bool:
    """True when the chunk is a piece of a heredoc body line; which selects
    the delimiter kind: "body" (any body), "quoted" (the shell never expands
    the text) or "unquoted" (the shell expands it, TK-74 п.6(а))."""
    if pos is not None and parsed.heredoc_offsets_complete:
        return any(
            body.body_start <= pos < body.body_end
            and (which == "body" or body.quoted == (which == "quoted"))
            for body in parsed.heredocs
        )
    lines = {
        "body": parsed.heredoc_body_lines,
        "quoted": parsed.heredoc_quoted_lines,
        "unquoted": parsed.heredoc_unquoted_lines,
    }[which]
    needle = chunk.strip().replace("\\", "")
    return any(needle in line for line in lines)


def _heredoc_data_only(parsed) -> bool:
    """TK-74 п.6(а): True when every unit with a heredoc redirection feeds the
    body to a known data-sink head and routes it nowhere else: no function
    declared in the command (a head may be redefined), no pipeline, no `>`
    or non-heredoc `<` token in such a unit (`cat 2>> x <<'E'`,
    `cat >(sh) <<'E'`, `cat <<'E' | xargs sh -c`), no wrapper path before
    the head (`./env cat`, `~/bin/nice python3`), and no unit without a
    command word or led by an operator token (`} > /dev/null`, `} &> log`).
    Otherwise the body may run or go to a command, so the caller keeps the
    gate-error ask."""
    # F21: any declaration can redefine any name (`nice() { read w; }`, a
    # wrapper's or a data sink's), so the whole command leaves the exemption.
    if parsed.function_names:
        return False
    if "|" in parsed.canonical:
        return False
    found = False
    for unit in parsed.units:
        try:
            tokens = shlex.split(unit.text)
        except ValueError:
            return False
        # F8: `>(...)` hands the text to a program whatever the head is.
        if any(">(" in t for t in tokens):
            return False
        head_at = _head_index(tokens)
        # F18/F22: no command word (`} > /dev/null`), or an operator token in
        # the head's place (`} &> log`, `} > >(wc)`): a redirect of a
        # compound command, not a data-sink unit.
        if head_at is None or any(c in tokens[head_at] for c in "<>&"):
            return False
        if not any(_RE_HEREDOC_TOKEN.fullmatch(t) for t in tokens):
            continue
        found = True
        if unit.dyn_head:
            return False
        head = tokens[head_at]
        # F7/F17: only a bare name of the list reads the body as data; a path
        # (`./cat`, `~/bin/cat`) or a wrapper reachable only by path
        # (`./env cat`) may be any program.
        if "/" in head or head not in _DATA_SINK_HEADS:
            return False
        if any("/" in t for t in tokens[:head_at]):
            return False
        # F2/F6/F8: `>` or a non-heredoc `<` token (`2>>`, `<<<`) sends the
        # text or its output elsewhere.
        if any(">" in t or ("<" in t and not _RE_HEREDOC_TOKEN.fullmatch(t)) for t in tokens):
            return False
    return found


def _run_chunk(
    chunk, exempt, decisions, parsed=None, broad=False, done=None, dropped=None, heredoc_memo=None,
    *, operation=(), source_pos=None, source_words=None, failures=None, exact_network=False,
    literal_pipes=False, sql_argv=None, literal_argv=None, parsed_argv=None,
    structured_shell_body=False, data_fragment=None,
):
    """Evaluate one chunk (a line-based chunk or a parser unit): returns a
    deny decision or None and appends an ask to decisions. A failure in the
    chunk never discards the rest (broad: any exception, for parser units).
    done records completed checks at a source occurrence. A parser unit at
    another occurrence needs its own evaluation, even if its text matches.
    heredoc_memo: one-cell memo of one command (TK-74 п.6(а)), so the
    heredoc data-sink predicate runs at most once per command and only after
    an irreversible ask; a call without it computes the predicate directly."""
    try:
        if (source_words is not None or exact_network or literal_pipes or sql_argv is not None
                or literal_argv is not None or parsed_argv is not None or structured_shell_body or data_fragment):
            dec = _evaluate_chunk(
                chunk, exempt, source_words=source_words, exact_network=exact_network, literal_pipes=literal_pipes,
                sql_argv=sql_argv, literal_argv=literal_argv, parsed_argv=parsed_argv,
                structured_shell_body=structured_shell_body, data_fragment=data_fragment,
            )
        else:
            dec = _evaluate_chunk(chunk, exempt)
        if done is not None:
            done.add((operation, chunk, exempt is None))
            # A unit that only differs by quotes around plain whole words
            # (`'TODO'` -> `TODO`) is judged by this same evaluation.
            if "'" in chunk or '"' in chunk:
                done.add((operation, _RE_PLAIN_QUOTED.sub(r"\2", chunk), exempt is None))
        if dec.decision == "deny":
            return dec
        if dec.decision == "ask":
            _record_ask(decisions, dec, *operation)
    except (Exception if broad else ValueError) as exc:
        if failures is not None:
            failures.append(operation)
        # Malformed syntax fallback
        for bad_pat in _MALFORMED_DENY_PATTERNS:
            if re.search(bad_pat, chunk):
                return SecurityDecision(
                    decision="deny",
                    reason="Malformed shell syntax contains prohibited security patterns",
                    category="T1_CREDENTIAL_ACCESS",
                )
        # REQ-04 (TK-70): a parser failure on an irreversible chunk
        # asks instead of falling through to the default allow; every
        # other chunk keeps the previous fallback. The ask joins the
        # normal ask list so a later chunk's deny still wins (the
        # engine's deny > ask > allow precedence).
        # TK-73: after a successful parse, a chunk that is not a piece of
        # a heredoc body line is a fragment of a multi-line quote; the
        # parser's units judge it, so no gate-error ask for it.
        if looks_irreversible(chunk):
            ask = _gate_error(exc)
            # TK-74 п.6(а): a quote-bearing line of a quoted heredoc body that
            # only feeds a data-sink head (python3 - <<'E', cat <<'E') is data,
            # not an irreversible command fragment; the ask drops like a
            # multi-line quote fragment's and returns if the structural
            # evaluation itself fails (the dropped list, R0). The predicate is
            # lazy and computed once per command (F14/F16): a canonical text
            # without `<<` (nested heredocs carry `:)` there) is not a heredoc
            # command, and a line that also lies in an unquoted body keeps the
            # ask (F13).
            data_only = False
            if parsed is not None:
                if heredoc_memo is None:
                    data_only = "<<" in parsed.canonical and _heredoc_data_only(parsed)
                else:
                    if "data" not in heredoc_memo:
                        heredoc_memo["data"] = "<<" in parsed.canonical and _heredoc_data_only(parsed)
                    data_only = heredoc_memo["data"]
            if (
                data_only
                and _heredoc_covers(chunk, parsed, which="quoted", pos=source_pos)
                and not _heredoc_covers(chunk, parsed, which="unquoted", pos=source_pos)
            ):
                if dropped is not None:
                    _record_ask(dropped, ask, *operation, public_reason="The gate could not finish checking the operation.")
                else:
                    _record_ask(decisions, ask, *operation, public_reason="The gate could not finish checking the operation.")
            elif parsed is None or _heredoc_covers(chunk, parsed, pos=source_pos):
                _record_ask(decisions, ask, *operation, public_reason="The gate could not finish checking the operation.")
            elif dropped is not None:
                _record_ask(dropped, ask, *operation, public_reason="The gate could not finish checking the operation.")
    return None


def _gate_error(exc):
    return SecurityDecision(
        "ask", f"actx security gate internal error on irreversible command: {exc}", "T6_GATE_ERROR",
    )


class _Seen:
    """Shared work budget of one top-level call."""

    chars = 0
    depth = 0
    limit_reported = False

    def __init__(self):
        self.spans = set()


_MAX_NESTED_CHARS = 12_000
_MAX_NESTED_DEPTH = 32
_NESTED_LIMIT_ASK = SecurityDecision(
    decision="ask",
    reason="actx security gate stopped checking an excessively nested command (nested structure too large)",
    category="T6_GATE_ERROR",
)


def _eval_nested(text, cwd, seen, decisions, rdyn=True, *, operation=(), offset=None, data_output=False):
    """Evaluate the nested occurrence without inheriting decisions from identical text."""
    if not text.strip():
        return None
    if offset is not None:
        span = (offset, offset + len(text), rdyn, data_output)
        if span in seen.spans:
            return None
        seen.spans.add(span)
    # Total size of the nested texts judged by one top-level call: a
    # pathological nesting has quadratically many distinct substrings.
    seen.chars += len(text)
    if seen.chars > _MAX_NESTED_CHARS or seen.depth >= _MAX_NESTED_DEPTH:
        if not seen.limit_reported:
            _record_ask(decisions, _NESTED_LIMIT_ASK, *operation)
            seen.limit_reported = True
        return None
    try:
        seen.depth += 1
        dec = evaluate_security(
            text, cwd, _nested=True, _seen=seen, _rdyn=rdyn, _offset=offset, _data_output=data_output,
        )
    except Exception:
        return None
    finally:
        seen.depth -= 1
    if dec.decision == "deny":
        return dec
    if dec.decision == "ask":
        _record_ask(decisions, dec, *operation)
    return None


def _c_operand_index(tokens, j):
    """The index of the shell's `-c` operand, or None."""
    k = j + 1
    while k < len(tokens) and tokens[k][:1] in "-+" and tokens[k] not in ("-", "+", "--"):
        if tokens[k] in ("-o", "+o", "-O", "+O"):
            k += 2
            continue
        if _RE_C_FLAGS.match(tokens[k]):
            return k + 1 if k + 1 < len(tokens) else None
        k += 1
    return None


def _head_index(tokens, words=None):
    """Index of the command a unit's words run after env assignments and
    wrapper commands, skipping each wrapper's options together with their
    values (`timeout -s KILL 5 sh`), or None."""
    i, n = 0, len(tokens)
    legacy_stop = None
    uv_dependencies = False
    if words is not None:
        stripped = _strip_actx_prefix(tokens)
        if stripped is not None:
            i = n - len(stripped)
    while i < n:
        t = tokens[i]
        base = os.path.basename(t)
        if _RE_ASSIGN_WORD.match(t if words is None else words[i].raw):
            i += 1
        elif words is None and _RE_REDIRECT_WORD.match(t):
            i += 1 if t.lstrip("0123456789").strip("<>&") else 2  # operator alone: target follows
        elif base in _WRAPPER_COMMANDS:
            if words is not None:
                i = _wrapper_operand_start(tokens, i, base)
                continue
            value_opts = _WRAPPER_VALUE_OPTIONS.get(base, ())
            duration = base == "timeout"  # its first positional operand
            i += 1
            while i < n:
                t = tokens[i]
                if t.startswith("-"):
                    i += 2 if t in value_opts else 1
                elif "=" in t or _RE_DURATION_WORD.match(t) or duration:
                    duration = False
                    i += 1
                else:
                    break
        else:
            if words is not None:
                prefix, legacy, positions = run_prefix_details(tokens[i:])
                uv_dependencies |= bool(positions)
                if prefix is not None:
                    if not legacy and legacy_stop is None:
                        legacy_stop = i
                    i += len(prefix[1])
                    continue
            break
    if legacy_stop is not None and not uv_dependencies:
        return legacy_stop
    return i if i < n else None


_NETWORK_HEADS = _NETWORK_CLIENTS | _DNS_TOOLS | {"ping", "traceroute"}
_SOURCE_REDIRECT_DENY = SecurityDecision(
    decision="deny",
    reason="Writing directly to source file via shell redirection/tee is prohibited. Use native file tools (write_to_file / replace_file_content).",
    category="T7_ACTION_SPACE",
)


def _heredoc_text(source, body):
    text = source[body.body_start:body.body_end]
    if body.strip_tabs:
        return "\n".join(line.lstrip("\t") for line in text.split("\n"))
    return text


def _connected_pipe(command, left, right):
    if right.sep_before not in _PIPE_SEPARATORS or not left.end:
        return False
    if command[left.end:right.pos].strip() not in _PIPE_SEPARATORS:
        return False
    return (
        all(_redirection_fd(redir)[0] not in (None, 1) for redir in left.redirections)
        and all(_redirection_fd(redir)[0] not in (None, 0) for redir in right.redirections)
    )


def _pipe_receiver(raw, effective):
    if effective and os.path.basename(effective[0]) in _SHELL_HEADS:
        head_at = next((i for i, word in enumerate(raw) if word == effective[0]), 0)
        if any(os.path.basename(word) in ("xargs", "parallel") for word in raw[:head_at]):
            if _c_operand_index(effective, 0) is not None:
                # With an existing -c operand, the incoming words are shell
                # arguments. The explicit shell body is checked separately.
                return []
    return effective


def _no_interpreter_pipe(command, chunks, parsed, triggered):
    """Exclude literal bars and logical OR from the legacy whole-line scan.

    Direct edges still go through _check_operation_links. Keep the broader
    scan for uncertain syntax and possible multi-stage interpreter input.
    """
    if parsed is None:
        if triggered or "||" not in command:
            return False
        flat = _flat_operations(command, chunks, None)
        return bool(flat) and all(sep not in _PIPE_SEPARATORS for _, _, sep in flat)
    if (parsed.nested or parsed.heredocs or not parsed.heredoc_offsets_complete
            or parsed.function_names or not parsed.units):
        return False
    for unit in parsed.units:
        if unit.dyn_head or unit.variant_of is not None:
            return False
        if unit.sep_before in _PIPE_SEPARATORS and (
            unit.redirections or _RE_PIPE_TO_SHELL.match("| " + unit.text)
            or _RE_PIPE_TO_SHELL.match("| " + command[unit.pos:unit.end])
        ):
            return False
    return True


def _check_operation_links(command, chunks, parsed, triggered, sources):
    """Check exact network argv, one operation's redirected stdin and direct pipe edges."""
    positions = set()
    if parsed is None:
        if triggered or "|" not in command or ">" in command:
            return None, positions
        flat = _flat_operations(command, chunks, None)
        if flat is None:
            return None, positions
        previous = []
        for start, end, separator in flat:
            raw = _fast_tokenize(command[start:end])
            argv = _unwrap_tokens(raw)
            if separator in _PIPE_SEPARATORS:
                deny = _check_interpreter_pipe(previous, _pipe_receiver(raw, argv))
                if deny:
                    return deny, positions
                if argv and os.path.basename(argv[0]) == "tee":
                    continue
            previous = argv
        return None, positions

    if not parsed.heredocs and "|" not in command and not any(head in parsed.canonical for head in _NETWORK_HEADS):
        return None, positions
    heredocs = {body.redirect_pos: body for body in parsed.heredocs}
    previous_unit, previous_argv = None, []
    for unit in parsed.units:
        if unit.variant_of is not None:
            continue
        argv = [word.value for word in unit.words]
        head_index = _head_index(argv, unit.words)
        if head_index is None or unit.dyn_head:
            effective = []
        else:
            effective = argv[head_index:]
        if previous_unit is not None and _connected_pipe(command, previous_unit, unit):
            deny = _check_interpreter_pipe(previous_argv, _pipe_receiver(argv, effective))
            if deny:
                return deny, positions
            if not effective or os.path.basename(effective[0]) != "tee":
                previous_argv = effective
        else:
            previous_argv = effective
        previous_unit = unit
        if effective and heredocs and unit.redirections:
            body = _stdin_binding(unit.redirections, heredocs)
            if body is not None:
                deny = _check_python_heredoc(effective, _heredoc_text(command, body))
                if deny:
                    return deny, positions
        if not effective or os.path.basename(effective[0]) not in _NETWORK_HEADS:
            continue
        raw = command[unit.pos:unit.end]
        deny = _check_exfiltration(
            raw, argv, words=unit.words, head_index=head_index,
            literal_substitutions=(
                unit.pos in sources and effective[0] == "curl" and _plain_invocation(argv, head_index)
                and not unit.redirections and not any(w.expands for w in unit.words)
                and all(u.variant_of is None for u in parsed.units)
            ),
        )
        if deny:
            return deny, positions
        positions.add(unit.pos)
        body = _stdin_binding(unit.redirections, heredocs)
        if body is not None:
            deny = _check_curl_config_heredoc(
                effective, command[body.body_start:body.body_end], body.quoted,
            )
            if deny:
                return deny, positions
    return None, positions


def _shell_word(word, any_word=False):
    """A shell, or a word that starts with one (`sh -c ...`); with any_word,
    a word holding one anywhere (`env -S "/usr/bin/env bash -c ..."`)."""
    parts = word.split()
    if not any_word:
        parts = parts[:1]
    return any(os.path.basename(p) in _SHELL_HEADS for p in parts)


_WATCH_OPTIONS = frozenset({"-b", "-c", "-d", "-e", "-g", "-p", "-r", "-t", "-x",
                            "--beep", "--color", "--differences", "--errexit", "--chgexit",
                            "--precise", "--no-rerun", "--no-title", "--exec"})
_WATCH_VALUE_OPTIONS = frozenset({"-n", "--interval"})
_SSH_OPTIONS = frozenset({"-4", "-6", "-A", "-a", "-C", "-K", "-k", "-n", "-q", "-T", "-t", "-tt", "-v", "-vv", "-vvv", "-X", "-x", "-Y", "-y"})
_SSH_VALUE_OPTIONS = frozenset({"-B", "-b", "-c", "-E", "-e", "-F", "-I", "-i", "-J", "-l", "-m", "-O", "-o", "-p", "-S"})


def _runner_body_index(argv, head):
    """First command operand for runners with a known command-string grammar."""
    if head not in ("ssh", "watch"):
        return None
    options, values = (_SSH_OPTIONS, _SSH_VALUE_OPTIONS) if head == "ssh" else (_WATCH_OPTIONS, _WATCH_VALUE_OPTIONS)
    i = 1
    direct = False
    while i < len(argv) and argv[i].startswith("-"):
        word = argv[i]
        if word == "--":
            i += 1
            break
        if head == "watch" and word in ("-x", "--exec"):
            direct = True
        if word in options:
            i += 1
        elif word in values:
            i += 2
        elif word[:2] in values or word.partition("=")[0] in values:
            i += 1
        else:
            return None
    if head == "ssh":
        i += 1  # destination
    return (i, direct) if i < len(argv) else None


def _direct_shell_body_index(unit):
    if not unit.words or unit.dyn_head or ("sh" not in unit.text and "busybox" not in unit.text):
        return None
    tokens = [word.value for word in unit.words]
    index = _head_index(tokens, unit.words)
    if index is None or os.path.basename(tokens[index]) not in _SHELL_HEADS:
        return None
    if tokens[index] == "busybox":
        if tokens[index + 1:index + 2] not in (["sh"], ["ash"], ["hush"]):
            return None
        index += 1
    return _c_operand_index(tokens, index)


def _word_shell_bodies(unit):
    """Pairs of shell text and its source word, if one word owns the text."""
    if "sh" not in unit.text and "busybox" not in unit.text and "watch" not in unit.text:
        return ()
    argv = [word.value for word in unit.words]
    head_index = _head_index(argv, unit.words)
    if head_index is None:
        return ()
    head = os.path.basename(argv[head_index])
    operand = _direct_shell_body_index(unit)
    if operand is not None:
        return ((argv[operand], unit.words[operand]),)
    runner = _runner_body_index(argv[head_index:], head)
    if runner is not None:
        start, direct = runner
        index = head_index + start
        if direct:
            return ((shlex.join(argv[index:]), unit.words[index]),)
        if index + 1 == len(argv):
            return ((argv[index], unit.words[index]),)
        return ((" ".join(argv[index:]), unit.words[index]),)
    return ()


def _shell_bodies(unit):
    """Words of a unit that a shell runs as a command line (INV-10), only
    where the unit's command really executes them: a word with a newline-like
    character when the head is a shell, eval/source/., a command runner or an
    argv executor (xargs, find, sudo, ...); and, for a shell that the unit
    itself starts (directly or through such an executor), the operand of its
    `-c` option, whatever quotes it holds (the canonical unit text re-quotes
    it in a form the line-based checks mis-tokenise). Other arguments of the
    shell (script names, script arguments) are data."""
    positional = _word_shell_bodies(unit) if unit.words else ()
    if positional:
        return positional
    if not unit.multiline:
        return ()
    try:
        tokens = [word.value for word in unit.words] if unit.words else shlex.split(unit.text)
    except ValueError:
        return tuple((value, None) for value in unit.multiline)
    try:
        rest = _unwrap_tokens(tokens)
    except Exception:
        rest = []
    heads = set()
    plain = list(tokens)
    while plain and _RE_ASSIGN_WORD.match(plain[0]):
        plain.pop(0)
    if plain:
        heads.add(os.path.basename(plain[0]))
    if rest:
        heads.add(os.path.basename(rest[0]))
    head_at = _head_index(tokens, unit.words or None)
    if head_at is not None:
        heads.add(os.path.basename(tokens[head_at]))
    direct = bool(heads & _SHELL_HEADS)
    via = bool(heads & _ARGV_EXECUTORS)
    # A shell word among the unit's own words (a quoted value counts only as
    # the value of env's -S) and a head the option skipping did not resolve
    # (an unknown wrapper, a redirection, `env -S "sh -c ..."`): which operand
    # the shell runs is unknown, so every newline-like value counts as a body
    # (stricter).
    ambiguous = any(
        _shell_word(
            t[2:] if t.startswith("-S") else t,
            t.startswith("-S") or bool(k and tokens[k - 1] in ("-S", "--split-string")),
        )
        for k, t in enumerate(tokens)
        if t not in unit.multiline or t.startswith("-S") or (k and tokens[k - 1] in ("-S", "--split-string"))
    )
    if not (direct or via or ambiguous or heads & (_COMMAND_RUNNERS | _STRING_EXECUTORS)):
        return ()
    bodies = [v for v in unit.multiline if _RE_NEWLINE_LIKE.search(v)]
    starts = []
    for k in {head_at, tokens.index(rest[0]) if rest and rest[0] in tokens else None}:
        if k is not None and os.path.basename(tokens[k]) in _SHELL_HEADS:
            starts.append(k)
    if via:
        starts += [k for k, t in enumerate(tokens) if os.path.basename(t) in _SHELL_HEADS]
    for k in starts:
        index = _c_operand_index(tokens, k)
        if index is not None and tokens[index] in unit.multiline and tokens[index] not in bodies:
            bodies.append(tokens[index])
    return tuple((body, None) for body in bodies)


def _rdyn_check(unit, nested, rdyn=True):
    """INV-09: inside a nested evaluation a command word known only at run
    time (substitution or variable) asks. rdyn is False for the alternative
    reading of an arithmetic expansion (`$(( $a + 1 ))` read as `( $a + 1 )`):
    a hedge, not a command the shell runs."""
    return _RDYN_ASK if nested and rdyn and unit.dyn_head else None


_RE_LITERAL_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9_.+/-]+)\Z")
_RE_ASSIGNMENT_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_RE_SIMPLE_HEAD_PARAMETER = re.compile(r'"?\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))"?\Z')


def _direct_sequence(source, left, right):
    return (
        not left.redirections and left.sep_before in (None, ";", "\n")
        and source[left.end:right.pos].strip(" \t") in (";", "\n")
    )


def _resolved_command_word(source, left, right):
    if not right.dyn_head or len(left.words) != 1 or not right.words or not _direct_sequence(source, left, right):
        return None
    assigned = left.words[0]
    if assigned.expands or not _RE_ASSIGNMENT_PREFIX.match(assigned.raw):
        return None
    assignment = _RE_LITERAL_ASSIGNMENT.fullmatch(assigned.value)
    word = right.words[0]
    parameter = _RE_SIMPLE_HEAD_PARAMETER.fullmatch(word.raw)
    if assignment is None or parameter is None or assignment[1] not in parameter.groups():
        return None
    return shlex.quote(assignment[2]) + source[word.end:right.end]


def _shell_input(unit, heredocs, source):
    if not unit.words or not unit.redirections or unit.dyn_head:
        return None
    argv = [word.value for word in unit.words]
    at = _head_index(argv, unit.words)
    if at is None:
        return None
    head = os.path.basename(argv[at])
    direct = head in _SHELL_HEADS
    shell_at = at
    if not direct:
        # Unknown launcher with an explicit shell operand. Proven ordinary
        # data heads do not get interpreted as launchers.
        if head in _DATA_SINK_HEADS | {"echo", "printf", "grep", "rg", "sort", "wc", "tee"}:
            return None
        shell_at = next((
            i for i in range(at + 1, len(argv))
            if not unit.words[i].expands and os.path.basename(argv[i]) in _SHELL_HEADS
        ), None)
        if shell_at is None:
            return None
    if _shell_stdin_status(argv[shell_at:]) is not True:
        return None
    inputs = dict(heredocs)
    if not direct:  # known direct here-strings already have a parser Nested record
        inputs.update(
            (redir.pos, redir.target) for redir in unit.redirections
            if _redirection_fd(redir)[1] == "<<<"
        )
    body = _stdin_binding(unit.redirections, inputs)
    if body is None:
        return None
    if hasattr(body, "body_start"):
        return _heredoc_text(source, body), body.body_start, not body.strip_tabs
    return body.value, body.pos, False


def _shell_input_from_local_write(left, right, source, heredocs):
    """Follow a literal cat heredoc copied to its next shell file operand."""
    if (len(left.words) != 1 or left.words[0].raw != "cat" or len(left.redirections) != 2
            or left.sep_before not in (None, ";", "\n")):
        return None
    if len(right.words) != 2 or right.redirections:
        return None
    head, script = right.words
    if head.raw not in _SHELL_HEADS - {"busybox"} or script.expands or script.glob or script.value.startswith("-"):
        return None
    if not _RE_BARE_WORD.fullmatch(script.value):
        return None
    body = _stdin_binding(left.redirections, heredocs)
    if body is None or not body.quoted:
        return None
    between = source[left.end:right.pos].strip(" \t")
    if between != ";":
        delimiter_end = source.find("\n", body.body_end)
        if (source[left.end:body.body_start].strip(" \t") != "\n"
                or delimiter_end == -1 or delimiter_end >= right.pos
                or source[delimiter_end + 1:right.pos].strip(" \t")):
            return None
    output = next((redir for redir in left.redirections if redir.operator in (">", "1>")), None)
    if output is None or output.target.expands or output.target.value != script.value:
        return None
    return _heredoc_text(source, body), body.body_start, not body.strip_tabs


def _evaluate_parsed(
    parsed, cwd, exempt, nested, decisions, done, seen, rdyn,
    *, targets=None, failures=None, network_positions=(), source="", offset=None, source_words=None,
    literal_pipes=False, sql_operations=None, literal_argv=None, shell_body_positions=(), message_substitutions=(),
):
    """R1-R3 of evaluate_security: parser units (with dialect variants),
    nested texts and shell bodies. Returns a deny decision or None; asks
    are appended to decisions."""
    if not literal_pipes and "|" in parsed.canonical and _RE_PIPE_TO_SHELL.search(parsed.canonical):
        try:
            t3 = _check_obfuscation_and_eval(parsed.canonical, [])
        except Exception:
            t3 = None
        if t3:
            if t3.decision == "deny":
                return t3
            _record_ask(decisions, t3)
    # TK-63: a unit gets the exemption only when it is the sole command.
    unit_exempt = exempt if len(parsed.units) == 1 and not parsed.nested else None
    items = [(u.pos, 0, u) for u in parsed.units] + [(nd.pos, 1, nd) for nd in parsed.nested]
    items.sort(key=lambda it: (it[0], it[1]))
    heredocs = {body.redirect_pos: body for body in parsed.heredocs}
    previous = None
    for _pos, kind, item in items:
        if kind == 1:
            prefix = {"subst": 2, "procsubst": 2, "backtick": 1, "arith_alt": 2}.get(item.kind)
            child_offset = None
            if offset is not None and prefix is not None:
                start = item.pos + prefix
                if source[start:start + len(item.text)] == item.text:
                    child_offset = offset + start
            dec = _eval_nested(
                item.text, cwd, seen, decisions, item.kind != "arith_alt",
                operation=(("character", item.pos + 1), ("nested command", 1)),
                offset=child_offset, data_output=item.pos in message_substitutions,
            )
            if dec:
                return dec
            continue
        operation = (("character", item.pos + 1),)
        if item.variant_of is None and any(
            _redirection_fd(redir)[1] in (">!", ">>!", ">>|")
            and _is_disallowed_source_target(redir.target.value)
            for redir in item.redirections
        ):
            return _SOURCE_REDIRECT_DENY
        if item.variant_of is not None:
            operation += (("dialect reading", item.variant_of + 1),)
        elif not parsed.function_names and previous is not None:
            resolved = _resolved_command_word(source, previous, item)
            if resolved is not None:
                dec = _eval_nested(resolved, cwd, seen, decisions, operation=operation + (("resolved command word", 1),))
                if dec:
                    return dec
        ask = _rdyn_check(item, nested, rdyn)
        if ask:
            _record_ask(decisions, ask, *operation)
        text = item.text.strip()
        argv = _parsed_operation_argv(item)
        grammar = targets.get(item.pos, unit_exempt) if targets else unit_exempt
        if text and (argv is not None or (operation, text, grammar is None) not in done):
            dec = _run_chunk(
                text, grammar, decisions, broad=True, operation=operation, failures=failures,
                source_words=source_words.get(item.pos) if source_words else None,
                exact_network=item.variant_of is None and item.pos in network_positions,
                literal_pipes=literal_pipes,
                sql_argv=sql_operations.get(item.pos) if sql_operations and item.variant_of is None else None,
                literal_argv=literal_argv, parsed_argv=argv,
                structured_shell_body=item.variant_of is None and item.pos in shell_body_positions,
            )
            if dec:
                return dec
        for index, (body, word) in enumerate(_shell_bodies(item), 1):
            body_operation = operation
            child_offset = None
            if word is not None:
                body_operation += (("argument character", word.pos + 1),)
                if offset is not None and word.raw[0] in "'\"" and word.raw[1:-1] == body:
                    child_offset = offset + word.pos + 1
            dec = _eval_nested(
                body, cwd, seen, decisions,
                operation=body_operation + (("shell body", index),), offset=child_offset,
            )
            if dec:
                return dec
        if item.variant_of is None:
            binding = _shell_input(item, heredocs, source)
            if binding is None and previous is not None and not parsed.function_names and heredocs:
                binding = _shell_input_from_local_write(previous, item, source, heredocs)
            if binding is not None:
                body, position, exact = binding
                dec = _eval_nested(
                    body, cwd, seen, decisions, operation=operation + (("standard input character", position + 1),),
                    offset=offset + position if exact and offset is not None else None,
                )
                if dec:
                    return dec
            previous = item
    return None


def _evaluate_unparsed(command, cwd, nested, decisions, seen, *, offset=None):
    """INV-02: the parser gave up; the line-based path already ran, and the
    bodies a plain scan finds in substitutions go to the whole gate. At the
    top level an unbalanced substitution asks."""
    bodies = extract_substitutions(command, with_offsets=True)
    if bodies is None:
        if not nested and any(m in command for m in ("$(", "`", "<(", ">(")):
            _record_ask(decisions, _UNPARSED_ASK)
        return None
    for position, body, exact in bodies:
        child_offset = offset + position if exact and offset is not None else None
        dec = _eval_nested(
            body, cwd, seen, decisions, operation=(("character", position + 1), ("nested command", 1)),
            offset=child_offset,
        )
        if dec:
            return dec
    return None


def _line_locations(command, chunks, parsed):
    """Align legacy results to source occurrences when their spans prove the mapping."""
    units = [] if parsed is None else [u for u in parsed.units if u.variant_of is None]
    def matches(chunk, unit):
        if not chunk.pos <= unit.pos < chunk.end:
            return False
        if _RE_PLAIN_QUOTED.sub(r"\2", chunk.text.strip()) == _RE_PLAIN_QUOTED.sub(r"\2", unit.text):
            return True
        if not unit.dyn_head and not unit.redirections:
            try:
                return shlex.split(chunk.text) == [word.value for word in unit.words]
            except ValueError:
                return False
        return False

    if len(units) == len(chunks) and all(matches(chunk, unit) for chunk, unit in zip(chunks, units)):
        return [(("character", unit.pos + 1), unit.pos, unit.pos) for unit in units]
    unit_ends = {unit.pos: unit.end for unit in units}
    possible_prefixes = {unit.pos: unit for unit in units if unit.words and not unit.redirections}
    uncertain_spans = Counter((chunk.pos, chunk.end) for chunk in chunks if not chunk.exact)
    locations = []
    for index, chunk in enumerate(chunks, 1):
        if chunk.exact:
            raw = command[chunk.pos:chunk.end]
            start = chunk.pos + len(raw) - len(raw.lstrip())
            end = chunk.pos + len(raw.rstrip())
            exact_unit = start if unit_ends.get(start) == end else None
            locations.append((("character", start + 1), chunk.pos, exact_unit))
        else:
            # The legacy re-tokenizer can join an operator to a neighboring
            # quoted word. The single chunk still starts with this parsed
            # operation if their literal argv agree up to that operator.
            # Use the coordinate for deduplication only, not as exact argv.
            if uncertain_spans[chunk.pos, chunk.end] == 1:
                raw = command[chunk.pos:chunk.end]
                start = chunk.pos + len(raw) - len(raw.lstrip())
                unit = possible_prefixes.get(start)
                if unit is not None and unit.end < chunk.end and not unit.dyn_head:
                    delimiter = command[unit.end:chunk.end].lstrip(" \t")[:1]
                    if delimiter in (";", "&", "|"):
                        argv = [word.value for word in unit.words]
                        try:
                            prefix = shlex.split(chunk.text)[:len(argv)]
                        except ValueError:
                            prefix = None
                        if prefix == argv:
                            locations.append((("character", start + 1), start, None))
                            continue
            locations.append((("operation", index), chunk.pos, None))
    return locations


def _parsed_sql_operations(parsed):
    heads = ("psql", "sqlite3", "duckdb", "pg_restore")
    if parsed is None or not any(head in parsed.canonical for head in heads):
        return {}
    return {
        unit.pos: tuple(word.value for word in unit.words)
        for unit in parsed.units
        if unit.variant_of is None and not unit.dyn_head and not unit.redirections
        and any(head in unit.text for head in heads)
        and all(not word.expands for word in unit.words)
    }


def _parsed_operation_argv(unit):
    if not unit.words or unit.dyn_head:
        return None
    # Keep redirection operands visible to the policy checks, after the
    # arguments of the command. Leading redirects must not hide the head.
    if unit.redirections and unit.redirections[0].pos == unit.pos:
        return tuple(word.value for word in unit.words) + tuple(
            token for redir in unit.redirections for token in (redir.operator, redir.target.value)
        )
    if not unit.redirections and unit.multiline and ("python" in unit.text or "pypy" in unit.text):
        argv = tuple(word.value for word in unit.words)
        index = _head_index(argv, unit.words)
        if (index is not None and _RE_PYTHON_PROGRAM.fullmatch(os.path.basename(argv[index]))
                and all(not word.expands for word in unit.words)):
            return argv
    return None


_RE_PYTHON_PROGRAM = re.compile(r"(?:python|pypy)(?:\d+(?:\.\d+)?)?\Z")


def _inline_python_fragments(parsed):
    if parsed.function_names:
        return
    for unit in parsed.units:
        if not unit.words or not unit.multiline or unit.dyn_head or unit.variant_of is not None:
            continue
        argv = [word.value for word in unit.words]
        i = _head_index(argv, unit.words)
        if i != 0 or not _RE_PYTHON_PROGRAM.fullmatch(unit.words[0].raw):
            continue
        mode, index, _ = _python_input(argv[i + 1:])
        if mode == "inline":
            word = unit.words[i + 1 + index]
            if word.quoted and not word.expands and _RE_NEWLINE_LIKE.search(word.raw):
                yield (word.pos + 1, word.end - 1)


def _literal_cat_input(parsed):
    if (len(parsed.units) != 1 or len(parsed.heredocs) != 1 or parsed.nested
            or parsed.function_names or not parsed.heredoc_offsets_complete):
        return None
    unit = parsed.units[0]
    if len(unit.words) != 1 or unit.words[0].raw != "cat" or len(unit.redirections) != 1:
        return None
    body = parsed.heredocs[0]
    return body if body.quoted and _redirection_fd(unit.redirections[0])[0] == 0 else None


def _message_substitutions(parsed):
    """Find cat output used wholly as a Git commit message argument."""
    if parsed.function_names or not parsed.heredocs:
        return {}
    nested = {item.pos: item for item in parsed.nested if item.kind == "subst"}
    out = {}
    for unit in parsed.units:
        if unit.variant_of is not None or len(unit.words) != 4 or unit.redirections:
            continue
        head, verb, flag, message = unit.words
        if (head.raw != "git" or verb.raw != "commit" or flag.raw not in ("-m", "--message")
                or not message.raw.startswith('"$(') or not message.raw.endswith(')"')):
            continue
        item = nested.get(message.pos + 1)
        if item is None or item.text != message.raw[3:-2]:
            continue
        child = parse_command(item.text)
        body = _literal_cat_input(child) if child is not None else None
        if body is not None:
            start = item.pos + 2
            out[item.pos] = (start + body.body_start, start + body.body_end)
    return out


_LITERAL_CONFIRMATION_HEADS = frozenset({
    "gh", "git", "cargo", "npm", "npx", "pnpm", "yarn", "bun", "uv", "pip", "pip3",
    "flutter", "dart", "pod", "xcodebuild", "simctl", "swiftformat", "docker",
    "terraform", "kubectl", "wrangler", "flyctl", "fly", "netlify", "supabase", "sqlite3", "xcrun",
})
_RE_LITERAL_CONFIRMATION_HEAD = re.compile(r"python(?:\d+(?:\.\d+)?)?|(?:\./)?gradlew")
_RE_POLICY_QUOTED_WORD = re.compile(r'''(?:--[A-Za-z0-9-]+=)?(?:'[^']*'|"(?:[^"\\]|\\[$`"\\])*")\Z''')


def _literal_confirmation_argv(command, parsed):
    """Prove the entire input is one literal command for confirmation policy."""
    start = len(command) - len(command.lstrip(" \t"))
    end = len(command.rstrip(" \t"))
    raw = command[start:end]
    head = re.split(r"[ \t]", raw, maxsplit=1)[0]
    if head not in _LITERAL_CONFIRMATION_HEADS and not _RE_LITERAL_CONFIRMATION_HEAD.fullmatch(head):
        return None
    if parsed is None:
        words = re.split(r"[ \t]+", raw)
        if (all(_RE_BARE_WORD.fullmatch(word) and not word.startswith("=") for word in words)
                and (head != "xcrun" or words[1:2] == ["simctl"])):
            return tuple(words)
        return None
    if len(parsed.units) != 1 or parsed.nested or parsed.function_names or parsed.heredocs:
        return None
    unit = parsed.units[0]
    if unit.pos != start or unit.end != end or unit.redirections or unit.dyn_head:
        return None
    if any(
        word.expands or word.glob or _RE_NEWLINE_LIKE.search(word.raw)
        or word.raw.startswith("=")
        or not (_RE_POLICY_QUOTED_WORD.fullmatch(word.raw) if word.quoted else _RE_BARE_WORD.fullmatch(word.raw))
        for word in unit.words
    ):
        return None
    if head == "xcrun" and (len(unit.words) < 2 or unit.words[1].raw != "simctl"):
        return None
    if any(command[a.end:b.pos].strip(" \t") for a, b in zip(unit.words, unit.words[1:])):
        return None
    return tuple(word.value for word in unit.words)


def evaluate_security(
    command: str, cwd: str | None = None, *, _nested: bool = False, _seen=None, _rdyn: bool = True,
    _offset=None, _data_output=False,
) -> SecurityDecision:
    """Evaluate a shell command string against the security gatekeeper policies.

    Returns SecurityDecision(decision="allow"|"deny"|"ask", reason=..., category=...).
    Fail-open on internal parser errors to guarantee uninterrupted developer workflow.
    _nested: a recursive call from inside the gate (`sh -c` body); it keeps
    the conservative target checks. The remaining private parameters carry
    the nested work budget, dialect reading and original source offset.
    """
    if not command or not isinstance(command, str):
        return _DECISION_ALLOW

    # Length guard
    if len(command) > 4096:
        return SecurityDecision(
            decision="deny",
            reason="Command length exceeds security gate maximum limit (4096 chars)",
            category="T4_DESTRUCTIVE_MUTATION",
        )

    raw_command = command

    # Shell IFS separator obfuscation normalization
    if "IFS" in command:
        command = re.sub(r"\$\{?IFS\}?", " ", command)

    try:
        # Fast exit for simple long echo/printf commands without triggers (<0.01ms)
        if len(command) > 200 and not any(c in command for c in (";", "&", "|", "<", ">", "$", "`", "\n", "\r", "@", "/", "\"", "'", "\\")):
            first_word = command.split(None, 1)[0] if command.strip() else ""
            if first_word in ("echo", "printf", "true", "false", "pwd", "whoami"):
                return _DECISION_ALLOW

        # TK-63: words for the exemptions, or None (today's verdict) for a
        # nested evaluation or a command outside the closed grammar.
        exempt = None if _nested else _closed_grammar_words(raw_command)

        # Fast global check for fork bombs
        if ":" in command and "{" in command and _RE_FORK_BOMB.search(command):
            return SecurityDecision(
                decision="deny",
                reason="Fork bomb execution pattern detected",
                category="T4_DESTRUCTIVE_MUTATION",
            )

        decisions = []
        # Scoped check for AI co-authorship metadata in git commit commands
        cmd_lower = command.lower()
        if "co-authored-by" in cmd_lower and "git" in cmd_lower and "commit" in cmd_lower:
            return SecurityDecision(
                decision="deny",
                reason="AI co-authorship metadata (Co-Authored-By) in commits is prohibited by policy.",
                category="T7_ACTION_SPACE",
            )

        # Fast global check for shell redirection into source files
        if ">" in command:
            redir_targets = _extract_unquoted_redirection_targets(command)
            for target in redir_targets:
                if _is_disallowed_source_target(target):
                    return _SOURCE_REDIRECT_DENY

        # Split compound commands respecting quotes and newlines
        chunks = _line_chunks(command)
        if len(chunks) > 100:
            return SecurityDecision(
                decision="deny",
                reason="Command exceeds maximum chunk complexity (100 operations)",
                category="T4_DESTRUCTIVE_MUTATION",
            )

        chunks = [chunk for chunk in chunks if chunk.text.strip()]
        if exempt is not None and len(chunks) != 1:
            exempt = None

        # TK-73: one structural parse (the trigger is a cost optimisation
        # only); None after a trigger means the parser gave up (INV-02).
        triggered = _needs_parse(command)
        try:
            parsed = parse_command(command) if triggered else None
        except Exception:
            parsed = None
        literal_argv = (
            _literal_confirmation_argv(command, parsed)
            if not _nested and command == raw_command and (parsed is not None or not triggered)
            else None
        )

        literal_pipes = "|" in command and _no_interpreter_pipe(command, chunks, parsed, triggered)
        if not literal_pipes and "|" in command and _RE_PIPE_TO_SHELL.search(command):
            t3 = _check_obfuscation_and_eval(command, [])
            if t3 and t3.decision == "deny":
                return t3
            if t3 and t3.decision == "ask":
                _record_ask(decisions, t3)

        failures = []
        network_deny = None
        network_positions = set()
        locations = _line_locations(command, chunks, parsed)
        by_chunk, by_position, source_words = {}, {}, {}
        if not _nested and raw_command == command:
            try:
                by_chunk, by_position, source_words = _compound_grammars(command, chunks, parsed, triggered, locations)
            except Exception:
                failures.append(())
        try:
            network_deny, network_positions = _check_operation_links(command, chunks, parsed, triggered, source_words)
        except Exception:
            failures.append(())
            by_chunk, by_position, source_words = {}, {}, {}
        sql_operations = _parsed_sql_operations(parsed)
        shell_body_positions = set()
        message_substitutions = {}
        data_ranges = []
        if parsed is not None:
            shell_body_positions = {
                unit.pos for unit in parsed.units
                if unit.variant_of is None and _direct_shell_body_index(unit) is not None
            }
            message_substitutions = _message_substitutions(parsed)
            if "python" in command or "pypy" in command:
                data_ranges = [(start, end, "python") for start, end in _inline_python_fragments(parsed)]
            data_ranges.extend((start, end, "message") for start, end in message_substitutions.values())
            if _data_output:
                body = _literal_cat_input(parsed)
                if body is not None:
                    data_ranges.append((body.body_start, body.body_end, "message"))
        done = set()
        dropped = []
        # TK-74 п.6(а): one cell per command for the heredoc data-sink
        # predicate, filled on the first irreversible ask (F14).
        heredoc_memo = {}
        seen = _Seen() if _seen is None else _seen
        deferred_line_checks = []
        for index, (chunk, (location, source_pos, exact_unit)) in enumerate(zip(chunks, locations, strict=True)):
            operation = (location,)
            data_fragment = next((role for start, end, role in data_ranges if start <= chunk.pos < chunk.end <= end), None)
            structured_shell_body = exact_unit in shell_body_positions
            if data_fragment or structured_shell_body:
                deferred_line_checks.append(index)
            dec = _run_chunk(
                chunk.text.strip(), by_chunk.get(index, exempt), decisions, parsed, broad=True, done=done, dropped=dropped,
                heredoc_memo=heredoc_memo, operation=operation, source_pos=source_pos,
                source_words=source_words.get(exact_unit if parsed is not None else chunk.pos),
                failures=failures if index in by_chunk else None,
                exact_network=exact_unit in network_positions, literal_pipes=literal_pipes,
                sql_argv=sql_operations.get(exact_unit),
                literal_argv=literal_argv if len(chunks) == 1 else None,
                structured_shell_body=structured_shell_body, data_fragment=data_fragment,
            )
            if dec:
                return dec
        # An error while adding the parser's evaluations must not drop the
        # line-based verdict (it stands as the pre-TK-73 gate gave it).
        dec = None
        offset = (_offset if _nested else 0) if command == raw_command else None
        try:
            if parsed is not None:
                dec = _evaluate_parsed(
                    parsed, cwd, exempt, _nested, decisions, done, seen, _rdyn,
                    targets=by_position, failures=failures, network_positions=network_positions, source_words=source_words,
                    source=command, offset=offset, literal_pipes=literal_pipes,
                    sql_operations=sql_operations, literal_argv=literal_argv,
                    shell_body_positions=shell_body_positions,
                    message_substitutions=message_substitutions,
                )
            elif triggered:
                dec = _evaluate_unparsed(command, cwd, _nested, decisions, seen, offset=offset)
        except Exception:
            # The T6 asks R0 dropped for multi-line quote fragments relied on
            # this parse: keep them.
            failures.append(())
            dec = None
        if dec:
            return dec
        if network_deny:
            return network_deny

        if failures:
            decisions.extend(dropped)
            if by_position or deferred_line_checks:
                # Structural proof was provisional. Recheck affected chunks
                # without the occurrence-specific exemptions.
                for index in sorted(set(by_chunk).union(deferred_line_checks)):
                    location, _, _ = locations[index]
                    dec = _run_chunk(
                        chunks[index].text.strip(), exempt, decisions, broad=True, operation=(location,),
                    )
                    if dec:
                        return dec

        return _confirmed_asks(decisions) or _DECISION_ALLOW

    except Exception as exc:
        # REQ-04 (TK-70): the same ask for the whole-command failure path;
        # every other command keeps the fail-open allow.
        if looks_irreversible(command):
            return SecurityDecision(
                decision="ask",
                reason=f"actx security gate internal error on irreversible command: {exc}",
                category="T6_GATE_ERROR",
            )
        return _DECISION_ALLOW
