import fcntl
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import time

from actx_lib import cli_families, hang_policy, redaction, tracking, user_filter

_STREAM_LIMIT = 10 * 1024 * 1024

_TEE_DIR = "~/.local/share/actx/tee"
_TEE_NAME = re.compile(r"(\d{20})_[0-9a-f]{8}_[a-z0-9_]+\.log\Z")
_LEGACY_TEE_NAME = re.compile(r"\d+_[0-9a-f]{8}\.log\Z")

# actx-internal refusal (streaming/interactive command).
NEVER_WRAP_EXIT_CODE = 125
# actx-internal timeout (subprocess.TimeoutExpired).
TIMEOUT_EXIT_CODE = 124

# Grace between SIGTERM and SIGKILL to a timed-out command's group.
_KILL_GRACE_S = 2
# Signals actx forwards to the command's process group while it runs.
_FORWARDED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class _SpawnState:
    """Per-process spawn record read by cli's error boundary: started is
    set right before the first spawn, result holds the first command's
    CompletedProcess (a filter's helper spawns never replace it)."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.started = False
        self.result = None
        self.measuring = False
        self.pending = None
        self.diagnostics = []
        self.stderr_machine = False


_STATE = _SpawnState()


def _signal_group(proc, signum):
    try:
        os.killpg(proc.pid, signum)
    except OSError:
        pass


def _install_forwarding(proc):
    """Forward SIGINT/SIGTERM/SIGHUP to the command's group while actx
    waits; returns the previous handlers (empty off the main thread)."""

    def forward(signum, frame):
        _signal_group(proc, signum)

    previous = {}
    for signum in _FORWARDED_SIGNALS:
        try:
            previous[signum] = signal.signal(signum, forward)
        except (ValueError, OSError):
            break
    return previous


def _restore_handlers(previous):
    for signum, handler in previous.items():
        if handler is not None:
            signal.signal(signum, handler)


def _kill_group(proc):
    """Timeout: SIGTERM the whole group, then SIGKILL after a grace."""
    _signal_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=_KILL_GRACE_S)
    except subprocess.TimeoutExpired:
        pass
    _signal_group(proc, signal.SIGKILL)
    proc.wait()
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


def _spawn(cmd, timeout, text):
    """The single exec seam: run cmd in its own session, capture both
    streams, stdin from /dev/null.

    text=True decodes UTF-8 with errors="replace" (an undecodable byte
    becomes U+FFFD, never an exception); text=False keeps bytes. On timeout
    the whole process group is killed and TimeoutExpired is raised. Death
    by signal N is reported as 128+N, like a shell. A forwarded signal the
    command handles leaves its own exit code.
    """
    kwargs = {"encoding": "utf-8", "errors": "replace"} if text else {}
    _STATE.started = True
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True, **kwargs,
    )
    previous = _install_forwarding(proc)
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            raise subprocess.TimeoutExpired(cmd, timeout)
    finally:
        _restore_handlers(previous)
    code = proc.returncode
    if code < 0:
        code = 128 - code
    result = subprocess.CompletedProcess(cmd, code, stdout, stderr)
    if _STATE.result is None:
        _STATE.result = result
    return result


def _timeout_seconds(config, timeout_class):
    """Configured seconds for "default"/"generous"; defaults on bad values."""
    defaults = {"default": 600, "generous": 1800}
    value = (config.get("timeouts") or {}).get(
        "%s_s" % timeout_class, defaults[timeout_class]
    )
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return defaults[timeout_class]
    if seconds <= 0:
        return defaults[timeout_class]
    return seconds



def _synthetic_result(cmd, code, message):
    # actx_synthetic marks refusal/timeout results (TK-47): their stderr is
    # actx's own text, not command output, so it never feeds hint matching.
    # The message ends in a newline like print() output: the result is
    # written verbatim (print_raw, end="").
    result = subprocess.CompletedProcess(
        args=cmd, returncode=code, stdout="", stderr=message + "\n"
    )
    result.actx_synthetic = True
    return result



def _timed_out_message(cmd, seconds):
    return "[actx] command timed out after %gs — сузьте команду или выполните вручную: %s" % (
        seconds, _join_cmd(cmd),
    )


def _text_bytes(text):
    return len(_as_bytes(text))


def _as_bytes(stream):
    if isinstance(stream, str):
        return stream.encode("utf-8", "surrogateescape")
    return stream or b""


def _as_text(stream):
    if isinstance(stream, (bytes, bytearray)):
        return stream.decode("utf-8", "surrogateescape")
    return stream or ""


def is_binary(text):
    """Detect undecodable bytes kept by surrogateescape, or embedded NULs."""
    return bool(text and re.search(r"[\x00\udc80-\udcff]", text))


def _secret_bearing_result(result):
    """Keep privacy checks inside each stream's own boundaries."""
    try:
        return any(redaction.secret_bearing(_as_text(stream))
                   for stream in (result.stdout, result.stderr))
    except Exception:
        return True


def _record_delivery(cmd, result, strategy, emitted, passthrough=0, safe=None):
    if getattr(result, "actx_synthetic", False) or getattr(result, "actx_unobserved", False):
        return
    if not tracking.is_enabled():
        return
    if _STATE.measuring and _STATE.pending is not None:
        return
    before = getattr(result, "actx_raw_size", None)
    if before is None:
        before = _text_bytes(result.stdout) + _text_bytes(result.stderr)
    sensitive = safe.sensitive if safe is not None else getattr(result, "actx_sensitive", None)
    if sensitive is None:
        sensitive = _secret_bearing_result(result)
    store_text = not sensitive
    pending = (cmd, before, result.returncode, strategy, passthrough, store_text)
    if _STATE.measuring:
        _STATE.pending = pending
    else:
        _save_delivery(pending, emitted)


def _save_delivery(pending, emitted):
    cmd, before, code, strategy, passthrough, store_text = pending
    _after_print(
        tracking.record, cmd, cmd[0], before, emitted, code,
        passthrough=passthrough, strategy=strategy, store_text=store_text,
    )


def finish_delivery(emitted):
    """Record one completed CLI observation after both streams flush."""
    if _STATE.pending is None and _STATE.result is not None:
        _after_print(
            _record_delivery, _STATE.result.args, _STATE.result, "fallback", emitted,
        )
    if _STATE.pending is not None:
        _save_delivery(_STATE.pending, emitted)


def record_raw(cmd, result, strategy, passthrough=0):
    """Tracking after printing; never raises (see _after_print)."""
    emitted = _text_bytes(result.stdout) + _text_bytes(result.stderr)
    _after_print(_record_delivery, cmd, result, strategy, emitted, passthrough)


def record_compacted(cmd, result, out_text, strategy, newline=True, extra_bytes=0):
    """Tracking after printing; never raises (see _after_print)."""
    emitted = _text_bytes(out_text) + extra_bytes
    if newline and out_text and not out_text.endswith("\n"):
        emitted += 1
    _after_print(_record_delivery, cmd, result, strategy, emitted)


def _tee_min_bytes(config):
    tee = config.get("tee", {})
    try:
        return int(tee.get("min_bytes", 0))
    except (TypeError, ValueError):
        return 0


def _join_cmd(cmd):
    return " ".join(cmd)


def _load_config():
    """Fresh config for paths that receive no config from their caller."""
    try:
        from actx_lib import config

        return config.load()
    except Exception:
        return {}


_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_REPEAT_COUNT = re.compile(r"  \[×(?:[2-9]|[1-9][0-9]+)\]\Z")
_REPEAT_LITERAL = "  [actx literal]"


def _strip_ansi(text):
    if not text:
        return text
    return _ANSI_RE.sub("", text)


def _quote_repeat_literal(line):
    if line.endswith(("]", "]\r")):
        body = line.removesuffix("\r")
        if body.endswith(_REPEAT_LITERAL) or _REPEAT_COUNT.search(body):
            return body + _REPEAT_LITERAL + line[len(body):]
    return line


def _collapse_lines(text):
    """Encode repeated log lines. A literal suffix quotes the one before it.

    Only the final reserved suffix is interpreted. A repeat duplicates the
    preceding body and any CR; the literal suffix is removed once, without
    interpreting the revealed text. The last LF is kept independently.
    """
    if not text:
        return text
    lines = text.split("\n")
    had_trailing_newline = lines[-1] == ""
    if had_trailing_newline:
        lines = lines[:-1]
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        j = i + 1
        while j < len(lines) and lines[j] == line:
            j += 1
        count = j - i
        i = j
        # Saving bytes requires the marker to cost less than the removed
        # lines, including their LF separators. CR is part of each line.
        if count > 1 and line not in ("", "\r"):
            marker = "  [×%d]" % count
            if _text_bytes(marker) < (count - 1) * (_text_bytes(line) + 1):
                body = line.removesuffix("\r")
                out.append(body + marker + line[len(body):])
                continue
        out.extend([_quote_repeat_literal(line)] * count)
    return "\n".join(out) + ("\n" if had_trailing_newline else "")


def _lossless_transform(text):
    return _collapse_lines(_strip_ansi(text))


def _truncate_limits(config):
    truncate = config.get("truncate", {})
    return truncate.get("max_lines", 500), truncate.get("max_line_chars", 300)


def _is_json(text):
    try:
        json.loads(text, parse_int=str, parse_float=str)
    except (ValueError, RecursionError):
        return False
    return True


def _machine_shape(text):
    """Recognize either a JSON document or a complete sequence of JSON lines."""
    first = text.lstrip()[:1]
    if not first or first not in '{["-0123456789tfn':
        return None
    if _is_json(text):
        return ("json", 1)
    if "\n" not in text:
        return None
    count = 0
    for line in io.StringIO(text):
        if not line.strip():
            continue
        if not _is_json(line):
            return None
        count += 1
    return ("ndjson", count) if count > 1 else None


_FORMAT_OPTIONS = frozenset({
    "--format", "--output", "-o", "--output-format", "--reporter", "--log-format",
})
_MACHINE_FORMATS = frozenset({
    "json", "json-pretty", "json-with-metadata", "json-lines", "jsonl", "ndjson",
    "jsonpath", "yaml", "yml", "xml", "junit", "junit-xml", "csv", "tsv", "sarif",
    "go-template", "go-template-file", "custom-columns", "custom-columns-file",
})


def _presentation_argv(cmd):
    while prefix := cli_families.run_prefix_split(cmd):
        cmd, _ = prefix
    return cmd


def _machine_flags(cmd):
    cmd = _presentation_argv(cmd)
    head = cli_families.head_key(cmd[0]) if cmd else ""
    stdout = stderr = False
    args = iter(cmd[1:])
    for arg in args:
        if arg == "--":
            break
        option, _, value = arg.partition("=")
        if option.startswith("-o") and len(option) > 2:
            option, value = "-o", arg[2:]
        if option in _FORMAT_OPTIONS:
            fmt = value or next(args, "")
            stdout |= fmt.split("=", 1)[0] in _MACHINE_FORMATS
        elif option.startswith("--output.") and option.endswith(".path"):
            if option.split(".")[1] in _MACHINE_FORMATS:
                destination = value or next(args, "")
                stdout |= destination == "stdout"
                stderr |= destination == "stderr"
        elif option in ("--json", "-json", "--ndjson", "--parseable", "--porcelain",
                        "--zero", "--null", "-print0"):
            stdout |= value.lower() not in ("false", "0")
        elif (head, option) in (("npm", "-j"), ("simctl", "-j"), ("git", "-z"),
                                ("tree", "-J"), ("tree", "-X")):
            stdout = True
    return stdout, stderr


def machine_requested(cmd):
    """Output routing only; it provides no command admission."""
    return any(_machine_flags(cmd))


class _SafeOutput:
    def __init__(self, stdout, stderr, machine, failed, withheld, sensitive):
        self.stdout = stdout
        self.stderr = stderr
        self.machine = machine
        self.failed = failed
        self.withheld = withheld
        self.sensitive = sensitive


def _mask_listing_basenames(text):
    """Apply a grouped listing's basename masking to intact find paths."""
    masked = []
    for line in text.split("\n"):
        directory, slash, name = line.rpartition("/")
        masked.append(directory + slash + redaction.redact_text(name, strict=True))
    return "\n".join(masked)


def _mask_bytes(data, *, sql_args=None, path_listing=False, shape=None):
    """Mask one stream in its reversible UTF-8 view, before any formatting."""
    from actx_lib.filters import data_filter

    text = _as_text(data)
    if not text:
        return text
    masked = (data_filter.mask_sql_columns(text, sql_args) if sql_args is not None
              else redaction.redact_text(text, strict=True))
    if path_listing:
        masked = _mask_listing_basenames(masked)
    if shape and text != masked and _machine_shape(masked) != shape:
        raise ValueError("masking changed the stream format")
    return masked


def _prepare_output(result, *, path_listing=False):
    """Prepare both streams once for display and recovery."""
    from actx_lib.filters import data_filter

    raw = (_as_text(result.stdout), _as_text(result.stderr))
    shapes = tuple(_machine_shape(text) for text in raw)
    requested = _machine_flags(result.args)
    sql = data_filter.is_sql(result.args)
    machine = (bool(shapes[0] or requested[0] or sql), bool(shapes[1] or requested[1]))
    masked, withheld = [], []
    failed = False
    for index, text in enumerate(raw):
        try:
            candidate = _mask_bytes(
                text, sql_args=(result.args if index == 0 else ()) if sql else None,
                path_listing=index == 0 and path_listing and not machine[0], shape=shapes[index],
            )
        except Exception:
            failed = True
            if machine[index] or sql:
                candidate = ""
                withheld.append(index)
            else:
                candidate = redaction.withhold_text(text)
        masked.append(candidate)
    return _SafeOutput(*masked, machine, failed, withheld, failed or tuple(masked) != raw)


_redact_result = _prepare_output


def _tee_order(entry):
    match = _TEE_NAME.fullmatch(entry.name)
    return int(match[1]) if match else entry.stat().st_mtime_ns


def _own_tee(entry):
    return (
        (_TEE_NAME.fullmatch(entry.name) or _LEGACY_TEE_NAME.fullmatch(entry.name))
        and entry.is_file(follow_symlinks=False)
    )


def _write_tee(cmd, stdout, stderr, exit_code, tee_dir, *, prepared=False):
    if not prepared:
        result = subprocess.CompletedProcess(cmd, exit_code, stdout, stderr)
        safe = _redact_result(result)
        if safe.failed:
            return None
        stdout, stderr = safe.stdout, safe.stderr
    if max(_text_bytes(stdout), _text_bytes(stderr)) > _STREAM_LIMIT:
        return None

    tee_dir = os.path.abspath(os.path.expanduser(tee_dir))
    default_dir = os.path.abspath(os.path.expanduser(_TEE_DIR))
    try:
        os.makedirs(tee_dir, mode=0o700)
        created = True
    except FileExistsError:
        created = False
    dir_fd = os.open(tee_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if created or tee_dir == default_dir:
            os.fchmod(dir_fd, 0o700)
        if os.fstat(dir_fd).st_mode & 0o022:
            raise PermissionError("tee directory is writable by other users")
        return _publish_tee(cmd, stdout, stderr, exit_code, tee_dir, dir_fd)
    finally:
        os.close(dir_fd)


def _publish_tee(cmd, stdout, stderr, exit_code, tee_dir, dir_fd):
    command_hash = hashlib.sha1(_as_bytes(_join_cmd(cmd))).hexdigest()
    record = {"command": command_hash, "stdout": stdout, "stderr": stderr,
              "exit_code": exit_code}
    data = json.dumps(record).encode("ascii")
    nonce = os.urandom(8).hex()
    staging = ".pending-" + nonce
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            if handle.write(data) != len(data):
                raise OSError("incomplete tee write")
            handle.flush()
            staged = os.fstat(handle.fileno())
            if staged.st_size != len(data):
                raise OSError("incomplete tee file")

        # A directory lock serializes commit and retention across processes.
        # hard linking publishes complete contents without overwriting any file.
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        with os.scandir(dir_fd) as entries:
            logs = sorted((_tee_order(entry), entry.name) for entry in entries if _own_tee(entry))
        timestamp = max(time.time_ns(), logs[-1][0] + 1 if logs else 0)
        filename = "%020d_%s_%s.log" % (timestamp, command_hash[:8], nonce)
        path = os.path.join(tee_dir, filename)
        os.link(staging, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd,
                follow_symlinks=False)
        try:
            published = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(published)
            finally:
                os.close(published)
            if (info.st_ino, info.st_dev, info.st_size) != (
                staged.st_ino, staged.st_dev, len(data)
            ):
                raise OSError("published tee does not match its completed copy")
            for _, name in logs[:max(0, len(logs) - 99)]:
                os.unlink(name, dir_fd=dir_fd)
        except Exception:
            current = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
            if (current.st_ino, current.st_dev) == (staged.st_ino, staged.st_dev):
                os.unlink(filename, dir_fd=dir_fd)
            raise
    finally:
        os.unlink(staging, dir_fd=dir_fd)
    return path


_HINT_AUTH = "[actx] hint: auth error — запустите login вручную (интерактивно; actx не исполняет его)"
_HINT_RATE = "[actx] hint: rate limit — повторите с паузой"

# TK-47 long-session heuristics: case-insensitive stderr substrings, only
# contextual forms — bare "401"/"429" stay out (false positives on failing
# test output; PRD.md plan 2026-09-07 A2). Patterns are lowered once here
# because the matcher lowercases stderr first: an all-caps stderr form
# ("HTTP 401 UNAUTHORIZED") must match too.
_HINT_PATTERNS = tuple(
    (tuple(pattern.lower() for pattern in patterns), hint)
    for patterns, hint in (
        (
            (
                "not logged in", "login required", "authentication required",
                "re-authenticate", "unauthorized", "HTTP 401",
                "401 Unauthorized", "status 401",
            ),
            _HINT_AUTH,
        ),
        (
            (
                "rate limit", "rate_limit", "too many requests",
                "quota exceeded", "HTTP 429", "429 Too Many",
            ),
            _HINT_RATE,
        ),
    )
)


def _session_hints(result):
    """Advisory hints for auth/rate-limit stderr on a failing exit code.

    Pure function: [] on exit 0, one hint per class at most; bytes stderr
    (run_passthrough path) decodes lossily.
    """
    if result.returncode == 0:
        return []
    if getattr(result, "actx_synthetic", False):
        return []
    try:
        stderr = result.stderr
        if isinstance(stderr, (bytes, bytearray)):
            stderr = bytes(stderr).decode("utf-8", "replace")
        stderr = (stderr or "").lower()
        return [
            hint
            for patterns, hint in _HINT_PATTERNS
            if any(p in stderr for p in patterns)
        ]
    except Exception:
        return []


def _after_print(step, *args, **kwargs):
    """An accounting or advisory failure must not repeat child output."""
    try:
        return step(*args, **kwargs)
    except Exception:
        return None


def _exec_failure(cmd, exc):
    """Shell-style (exit code, message) for an exec failure."""
    head = cmd[0] if cmd else ""
    if isinstance(exc, FileNotFoundError):
        return 127, "%s: command not found" % head
    if isinstance(exc, PermissionError):
        return 126, "%s: Permission denied" % head
    return 126, "%s: %s" % (head, exc.strerror or exc)


def _capture(cmd, config, *, recovery=False):
    try:
        timeout_class = hang_policy.classify(cmd)
    except Exception:
        timeout_class = "default"
    if timeout_class == "never_wrap":
        return _synthetic_result(
            cmd, NEVER_WRAP_EXIT_CODE,
            "[actx] streaming/interactive command refused — выполнить вручную: %s"
            % _join_cmd(cmd),
        )
    try:
        timeout = _timeout_seconds(config, timeout_class)
    except Exception:
        if not recovery:
            raise
        timeout = 600
    try:
        return _spawn(cmd, timeout=timeout, text=False)
    except subprocess.TimeoutExpired:
        return _synthetic_result(cmd, TIMEOUT_EXIT_CODE, _timed_out_message(cmd, timeout))
    except OSError as exc:
        code, message = _exec_failure(cmd, exc)
        return _synthetic_result(cmd, code, message)


def execute(cmd):
    """Capture bytes, then expose a reversible text view to existing parsers."""
    result = _capture(cmd, _load_config())
    if isinstance(result.stdout, bytes) or isinstance(result.stderr, bytes):
        result.actx_raw_size = _text_bytes(result.stdout) + _text_bytes(result.stderr)
        result.stdout = _as_text(result.stdout)
        result.stderr = _as_text(result.stderr)
    return result


def queue_diagnostic(text):
    if text:
        _STATE.diagnostics.append(text.rstrip("\n"))


def _append_diagnostics(stderr, diagnostics):
    return _newline(stderr) + "\n".join(diagnostics) + "\n" if diagnostics else stderr


def flush_diagnostics():
    if not _STATE.stderr_machine and _STATE.diagnostics:
        _write_stream(_append_diagnostics("", _STATE.diagnostics), sys.stderr)
    _STATE.diagnostics.clear()


def _newline(text):
    return text + "\n" if text and not text.endswith("\n") else text


def _write_stream(text, stream):
    if not text:
        return b""
    data = _as_bytes(text)
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        stream.write(text)
    else:
        flush = getattr(stream, "flush", None)
        if flush is not None:
            flush()
        if buffer.write(data) != len(data):
            raise OSError("short output stream write")
        buffer.flush()
    return data


def tee_decision(config, tee_policy, returncode):
    if tee_policy == "always":
        return True
    tee = config.get("tee", {})
    return bool(tee.get("enabled")) and (
        tee.get("mode") == "always" or
        (tee.get("mode", "failures") == "failures" and returncode != 0)
    )


def _tee_copy(cmd, result, safe, config):
    """Publish the same complete safe representation that can be sent inline."""
    try:
        path = _write_tee(
            cmd, safe.stdout, safe.stderr, result.returncode,
            config.get("tee", {}).get("dir", _TEE_DIR), prepared=True,
        )
    except Exception as exc:
        return None, "[actx] tee write failed: %s" % exc
    return path, "[full output: %s]" % path if path else None


def _should_tee(result, safe, config, forced, policy):
    if safe.failed or getattr(result, "actx_synthetic", False):
        return False
    return forced or (
        tee_decision(config, policy, result.returncode)
        and _text_bytes(result.stdout) + _text_bytes(result.stderr) >= _tee_min_bytes(config)
    )


def write_tee(cmd, result, config):
    safe = _redact_result(result)
    if (safe.failed or getattr(result, "actx_synthetic", False) or
        _text_bytes(result.stdout) + _text_bytes(result.stderr) < _tee_min_bytes(config)):
        return None
    path, notice = _tee_copy(cmd, result, safe, config)
    if notice and not safe.machine[1]:
        _write_stream(notice + "\n", sys.stderr)
    return path


def _publish(cmd, result, safe, *, stdout=None, stderr=None, config=None,
             forced=False, tee_policy="auto", diagnostics=(), hints=False,
             quote_diagnostics=False):
    stdout = safe.stdout if stdout is None else stdout
    stderr = safe.stderr if stderr is None else stderr
    notices = []
    if config is not None and _should_tee(result, safe, config, forced, tee_policy):
        _, notice = _tee_copy(cmd, result, safe, config)
        if notice:
            notices.append(notice)
    if safe.withheld:
        from actx_lib.filters import data_filter

        for index in safe.withheld:
            message = "[actx] masking failed; %s withheld" % ("stdout", "stderr")[index]
            if index == 0 and data_filter.is_sql(cmd):
                message += ". For read-only SQL, try one result at a time in CSV with headers."
            notices.append(message)
        # A surviving machine stream must stay intact. Only replace withheld data.
        if safe.machine[1]:
            if 1 in safe.withheld:
                stderr = _append_diagnostics("", notices)
            else:
                stdout = _append_diagnostics("", notices)
    if not safe.machine[1]:
        if hints:
            notices.extend(_after_print(_session_hints, result) or ())
        messages = [*_STATE.diagnostics, *diagnostics, *notices]
        if quote_diagnostics:
            messages = ["\n".join(map(_quote_repeat_literal, message.split("\n")))
                        for message in messages]
        stderr = _append_diagnostics(stderr, messages)
    _STATE.diagnostics.clear()
    _STATE.stderr_machine = safe.machine[1]
    result.actx_sensitive = safe.sensitive
    return (_write_stream(stdout, sys.stdout), _write_stream(stderr, sys.stderr))


def _record(cmd, result, strategy, written, passthrough=0, safe=None):
    _after_print(
        _record_delivery, cmd, result, strategy, sum(map(len, written)), passthrough, safe,
    )
    return result.returncode


def _write_masked_bytes(result):
    """The byte-passthrough and recovery writer, with strict format masking."""
    return _publish(result.args, result, _prepare_output(result))


def run_passthrough(cmd, config=None):
    result = _capture(cmd, _load_config() if config is None else config)
    stdout, stderr = _write_masked_bytes(result)
    if not _STATE.stderr_machine:
        hints = _after_print(_session_hints, result) or ()
        if hints:
            gap = "\n" if stderr and not stderr.endswith(b"\n") else ""
            stderr += _write_stream(gap + "\n".join(hints) + "\n", sys.stderr)
    return _record(cmd, result, "passthrough", (stdout, stderr), passthrough=1)


def run_content(cmd, config):
    """Preserve the command's own bytes, with secret values masked."""
    result = _capture(cmd, config)
    return _record(cmd, result, "content", _write_masked_bytes(result))


def run_machine(cmd, config):
    """An explicit machine representation wins before named summaries."""
    result = _capture(cmd, config)
    safe = _redact_result(result)
    written = _publish(cmd, result, safe, config=config)
    return _record(cmd, result, "machine", written, safe=safe)


def _would_cap(text, config):
    if not text:
        return False
    max_lines, max_chars = _truncate_limits(config)
    lines = _split_lines(text)
    return len(lines) > max_lines or any(len(line.removesuffix("\r")) > max_chars for line in lines)


def _lossless_stdout(cmd, stdout, machine):
    if not stdout or machine:
        return stdout
    argv = _presentation_argv(cmd)
    if argv and cli_families.head_key(argv[0]) in ("ls", "gls", "find", "tree"):
        # Both terminal escapes and log markers can be bytes in a real name.
        return stdout
    return _lossless_transform(stdout)


def _lossless_view(cmd, safe, config, *, cap, transform_stderr):
    if safe.failed:
        return safe.stdout, safe.stderr, False
    stdout = _lossless_stdout(cmd, safe.stdout, safe.machine[0])
    stderr = _lossless_transform(safe.stderr) if transform_stderr else safe.stderr
    # The tee may be evicted before the agent can read it. Keep unique lines
    # inline even after securing a complete copy.
    forced = cap and (
        (not safe.machine[0] and _would_cap(stdout, config)) or
        (transform_stderr and _would_cap(stderr, config))
    )
    return stdout, stderr, forced


def run_lossless(cmd, config, strategy="lossless", cap=True, stderr=True):
    """Strip presentation noise and collapse consecutive identical text lines."""
    result = _capture(cmd, config)
    safe = _redact_result(result)
    transform_stderr = (
        stderr and result.returncode == 0 and not (any(safe.machine) or safe.failed)
    )
    out, err, forced = _lossless_view(
        cmd, safe, config, cap=cap, transform_stderr=transform_stderr,
    )
    if not stderr:
        err = ""
    written = _publish(
        cmd, result, safe, stdout=out, stderr=err, config=config, forced=forced,
        hints=not any(safe.machine), quote_diagnostics=transform_stderr,
    )
    return _record(cmd, result, strategy, written, safe=safe)


def _user_view(cmd, text):
    rules = user_filter.load()
    return mask_text(user_filter.apply(rules, cmd[0], text)) if rules else text


def run(cmd, config):
    result = _capture(cmd, config)
    try:
        safe = _redact_result(result)
        if safe is None:
            return raw_fallback(result, strategy="generic")
        ok = result.returncode == 0
        transform_stderr = ok and not (any(safe.machine) or safe.failed)
        out, err, forced = _lossless_view(
            cmd, safe, config, cap=True, transform_stderr=transform_stderr,
        )
        if ok and out and not safe.failed and not machine_requested(cmd):
            user_out = _user_view(cmd, safe.stdout)
            if user_out != safe.stdout:
                out = _lossless_stdout(cmd, user_out, safe.machine[0])
                forced = forced or (not safe.machine[0] and _would_cap(out, config))
        diagnostics = []
        if not any(safe.machine) and not getattr(result, "actx_synthetic", False):
            if hang_policy.is_interactive_prompt(_as_text(result.stdout) + _as_text(result.stderr)):
                diagnostics.append(
                    "[actx] интерактивная команда — выполнить вручную: %s" % _join_cmd(cmd)
                )
        if not ok and not getattr(result, "actx_synthetic", False):
            diagnostics.append("[exit: %d]" % result.returncode)
    except Exception:
        return raw_fallback(result, strategy="generic")
    written = _publish(cmd, result, safe, stdout=out, stderr=err, config=config,
                      forced=forced, diagnostics=diagnostics, hints=True,
                      quote_diagnostics=transform_stderr)
    return _record(cmd, result, "generic", written, safe=safe)


def recover(cmd):
    """Emit a captured result once, or start an as-yet unexecuted command."""
    if _STATE.started:
        result = _STATE.result
        if result is None:
            return 1
        return _record(cmd, result, "fallback", _write_masked_bytes(result))
    result = _capture(cmd, _load_config(), recovery=True)
    return _record(cmd, result, "fallback", _write_masked_bytes(result))


def mask_text(text):
    """Mask rendered human text, using the line-withholding fallback."""
    try:
        return redaction.redact_text(text)
    except Exception:
        return redaction.withhold_text(text)


def print_raw(result):
    """Emit the same safe streams as the byte-preserving execution paths."""
    _write_masked_bytes(result)


def raw_fallback(result, strategy="fallback"):
    return _record(result.args, result, strategy, _write_masked_bytes(result))


def deliver_listing(cmd, result, shown, config, *, strategy, omitted=False,
                    internal_format=False):
    """Publish a listing. A proposed cut keeps the raw safe entries inline."""
    safe = _redact_result(result, path_listing=strategy == "find")
    machine = safe.machine[0] and not internal_format
    use_shown = shown is not None and not (omitted or safe.failed or machine)
    written = _publish(
        cmd, result, safe, stdout=mask_text(shown) if use_shown else None,
        config=config, forced=omitted, hints=True,
    )
    return _record(cmd, result, strategy, written, safe=safe)


def tee_listing(cmd, raw, shown, config):
    return deliver_listing(cmd, raw, shown, config, strategy="listing", omitted=True)


def print_lossless_stdout(cmd, result, config):
    safe = _redact_result(result)
    # Partial Git and source-file reads still carry literal content.
    forced = not (safe.failed or safe.machine[0]) and _would_cap(safe.stdout, config)
    _publish(cmd, result, safe, config=config, forced=forced)
    return safe.stdout


def compacted_result(cmd, result, config, compact_fn, tee_policy="auto",
                     strategy="compact", never_empty=True):
    """Use the filter only on ordinary text; always retain full diagnostics."""
    safe = _redact_result(result)
    out, err = safe.stdout, safe.stderr
    forced = False
    if not safe.failed and not getattr(result, "actx_synthetic", False):
        try:
            if not safe.machine[0] or not never_empty:
                parser_input = subprocess.CompletedProcess(
                    result.args, result.returncode, _strip_ansi(out), err,
                )
                compact = compact_fn(parser_input)
                if compact is not None and (compact.strip() or not never_empty):
                    out = _newline(mask_text(compact))
                elif never_empty:
                    forced = bool(out) and _would_cap(out, config)
            if out and not machine_requested(cmd):
                out = _user_view(cmd, out)
            if never_empty and not safe.machine[1] and result.returncode == 0:
                forced = forced or err.count("\n") + bool(err and not err.endswith("\n")) > 20
            if not never_empty and result.returncode == 0:
                err = ""
        except Exception:
            return raw_fallback(result, strategy=strategy)
    written = _publish(cmd, result, safe, stdout=out, stderr=err, config=config,
                      forced=forced, tee_policy=tee_policy, hints=True)
    return _record(cmd, result, strategy, written, safe=safe)


def stdout_compactor(parser):
    """Adapt a text parser to compacted_result's CompletedProcess input."""
    def compact(result):
        return parser(result.stdout) if result.stdout else None

    return compact


def run_errors(cmd):
    result = execute(cmd)
    safe = _redact_result(result)
    written = _publish(cmd, result, safe, stdout="", hints=True)
    return _record(cmd, result, "errors", written, safe=safe)


def _split_lines(text):
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return lines


def digest_text(text, n=10):
    lines = _split_lines(text)
    if len(lines) <= 2 * n:
        return text
    head = "\n".join(lines[:n])
    tail = "\n".join(lines[-n:])
    skipped = len(lines) - 2 * n
    return "%s\n... (%d lines skipped — сузьте команду)\n%s" % (head, skipped, tail)


def run_digest(cmd, n=10):
    result = execute(cmd)
    safe = _redact_result(result)
    out = _newline(digest_text(safe.stdout, n))
    err = safe.stderr if safe.machine[1] else _newline(safe.stderr)
    written = _publish(cmd, result, safe, stdout=out, stderr=err, hints=True)
    return _record(cmd, result, "digest", written, safe=safe)
