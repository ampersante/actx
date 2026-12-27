import json
import os
import stat
import sys

DEFAULT_CONFIG = {
    "tee": {
        "enabled": True,
        "mode": "failures",
        "dir": "~/.local/share/actx/tee",
        "min_bytes": 0,
    },
    "truncate": {
        "max_lines": 500,
        "max_line_chars": 300,
    },
    # Hang-policy timeouts (seconds): default for the general class,
    # generous for known long builders (see actx_lib/hang_policy.py).
    "timeouts": {
        "default_s": 600,
        "generous_s": 1800,
    },
    "bypass_commands": [],
    # User-declared command heads (TK-39): `actx <head> args` behaves like
    # `actx run <head> args`; never extends the §7 rewriter whitelist.
    "custom_heads": [],
    # Branches a `git push` must not update without confirmation (TK-70,
    # REQ-02): the fixed {main, master} is always protected, this list adds
    # to it (union). Read by the security gate, never by the rewriter.
    "protected_branches": ["main", "master"],
    # Extra Hermes profiles that `actx init --agent hermes` configures
    # (profile-name strings). The default profile is always handled; the
    # default here adds none.
    "hermes_profiles": [],
    "ignore_dirs": [".git", "node_modules", "target"],
    "ignore_files": ["*.lock"],
    "tracking": {"enabled": True, "history_days": 90},
}


def _config_path():
    return os.path.expanduser("~/.config/actx/config.json")


# Keys whose default is an int but which accept any number (consumed by
# float()); every other int default is strict (slices, counts).
_NUMBER_KEYS = frozenset({"timeouts.default_s", "timeouts.generous_s"})

# Dotted keys already warned about in this process.
_WARNED = set()


def _copy(value):
    return json.loads(json.dumps(value))


def _type_ok(dotted, default, value):
    # bool is checked first: a bool is never a number and vice versa.
    if isinstance(default, bool) or isinstance(value, bool):
        return isinstance(default, bool) and isinstance(value, bool)
    if dotted in _NUMBER_KEYS:
        return isinstance(value, (int, float))
    return isinstance(value, type(default))


def _wrong_type(dotted):
    if dotted not in _WARNED:
        _WARNED.add(dotted)
        print(
            "[actx] config: '%s' has wrong type, using default" % dotted,
            file=sys.stderr,
        )


def _merge(defaults, loaded, prefix=""):
    """defaults overlaid with loaded, recursively; a value whose type
    differs from its default's falls back to the default with one warning
    per process. Keys absent from defaults pass through unchanged."""
    if not isinstance(loaded, dict):
        return _copy(defaults)
    merged = dict(loaded)
    for key, default in defaults.items():
        dotted = prefix + key
        if key not in loaded:
            merged[key] = _copy(default)
        elif isinstance(default, dict):
            if isinstance(loaded[key], dict):
                merged[key] = _merge(default, loaded[key], dotted + ".")
            else:
                _wrong_type(dotted)
                merged[key] = _copy(default)
        elif not _type_ok(dotted, default, loaded[key]):
            _wrong_type(dotted)
            merged[key] = _copy(default)
    return merged


def load():
    path = _config_path()
    if not os.path.exists(path):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            save(DEFAULT_CONFIG)
        except OSError:
            return json.loads(json.dumps(DEFAULT_CONFIG))
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError):
        return json.loads(json.dumps(DEFAULT_CONFIG))
    return _merge(DEFAULT_CONFIG, loaded)


_GITHUB_COLLABORATION_MODES = frozenset({"autonomous", "disabled", "ask"})


def _unique_config_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate config key")
        result[key] = value
    return result


def _ambiguous_collaboration_key(key):
    """Reserve alternate spellings and single typos, not the entire namespace."""
    if key == "github_collaboration":
        return False
    expected = "githubcollaboration"
    word = "".join(c for c in key.casefold() if c.isalnum())
    if word in (expected, expected + "mode"):
        return True
    if abs(len(word) - len(expected)) > 1:
        return False
    # At the first mismatch allow one insertion, deletion, replacement or swap.
    for index, (left, right) in enumerate(zip(word, expected)):
        if left != right:
            a, b = word[index:], expected[index:]
            return (a[1:] == b or a == b[1:] or a[1:] == b[1:]
                    or a[:2] == b[:2][::-1] and a[2:] == b[2:])
    return True


def github_collaboration_mode():
    """Read only the optional collaboration setting. Invalid is distinct from absent."""
    path = _config_path()
    try:
        with open(path, "r", encoding="utf-8", opener=_nonblocking_open) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return "invalid"
            loaded = json.load(handle, object_pairs_hook=_unique_config_keys)
    except FileNotFoundError:
        return "autonomous" if _config_absent(path) else "invalid"
    except (OSError, ValueError, RecursionError):
        return "invalid"
    if not isinstance(loaded, dict):
        return "invalid"
    # Leave unrelated extension keys alone. Never silently replace a
    # misspelled collaboration directive with the permissive default.
    if any(_ambiguous_collaboration_key(key) for key in loaded):
        return "invalid"
    mode = loaded.get("github_collaboration", "autonomous")
    if isinstance(mode, str) and mode in _GITHUB_COLLABORATION_MODES:
        return mode
    return "invalid"


def _nonblocking_open(path, flags):
    return os.open(path, flags | os.O_NONBLOCK)


def _config_absent(path):
    """The first missing component must really be absent, including symlink targets."""
    candidate = path
    while True:
        try:
            os.stat(candidate)
            return candidate != path
        except FileNotFoundError:
            if os.path.islink(candidate):
                return False
        except OSError:
            return False
        parent = os.path.dirname(candidate)
        if parent == candidate:
            return False
        candidate = parent


def save(config):
    path = _config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")
