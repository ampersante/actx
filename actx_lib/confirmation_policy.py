"""Resolve gate confirmation requirements before rendering a client response."""

from collections import namedtuple
import os
import re
import shlex

from .security_gate.common import ConfirmationFacts

Resolution = namedtuple("Resolution", ("decision", "reasons", "alternatives"), defaults=((), ()))

_CLIENTS = frozenset({"codex", "pi", "antigravity"})
_REQUIREMENT_LINE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9][A-Za-z0-9_.+-]*"
    r"(?:[ \t]+--hash=sha256:[a-fA-F0-9]{64})+"
)


def _project_input(root, name):
    """Read a bounded, regular metadata file without following the final link."""
    import stat

    fd = os.open(os.path.join(root, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Not a regular file")
        data = handle.read(64_001)
    if len(data) > 64_000:
        raise ValueError("Project metadata exceeds inspection limit")
    return data


def _locked_requirements(cwd, name):
    """Inspect only the fixed project requirements input recognised by F7."""
    if name != "requirements.txt":
        return False
    try:
        text = _project_input(cwd, name).decode("ascii")
    except (OSError, ValueError):
        return False
    if any(line.lstrip().startswith("#") and line.rstrip().endswith("\\") for line in text.splitlines()):
        return False
    lines = text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines()
    entries = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    return bool(entries) and all(_REQUIREMENT_LINE.fullmatch(entry) for entry in entries)


def _supports_immutable(executable):
    """Recognise a direct modern Yarn distribution. A shim alone is ambiguous."""
    import json
    import stat

    try:
        target = os.path.realpath(executable, strict=True)
        root = os.path.dirname(os.path.dirname(target))
        if target != os.path.join(root, "bin", "yarn.js"):
            return False
        info = os.stat(target)
        if not stat.S_ISREG(info.st_mode) or not info.st_size or not os.access(target, os.X_OK):
            return False
        package = json.loads(_project_input(root, "package.json"))
        return (
            package["name"] == "@yarnpkg/cli-dist"
            and package["bin"]["yarn"] in ("bin/yarn.js", "./bin/yarn.js")
            and re.fullmatch(r"[234]\.\d+\.\d+", package["version"]) is not None
        )
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return False


def _frozen_project(facts, cwd):
    import shutil
    import stat

    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return False
    executable = shutil.which(facts.executable)
    if not executable or (facts.effect == "immutable" and not _supports_immutable(executable)):
        return False

    def is_regular(name):
        try:
            return stat.S_ISREG(os.lstat(os.path.join(cwd, name)).st_mode)
        except (OSError, ValueError):
            return False

    return all(any(is_regular(name) for name in names) for names in facts.project_files) and (
        not facts.requirements or _locked_requirements(cwd, facts.requirements)
    )


def _single_push_target(remote, cwd):
    """Git resolves URL rewrites and pushurl overrides locally. Never expose the addresses."""
    import shutil
    import subprocess

    if not remote or not isinstance(cwd, str) or not os.path.isabs(cwd):
        return False
    git = shutil.which("git", path=os.defpath)
    if not git:
        return False
    try:
        result = subprocess.run(
            [git, "remote", "get-url", "--push", "--all", remote], cwd=cwd,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=0.5,
        )
        return result.returncode == 0 and len(result.stdout.splitlines()) == 1 and bool(result.stdout.strip())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def _project_executable(argv, cwd):
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return False
    try:
        modules = os.path.join(os.path.realpath(cwd), "node_modules")
        target = os.path.realpath(os.path.join(cwd, argv[0]), strict=True)
        return os.path.commonpath((modules, target)) == modules and os.path.isfile(target) and os.access(target, os.X_OK)
    except (OSError, ValueError):
        return False


def _safe_alternative(argv, agent, cwd, reliable_ask):
    from .redaction import redact_text
    from .security_gate import evaluate_security

    try:
        command = shlex.join(argv)
        if redact_text(command, strict=True) != command:
            return False
        decision = evaluate_security(command, cwd=cwd)
        return _resolve(decision, agent, cwd, reliable_ask, alternatives=False).decision == "defer"
    except Exception:
        return False


def _reason(item, text=None):
    category = item.decision.category or "security gate"
    position = ", ".join(f"{kind} {index}" for kind, index in item.operation)
    where = f" at {position}" if position else ""
    if not text:
        text = item.public_reason if item.facts is not None else None
    return f"[{category}]{where} — {text or 'This operation requires confirmation.'}"


def _resolve(decision, agent, cwd, reliable_ask, *, alternatives):
    if decision.decision == "deny":
        return Resolution("deny", (f"[{decision.category}] — The security gate denied this operation.",))
    if decision.decision == "allow":
        return Resolution("defer")
    if decision.decision != "ask":
        return Resolution("deny", ("The security gate returned an unrecognized decision.",))
    if agent not in _CLIENTS:
        return Resolution("legacy")

    confirmations = getattr(decision, "confirmations", ())
    if not confirmations:
        return Resolution("deny", (f"[{decision.category}] — The gate could not verify this operation.",))

    mode = None
    reasons = []
    candidates = []
    blocked = False
    for item in confirmations:
        facts = item.facts
        if facts is not None and facts.family == "F20":
            if mode is None:
                from .config import github_collaboration_mode

                mode = github_collaboration_mode()
            if mode == "autonomous" and facts.effect == "add-only":
                continue
            if mode in ("disabled", "invalid"):
                blocked = True
                explanation = (
                    "GitHub collaboration is disabled by actx configuration." if mode == "disabled"
                    else "The actx GitHub collaboration setting could not be verified."
                )
                reasons.append(_reason(item, explanation))
                continue
        elif facts is not None:
            if facts.family == "F28" and not reliable_ask:
                if facts.effect == "single-branch" and _single_push_target(facts.remote, cwd):
                    continue
                if len(confirmations) == 1:
                    reasons.append(_reason(item, "Verify the repository, one push URL and the approved commits. "
                                           "A single branch needs an explicit source:refs/heads/branch, "
                                           "--no-follow-tags and --recurse-submodules=no."))
                    continue
            if facts.family == "F7" and facts.effect in ("frozen", "immutable") and agent != "antigravity":
                if _frozen_project(facts, cwd):
                    continue
                reasons.append(_reason(item, "The installed tool and locked project inputs could not be verified."))
                continue
            if facts.family in {"F12", "F13", "F14", "F15", "F18c", "F19"} and facts.effect == "bounded":
                continue
            if facts.family in {"F22", "F24"} and facts.effect in {"read", "inspect"}:
                continue

        if item.decision.category == "T6_GATE_ERROR" or (facts is not None and facts.family == "F25"):
            blocked = True
        reasons.append(_reason(item))
        if alternatives and facts is not None and facts.alternative and (
            facts.family != "F10" or _project_executable(facts.alternative, cwd)
        ):
            candidates.append(facts.alternative)

    if not reasons:
        return Resolution("defer")
    if reliable_ask and not blocked:
        return Resolution("ask", tuple(reasons))
    hints = tuple(
        argv for argv in dict.fromkeys(candidates) if _safe_alternative(argv, agent, cwd, reliable_ask)
    )
    if (
        agent == "pi" and len(confirmations) == 1 and not hints and not blocked
        and confirmations[0].facts is not None and reasons[0] == _reason(confirmations[0])
        and confirmations[0].public_reason == decision.reason
    ):
        return Resolution("legacy")
    return Resolution("deny", tuple(reasons), hints)


def resolve_confirmation(decision, *, agent, command, cwd=None, reliable_ask=False):
    """Resolve the requirements emitted for the original shell command."""
    if decision.decision == "ask" and (not isinstance(command, str) or not command):
        return Resolution("deny", ("The original shell operation could not be verified.",))
    return _resolve(decision, agent, cwd, reliable_ask, alternatives=True)
