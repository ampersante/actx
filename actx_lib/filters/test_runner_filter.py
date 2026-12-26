import re

from actx_lib import runner
from actx_lib.filters import compact_profiles

TOOLS = ("pytest", "cargo", "go", "jest", "vitest")

_HUMAN_REPORT = {
    "pytest": re.compile(
        r"^(?:=+ *)?(?:\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|"
        r"warnings?|deselected)(?:, )?)+ in \d+(?:\.\d+)?s(?: *=+)?\r?$",
        re.MULTILINE,
    ),
    "cargo": re.compile(
        r"^test result: (?:ok|FAILED)\. \d+ passed; \d+ failed;", re.MULTILINE
    ),
    "go": re.compile(r"^--- (?:PASS|FAIL): ", re.MULTILINE),
    "jest": re.compile(r"^Tests:[ \t]+\d+ (?:passed|failed|skipped|todo)\b", re.MULTILINE),
    "vitest": re.compile(r"^[ \t]*Tests[ \t]+\d+ (?:passed|failed|skipped|todo)\b", re.MULTILINE),
}
_JEST_TOTALS = re.compile(
    r"^Tests:[ \t]+((?:\d+ (?:failed|passed|skipped|todo), )+)(\d+) total[ \t]*$",
    re.MULTILINE,
)
_PYTEST_OPENING = re.compile(r"^={3,} test session starts ={3,}\r?$")
_PYTEST_SECTION = re.compile(
    r"^={3,} (?:FAILURES|ERRORS|warnings summary|short test summary info) ={3,}\r?$"
)
_PYTEST_COLLECTION = re.compile(r"^collected \d+ items?(?: / [^\r\n]+)?\r?$")
_PYTEST_PROGRESS = re.compile(
    r"^(?:\S[^\r\n]*?\.py[ \t]+)?(?P<statuses>[.sFxXEf]+)"
    r"[ \t]+\[ {0,2}(?:100|\d{1,2})%\]\r?$"
)
_PYTEST_PADDING = re.compile(r"^={4,}|={4,}(?=\r?$)")
_PYTEST_PASS_RUN = re.compile(r"\.{5,}")


def _compact_pytest_report(text):
    lines = text.split("\n")
    first = next((index for index, line in enumerate(lines) if line.strip()), None)
    if first is None:
        return None
    last = next(index for index in range(len(lines) - 1, -1, -1) if lines[index].strip())
    if not _HUMAN_REPORT["pytest"].fullmatch(lines[last]):
        return None

    expect_collection = _PYTEST_OPENING.fullmatch(lines[first]) is not None
    in_progress = _PYTEST_PROGRESS.fullmatch(lines[first]) is not None
    if expect_collection:
        lines[first] = _PYTEST_PADDING.sub("===", lines[first])
        first += 1
    elif not in_progress:
        first = last

    # Progress belongs to the preamble. Diagnostic sections can contain
    # arbitrary captured stdout that resembles progress.
    for index in range(first, last):
        line = lines[index]
        if _PYTEST_SECTION.fullmatch(line):
            lines[index] = _PYTEST_PADDING.sub("===", line)
            break
        if expect_collection and _PYTEST_COLLECTION.fullmatch(line):
            expect_collection = False
            in_progress = True
            continue
        if in_progress and line.strip():
            match = _PYTEST_PROGRESS.fullmatch(line)
            if match is None:
                in_progress = False
                continue
            start, end = match.span("statuses")
            statuses = _PYTEST_PASS_RUN.sub(
                lambda run: ".×%d" % len(run[0]), line[start:end]
            )
            lines[index] = line[:start] + statuses + line[end:]

    lines[last] = _PYTEST_PADDING.sub("===", lines[last])
    return "\n".join(lines)


def _counter(failed, passed):
    return "%d failed, %d passed" % (failed, passed)


def parse_pytest(text):
    # Migrated onto the declarative profile engine (TK-50); byte-identical
    # output is enforced by the golden dumps in tests/fixtures/golden/.
    return compact_profiles.parse_test(text, compact_profiles.PROFILES["pytest"])


def parse_cargo_test(text):
    return compact_profiles.parse_test(
        text, compact_profiles.PROFILES["cargo_test"]
    )


# go/jest/vitest stay hand-written: their keep-block machines have per-tool
# quirks (standalone FAIL lines, pending-file emission) the profile
# vocabulary would distort; see TK-50 report. Goldens still pin them.
def parse_go_test(text):
    out = []
    failed = 0
    passed = 0
    keep = False
    for line in text.split("\n"):
        if line.startswith("--- PASS:"):
            passed += 1
            keep = False
            continue
        if line.startswith("--- FAIL:"):
            failed += 1
            keep = True
            out.append(line)
            continue
        if keep and line.startswith(("    ", "\t")):
            out.append(line)
            continue
        if line.startswith("FAIL"):
            out.append(line)
            keep = False
            continue
        keep = False
    return {"failures": "\n".join(out).strip(), "failed": failed, "passed": passed}


def parse_jest(text):
    match = _JEST_TOTALS.search(text)
    counts = {}
    if match:
        items = re.findall(r"(\d+) (\w+), ", match[1])
        counts = {status: int(number) for number, status in items}
        if len(counts) != len(items) or sum(counts.values()) != int(match[2]):
            counts = {}
    out = []
    keep = False
    for line in text.split("\n"):
        if line.startswith("PASS "):
            keep = False
            continue
        if line.startswith("FAIL "):
            keep = True
            out.append(line)
            continue
        if line.startswith(("Test Suites:", "Tests:", "Snapshots:", "Time:")):
            keep = False
            continue
        if keep:
            out.append(line)
    return {
        "failures": "\n".join(out).strip(),
        "failed": counts.get("failed", 0) if counts else None,
        "passed": counts.get("passed", 0) if counts else None,
    }


def parse_vitest(text):
    match = re.search(r"Tests\s+(\d+) failed\s*\|\s*(\d+) passed", text)
    failed = int(match.group(1)) if match else 0
    passed = int(match.group(2)) if match else 0
    out = []
    current_file = None
    keep = False
    for line in text.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("✓"):
            current_file = None
            keep = False
            continue
        if stripped.startswith("❯"):
            current_file = stripped[1:].strip()
            keep = False
            continue
        if stripped.startswith("×"):
            if current_file is not None:
                out.append(current_file)
                current_file = None
            keep = True
            out.append(line)
            continue
        if keep and stripped.startswith("→"):
            out.append(line)
            continue
        if stripped.startswith("Test Files") or stripped.startswith("Tests"):
            keep = False
            continue
        keep = False
    return {"failures": "\n".join(out).strip(), "failed": failed, "passed": passed}


TOOL_PARSERS = {
    "pytest": parse_pytest,
    "cargo": parse_cargo_test,
    "go": parse_go_test,
    "jest": parse_jest,
    "vitest": parse_vitest,
}


def compact(text, tool):
    data = TOOL_PARSERS[tool](text)
    if not _HUMAN_REPORT[tool].search(text) or data["failed"] is None:
        return text
    if data["failed"] == data["passed"] == 0 and tool != "cargo":
        return text
    parts = []
    if data["failures"].strip():
        parts.append(data["failures"])
    parts.append(_counter(data["failed"], data["passed"]))
    return "\n".join(parts)


def detect(args):
    if not args:
        return None
    name = args[0].split("/")[-1]
    if name == "pytest":
        return "pytest"
    if name == "cargo" and len(args) >= 2 and args[1] == "test":
        return "cargo"
    if name == "go" and len(args) >= 2 and args[1] == "test":
        return "go"
    if name == "jest":
        return "jest"
    if name == "vitest":
        return "vitest"
    return None


def _run_tool(tool, cmd, config, failures_only=False):
    result = runner.execute(cmd)

    def compact_fn(result):
        if not result.stdout:
            return None
        if failures_only:
            return TOOL_PARSERS[tool](result.stdout)["failures"]
        if tool == "pytest":
            return _compact_pytest_report(result.stdout)
        # The report's original details and tool-proven totals are useful.
        # Only remove terminal decoration when the report is recognized.
        if _HUMAN_REPORT[tool].search(result.stdout):
            return result.stdout
        return None

    # --failures: an empty result is the mode's answer (green run -> silent),
    # the one exception to compacted_result's never-empty guard (TK-61).
    return runner.compacted_result(
        cmd, result, config, compact_fn, strategy="test",
        never_empty=not failures_only,
    )


def run_pytest(args, config):
    return _run_tool("pytest", ["pytest"] + args, config)


def run_cargo_test(args, config):
    return _run_tool("cargo", ["cargo"] + args, config)


def run_go_test(args, config):
    return _run_tool("go", ["go"] + args, config)


def run_jest(args, config):
    return _run_tool("jest", ["jest"] + args, config)


def run_vitest(args, config):
    return _run_tool("vitest", ["vitest"] + args, config)


def run_failures(args, config):
    tool = detect(args)
    if tool is None:
        return runner.run_passthrough(args)
    return _run_tool(tool, args, config, failures_only=True)
