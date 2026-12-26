"""TK-59 STEP-R3(e) helper: executed in a subprocess by hook_contract_check.py
with sys.path[0] (via PYTHONPATH) pointing at either the base-revision
actx_lib snapshot or the current checkout. Reads the gate corpus + fixed
HOME from argv[1], evaluates actx_lib.hook.process() for both hook schemas
over every corpus command, and writes a JSON array of [schema, command,
result] to stdout. Stdlib only. The parent check runs it as
`python3 tools/hook_contract_runner.py <fixture path>`.
Tests import only fixture_profile.
"""
import contextlib
import json
import os
import sys
import tempfile
from unittest import mock


@contextlib.contextmanager
def fixture_profile(logical_home):
    """Keep shell semantics fixed while isolating all actual profile I/O."""
    with tempfile.TemporaryDirectory() as root, mock.patch.dict(os.environ, HOME=root):
        from actx_lib import config, tracking, security_gate

        # The historical base used a single module instead of a package.
        git = getattr(security_gate, "t6_git", security_gate)
        with (mock.patch.object(config, "_config_path", return_value=config._config_path()),
              mock.patch.object(tracking, "_db_path", return_value=tracking._db_path()),
              mock.patch.object(git, "_protected_branches_cache", None, create=True)):
            os.environ["HOME"] = logical_home
            yield


def run(fixture):
    from actx_lib import hook

    out = []
    for command in sorted(fixture["corpus"]):
        claude_stdin = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        agy_stdin = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": command}}})
        out.append(["claude", command, hook.process(claude_stdin)])
        out.append(["antigravity", command, hook.process(agy_stdin)])
    json.dump(out, sys.stdout, sort_keys=True)


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        fixture = json.load(f)
    with fixture_profile(fixture["home"]):
        run(fixture)
