"""Process-boundary checks. Local effects and bytes are not model usage."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


ACTX = Path(__file__).resolve().parents[1] / "actx"


class SessionDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = dict(
            HOME=str(self.root), TMPDIR=str(self.root),
            PATH=os.pathsep.join((str(self.root), os.path.dirname(sys.executable), os.defpath)),
            XDG_CONFIG_HOME=str(self.root), XDG_DATA_HOME=str(self.root),
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
            PYTHONNOUSERSITE="1",
        )

    def invoke(self, *argv, payload=None, check=True):
        return subprocess.run(
            list(argv), cwd=self.root, env=self.env, timeout=15,
            input=payload, capture_output=True, check=check,
        )

    def hook(self, command, agent="codex", **extra):
        request = {"tool_name": "Bash", "cwd": str(self.root),
                   "tool_input": {"command": command, **extra}}
        raw = self.invoke(ACTX, "hook", "--agent", agent, payload=json.dumps(request).encode())
        self.assertFalse(raw.stderr)
        return json.loads(raw.stdout)["hookSpecificOutput"] if raw.stdout else None

    def stub(self, name, source):
        path = self.root / name
        path.write_text("#!/usr/bin/env python3\n" + source, encoding="utf-8")
        path.chmod(0o700)
        self.assertEqual(shutil.which(name, path=self.env["PATH"]), str(path))
        return path

    def test_parallel_log_and_search_keep_early_result_and_literal_marker(self):
        original = b"step 1 complete\n" * 60 + "step 1 complete  [×60]\n".encode()
        self.stub("docker", f"import sys\nassert sys.argv[1:] == ['logs', 'demo']\nsys.stdout.buffer.write({original!r})")
        match = "needle  [×60]\n".encode()
        (self.root / "result.txt").write_bytes(b"first\n" + match)

        def run_approved(command):
            reply = self.hook(command)
            self.assertEqual(reply["permissionDecision"], "allow")
            self.assertEqual(reply["updatedInput"]["command"], "actx " + command)
            return self.invoke(ACTX, *shlex.split(command)).stdout

        with ThreadPoolExecutor(max_workers=2) as pool:
            logs, search = pool.map(run_approved, ("docker logs demo", "grep needle result.txt"))
        self.assertEqual(search, match)
        self.assertEqual(logs, "step 1 complete  [×60]\nstep 1 complete  [×60]  [actx literal]\n".encode())
        self.assertLess(len(logs), len(original))
        self.assertEqual(self.invoke(ACTX, "--raw", "docker", "logs", "demo").stdout, original)
        self.assertIsNone(self.hook("docker logs -f demo"))
        self.assertEqual(run_approved("grep needle result.txt"), search)

    def test_follow_is_refused_before_the_manual_cli_starts_either_tool(self):
        for tool in ("docker", "kubectl"):
            self.stub(tool, (
                "from pathlib import Path\nimport sys\n"
                f"Path({tool!r}).with_suffix('.started').touch()\n"
                "assert sys.argv[1:] == ['logs', 'demo']\n"
                "print('finite log fixture')\n"
            ))
            marker = self.root / (tool + ".started")
            follow = self.invoke(ACTX, tool, "logs", "-f", "demo", check=False)
            self.assertEqual((follow.returncode, follow.stdout), (125, b""))
            self.assertIn(b"streaming/interactive command refused", follow.stderr)
            self.assertFalse(marker.exists())
            self.assertEqual(self.invoke(ACTX, tool, "logs", "demo").stdout, b"finite log fixture\n")
            self.assertTrue(marker.exists())

    def test_git_review_after_denial_does_not_change_either_ref(self):
        def git(*args):
            return self.invoke("git", *args).stdout

        git("init", "-q")
        git("checkout", "-qb", "topic")
        for message in ("early fact", "late fact"):
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "--allow-empty", "-qm", message)
        git("update-ref", "refs/remotes/origin/topic", "HEAD~1")
        self.assertEqual(git("remote"), b"")
        before = git("show-ref")
        for agent in ("codex", "pi"):
            reply = self.hook("git push --force origin topic", agent)
            self.assertEqual(reply["permissionDecision"], "deny")
            self.assertNotIn("updatedInput", reply)
            advice = reply["permissionDecisionReason"].split("Safe alternative: ")[1]
            self.assertEqual(advice, "git --no-pager log --oneline refs/remotes/origin/topic...refs/heads/topic --")
            self.assertIn(b"late fact", git(*shlex.split(advice)[1:]))
            self.assertIn(b"early fact", self.invoke(ACTX, "git", "log", "-2").stdout)
        self.assertEqual(git("show-ref"), before)

    def test_restore_preview_shows_worktree_difference_from_index(self):
        def git(*args):
            return self.invoke("git", *args).stdout

        git("init", "-q")
        target = self.root / "fixture.txt"
        target.write_bytes(b"committed\n")
        git("add", "fixture.txt")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "base")
        target.write_bytes(b"staged\n")
        git("add", "fixture.txt")
        target.write_bytes(b"committed\n")
        self.assertEqual(git("diff", "HEAD", "--", "."), b"")
        for cmd in ("git restore .", "git checkout -- ."):
            denial = self.hook(cmd)
            self.assertEqual(denial["permissionDecision"], "deny")
            preview = denial["permissionDecisionReason"].split("Safe alternative: ")[1]
            self.assertEqual(preview, "git --no-pager diff --no-ext-diff --no-textconv -- .")
            self.assertIn(b"-staged\n+committed", git(*shlex.split(preview)[1:]))
        self.assertEqual(git("show", ":fixture.txt"), b"staged\n")

    @unittest.skipUnless(shutil.which("bun"), "optional pi template runtime unavailable")
    def test_pi_transport_uses_handler_context_not_process_directory(self):
        from actx_lib import installer

        project = self.root / "work"
        project.mkdir()
        for name in ("package.json", "package-lock.json"):
            (project / name).write_text("{}", encoding="utf-8")
        self.stub("npm", "from pathlib import Path\nPath('unexpected').touch()\n")
        installer._install_template(str(self.root / "candidate.ts"), "pi.ts.template", str(ACTX))
        harness = self.root / "probe.ts"
        harness.write_text("""
import extension from "./candidate.ts";
let handler;
extension({on(name, fn) { if (name === "tool_call") handler = fn; }});
const cwd = process.argv[2];
for (const [context, extra] of [[{cwd}, {}], [{}, {}], [{cwd}, {cwd: "/other"}],
                                [{cwd}, {workdir: "/other"}], [{cwd}, {cwd}]]) {
    const input = {command: "npm ci", ...extra};
    const response = await handler({toolName: "bash", input}, context);
    console.log(JSON.stringify([!!response?.block, input.command]));
}
""", encoding="utf-8")
        result = self.invoke(shutil.which("bun"), str(harness), str(project))
        self.assertEqual([json.loads(line) for line in result.stdout.splitlines()],
                         [[blocked, "npm ci"] for blocked in (False, True, True, True, False)])
        self.assertFalse((self.root / "unexpected").exists())

    @unittest.skipUnless(shutil.which("bun"), "optional OpenCode template runtime unavailable")
    def test_opencode_callbacks_deliver_all_occurrences_and_clear_finished_call(self):
        from actx_lib import installer

        installer._install_template(str(self.root / "candidate.ts"), "opencode.ts.template", str(ACTX))
        harness = self.root / "probe.ts"
        harness.write_text("""
import extension from "./candidate.ts";
const callbacks = new Map();
const hook = (name, handler) => callbacks.set(name, handler);
await extension.setup({tool: {hook}, permission: {hook}});
let beforeWithNoChannel;
await extension.setup({tool: {hook(name, handler) {
    if (name === "execute.before") beforeWithNoChannel = handler;
}}});
for (const command of JSON.parse(process.argv[2])) {
    const event = {tool: "shell", id: "fixture", input: {command}};
    const permission = {action: "shell", effect: "allow", source: {id: event.id}};
    try {
        await callbacks.get("execute.before")(event);
    } catch (error) {
        console.log(JSON.stringify({denial: error.message}));
        continue;
    }
    await callbacks.get("evaluate")(permission);
    let noChannel;
    try {
        await beforeWithNoChannel({tool: "shell", input: {command}});
    } catch (error) {
        noChannel = error.message;
    }
    // The current after-handler clears a verdict that was never evaluated.
    await callbacks.get("execute.before")(event);
    const priorDenial = {...permission, effect: "deny", message: "host denial"};
    await callbacks.get("evaluate")(priorDenial);
    await callbacks.get("execute.after")(event);
    const after = {...permission, effect: "allow"};
    await callbacks.get("evaluate")(after);
    console.log(JSON.stringify({input: event.input.command, permission, noChannel, priorDenial, after}));
}
""", encoding="utf-8")
        first = "cargo clean --target-dir fixture-a"
        second = "npm install fixture-b"
        blocked = "sudo -n true"
        commands = [first + " && " + second, second + " && " + first,
                    first + " && " + first, first, blocked,
                    first + " && " + blocked + " && " + second, "grep needle sample"]
        result = self.invoke(shutil.which("bun"), str(harness), json.dumps(commands))
        self.assertEqual(result.stderr, b"")
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(replies), len(commands))
        for command, reply, expected_causes in zip(commands[:4], replies[:4], (
                ["T6_HIGH_RISK_CARGO", "T5_SUPPLY_CHAIN"],
                ["T5_SUPPLY_CHAIN", "T6_HIGH_RISK_CARGO"],
                ["T6_HIGH_RISK_CARGO", "T6_HIGH_RISK_CARGO"],
                ["T6_HIGH_RISK_CARGO"],
        )):
            with self.subTest(command=command):
                reason = self.hook(command, "opencode")["permissionDecisionReason"]
                self.assertEqual(reply["input"], command)
                self.assertEqual(reply["permission"]["effect"], "ask")
                self.assertEqual(reply["permission"]["message"], reason)
                self.assertEqual(reply["noChannel"], reason)
                self.assertEqual(re.findall(r"\[(T[56]_[A-Z_]+)\]", reason), expected_causes)
                if "&&" in command:
                    self.assertEqual(re.findall(r" at character (\d+)", reason),
                                     ["1", str(command.index("&&") + 4)])
                self.assertEqual(reply["priorDenial"]["effect"], "deny")
                self.assertEqual(reply["priorDenial"]["message"], "host denial")
                self.assertEqual(reply["after"]["effect"], "ask")
                self.assertEqual(reply["after"]["message"], "actx verdict missing for this shell call")
        for command, reply in zip(commands[4:6], replies[4:6]):
            denied = self.hook(command, "opencode")
            self.assertEqual(denied["permissionDecision"], "deny")
            self.assertEqual(reply, {"denial": denied["permissionDecisionReason"]})
        self.assertEqual(replies[6]["input"], "actx grep needle sample")
        self.assertEqual(replies[6]["permission"]["effect"], "allow")

    def test_compound_marker_controls_record_each_position_separately(self):
        marker = self.root / "effects"
        for tool, prefix in (("cargo", ["clean", "--target-dir"]), ("npm", ["install"])):
            self.stub(tool, (
                "from pathlib import Path\nimport sys\n"
                f"assert sys.argv[1:-1] == {prefix!r}\n"
                "assert sys.argv[-1] in ('fixture-a', 'fixture-b')\n"
                "with Path('effects').open('a') as output:\n"
                "    output.write(sys.argv[-1] + '\\n')\n"
            ))
        one = "cargo clean --target-dir fixture-a"
        two = "npm install fixture-b"
        repeat = "cargo clean --target-dir fixture-b"
        for command, expected in (
                (f"{one} && {two}", b"fixture-a\nfixture-b\n"),
                (f"{two} && {one}", b"fixture-b\nfixture-a\n"),
                (f"{one} && {repeat}", b"fixture-a\nfixture-b\n"),
                (one, b"fixture-a\n"),
        ):
            with self.subTest(command=command):
                marker.unlink(missing_ok=True)
                # These direct controls establish the substitute's actual effects.
                self.invoke("/bin/sh", "-c", command)
                self.assertEqual(marker.read_bytes(), expected)

    @unittest.skipUnless(shutil.which("bun"), "optional dsh template runtime unavailable")
    def test_dsh_transport_defers_rewrites_and_damaged_or_unavailable_hooks(self):
        from actx_lib import installer

        faulty_hook = self.stub("fixture-hook", """
import json, os, sys, time
from pathlib import Path
assert sys.argv[1:] == ["hook", "--agent", "dsh"]
command = json.load(sys.stdin)["tool_input"]["command"]
if command == "timeout":
    Path("hook.pid").write_text(str(os.getpid()))
    time.sleep(60)
elif command == "damaged":
    print("{")
else:
    print(json.dumps({"hookSpecificOutput": {
        "permissionDecision": "allow", "updatedInput": {"command": "replacement"},
    }}))
""")
        for name, binary in (("live", ACTX), ("faulty", faulty_hook),
                             ("missing", self.root / "absent-hook")):
            installer._install_template(str(self.root / (name + ".mjs")),
                                        "dsh.mjs.template", str(binary))
        harness = self.root / "probe.mjs"
        harness.write_text("""
import live from "./live.mjs";
import faulty from "./faulty.mjs";
import missing from "./missing.mjs";
for (const [extension, command] of [[live, "grep needle sample"], [live, "sudo -n true"],
    [live, "cargo clean --target-dir fixture-a"], [faulty, "rewritten"], [faulty, "damaged"],
    [faulty, "timeout"], [missing, "missing"]]) {
    let listener;
    extension({effect(register) { Array.from(register()); }, on(name, handler) {
        if (name === "tools/pre-execute") listener = handler;
    }});
    const args = Object.freeze({command});
    let nextCalls = 0;
    const reply = await listener({name: "bash", arguments: args}, () => { ++nextCalls; });
    console.log(JSON.stringify([args.command, reply?.kind ?? null, nextCalls, reply?.reason ?? null]));
}
""", encoding="utf-8")
        result = self.invoke(shutil.which("bun"), str(harness))
        self.assertEqual(result.stderr, b"")
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(rows, [
            ["grep needle sample", None, 1, None],
            ["sudo -n true", "deny", 0, self.hook("sudo -n true", "dsh")["permissionDecisionReason"]],
            ["cargo clean --target-dir fixture-a", "ask", 0,
             self.hook("cargo clean --target-dir fixture-a", "dsh")["permissionDecisionReason"]],
            ["rewritten", None, 1, None],
            ["damaged", None, 1, None],
            ["timeout", None, 1, None],
            ["missing", None, 1, None],
        ])
        pid = int((self.root / "hook.pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_frozen_project_requires_host_permission_and_matching_directory(self):
        marker = self.root / "effects"
        installer = self.stub("npm", (
            "from pathlib import Path\nimport sys\n"
            "assert sys.argv[1:] == ['ci']\n"
            "with Path('effects').open('a') as out: out.write('ci\\n')\n"
        ))
        for name in ("package.json", "package-lock.json"):
            (self.root / name).write_text("{}", encoding="utf-8")
        for agent in ("codex", "pi"):
            self.assertIsNone(self.hook("npm ci", agent))
            for cmd in ("npm ci && npm install demo", "npm install demo"):
                self.assertEqual(self.hook(cmd, agent)["permissionDecision"], "deny")
            changed = self.hook("npm ci", agent, workdir=str(self.root / "other"))
            self.assertEqual(changed["permissionDecision"], "deny")
        self.assertFalse(marker.exists())
        # Only the fixture supplies this explicit positive control.
        self.invoke(installer, "ci")
        self.assertEqual(marker.read_bytes(), b"ci\n")
