import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from actx_lib import config
from actx_lib.confirmation_policy import ConfirmationFacts, resolve_confirmation
from actx_lib.security_gate import SecurityDecision, evaluate_security
from actx_lib.security_gate.common import _confirmed_asks, _record_ask
from actx_lib.security_gate.t6_tools import T6_ASK_TABLE, _check_high_risk_tools


class ConfirmationPolicyTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.project = Path(temp)
        self.enterContext(patch.object(config, "_config_path", return_value=str(self.project / "config.json")))

    def resolve(self, command, *, agent="codex", reliable_ask=False):
        decision = evaluate_security(command, cwd=str(self.project))
        return resolve_confirmation(decision, agent=agent, command=command, cwd=str(self.project),
                                    reliable_ask=reliable_ask)

    def test_archived_emission_sites_remain_distinct_from_client_policy(self):
        # Commands exercise the gate only. In particular none runs a deployment,
        # package manager, network client, DB, or destructive command.
        cases = {
            "find . -exec sh {} \\;": ("T4_DESTRUCTIVE_MUTATION", "deny"),
            "npx -y example": ("T5_SUPPLY_CHAIN", "deny"),
            "pnpm dlx example": ("T5_SUPPLY_CHAIN", "deny"),
            "npm install example": ("T5_SUPPLY_CHAIN", "deny"),
            "yarn": ("T5_SUPPLY_CHAIN", "deny"),
            "npm exec -y example": ("T5_SUPPLY_CHAIN", "deny"),
            "npm create example": ("T5_SUPPLY_CHAIN", "deny"),
            "bun x example": ("T5_SUPPLY_CHAIN", "deny"),
            "bunx example": ("T5_SUPPLY_CHAIN", "deny"),
            "deno add example": ("T5_SUPPLY_CHAIN", "deny"),
            "deno run npm:example": ("T5_SUPPLY_CHAIN", "deny"),
            "pip install example": ("T5_SUPPLY_CHAIN", "deny"),
            "python3 -m pip install example": ("T5_SUPPLY_CHAIN", "deny"),
            "uv tool install example": ("T5_SUPPLY_CHAIN", "deny"),
            "flutter pub get": ("T5_SUPPLY_CHAIN", "deny"),
            "pod install": ("T5_SUPPLY_CHAIN", "deny"),
            "dbt deps": ("T5_SUPPLY_CHAIN", "deny"),
            "git -c core.pager=less log -1": ("T6_HIGH_RISK_GIT", "deny"),
            "git config alias.example id": ("T6_HIGH_RISK_GIT", "deny"),
            "git ls-remote --upload-pack=example origin": ("T6_HIGH_RISK_GIT", "deny"),
            "git push --force origin topic": ("T6_HIGH_RISK_GIT", "deny"),
            "git reset --hard": ("T6_HIGH_RISK_GIT", "deny"),
            "git clean -x": ("T6_HIGH_RISK_GIT", "deny"),
            "git branch -D stale": ("T6_HIGH_RISK_GIT", "deny"),
            "git branch -d -f stale": ("T6_HIGH_RISK_GIT", "deny"),
            "git checkout .": ("T6_HIGH_RISK_GIT", "deny"),
            "git restore .": ("T6_HIGH_RISK_GIT", "deny"),
            "pg_restore dump.bin": ("T6_HIGH_RISK_SQL", "deny"),
            "psql -f fixture.sql": ("T6_HIGH_RISK_SQL", "deny"),
            "psql -c 'DROP TABLE fixture'": ("T6_HIGH_RISK_SQL", "deny"),
            "psql -c 'BEGIN'": ("T6_HIGH_RISK_SQL", "deny"),
            "cargo clean": ("T6_HIGH_RISK_CARGO", "deny"),
            "cargo publish": ("T6_HIGH_RISK_CARGO", "deny"),
            "cargo install example": ("T6_HIGH_RISK_CARGO", "deny"),
            "cargo add example": ("T6_HIGH_RISK_CARGO", "deny"),
            "swiftformat .": ("T6_HIGH_RISK_SWIFTFORMAT", "defer"),
            "npm publish": ("T6_HIGH_RISK_NPM", "deny"),
            "npm owner add example": ("T6_HIGH_RISK_NPM", "deny"),
            "./gradlew publish": ("T6_HIGH_RISK_GRADLEW", "deny"),
        }
        for command, (category, outcome) in cases.items():
            with self.subTest(command=command):
                verdict = evaluate_security(command, cwd=str(self.project))
                self.assertEqual((verdict.decision, verdict.category), ("ask", category))
                self.assertEqual(self.resolve(command).decision, outcome)

    def test_every_table_row_has_a_decision_and_no_implicit_exception(self):
        for tool, specs in T6_ASK_TABLE.items():
            for spec in specs:
                argv = (tool, *spec)
                command = shlex.join(argv)
                with self.subTest(command=command):
                    gate = _check_high_risk_tools(command, list(argv), literal_argv=argv)
                    first_match = ("rm",) if argv == ("docker", "volume", "rm") else spec
                    self.assertEqual(tuple(gate), ("ask", f"Executing {tool} {' '.join(first_match)} requires human confirmation",
                                                  f"T6_HIGH_RISK_{tool.upper()}"))
                    facts, = (item.facts for item in gate.confirmations)
                    bounded = argv in {("flutter", "clean"), ("xcodebuild", "clean"), ("pod", "deintegrate")}
                    self.assertEqual(facts.effect, "bounded" if bounded else "protected")

        for command in ("docker volume rm fixture", "docker --context test volume rm fixture", "docker compose down -v"):
            with self.subTest(command=command):
                verdict = evaluate_security(command)
                self.assertEqual({item.facts.family for item in verdict.confirmations}, {"F16"})

    def test_github_modes_on_all_eight_actions(self):
        for kind in ("pr", "issue"):
            for action, args in {
                "create": "--title title --body 'complete body'", "comment": "7 --body 'complete body'",
                "edit": "7 --body 'complete body'", "close": "7",
            }.items():
                if (kind, action) == ("pr", "create"):
                    args += " --head topic"
                command = f"gh {kind} {action} {args}"
                absent = "defer" if action in ("create", "comment") else "deny"
                self.assertEqual(self.resolve(command).decision, absent)
                for mode, expected in (("autonomous", absent), ("disabled", "deny"), ("ask", "deny"),
                                       ("invalid", "deny")):
                    with self.subTest(command=command, mode=mode), patch.object(
                            config, "github_collaboration_mode", return_value=mode):
                        self.assertEqual(self.resolve(command).decision, expected)
                        if mode == "ask":
                            self.assertEqual(self.resolve(command, reliable_ask=True).decision, "ask")
                        if mode in ("disabled", "invalid"):
                            self.assertEqual(self.resolve(command, reliable_ask=True).decision, "deny")

    def test_github_matches_the_executed_action_and_consumes_option_values(self):
        for command in (
            "gh pr create --head=topic --title=merge --body=--attach",
            "gh pr create -Htopic -tTitle -bBody --draft",
            "gh -R audit/project pr create --head=account:topic --title title --body body --no-maintainer-edit",
            "gh issue create --title title --body ''",
            "gh pr comment 13 --body merge",
            "gh issue comment --body='words here' -Raudit/project 13",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "defer")

        for command in (
            "gh pr create --title title --body 'it mentions --head topic'",
            "gh pr create --title title --body body --head ''",
            "gh pr create --head topic --head second --title title --body body",
            "gh pr create --head account:topic --title title --body body",
            "gh pr create --head topic --title title --body body --dry-run",
            "gh pr create --head topic --title title --body body --attach=fixture.png",
            "gh issue create --title title --body body --parent 7",
            "gh issue create --title title --body-file body.md",
            "gh issue comment 7 --body text --attach=fixture.png",
            "gh issue comment 7 --body text --edit-last --create-if-none",
            "gh pr comment 7 --delete-last --yes",
            "gh pr close 7 --delete-branch",
            "gh pr review 7 --comment --body text",
            "gh pr merge 7",
            "gh api --method POST repos/a/b/issues",
            "gh repo fork audit/project",
            "gh issue create --title title --body body > output.txt",
            "gh issue comment 7 --body text && git push --force origin topic",
            "env gh issue comment 7 --body text",
            "gh issue comment 7 --body text -- --edit-last",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "deny")

    def test_frozen_install_uses_a_proven_tool_and_project_without_invoking_it(self):
        (self.project / "package.json").write_text("{}", encoding="utf-8")
        (self.project / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
        marker = self.project / "called"
        fake = self.project / "npm"
        fake.write_text('#!/bin/sh\nprintf "%s" "$1" > "$2"\n', encoding="utf-8")
        fake.chmod(0o700)
        command = "npm ci --ignore-scripts"
        with patch.dict(os.environ, {"PATH": str(self.project)}):
            self.assertEqual(self.resolve(command, agent="pi").decision, "defer")
            self.assertEqual(self.resolve(command, agent="codex").decision, "defer")
            self.assertEqual(self.resolve(command, agent="antigravity").decision, "deny")
            self.assertFalse(marker.exists())
            subprocess.run([str(fake), "ci", str(marker)], cwd=self.project, check=True)
            self.assertEqual(marker.read_text(), "ci")
            for conflict in (
                "npm ci example", "npm ci --force", "npm ci --registry=https://example.invalid/",
                "npm ci --global", "npm ci --workspace other", "npm ci --ignore-scripts=false",
                "npm ci -- --ignore-scripts", "npm ci 'approved by the owner'",
                "env npm ci", "npm ci > log", "npm ci && npm install example",
            ):
                with self.subTest(conflict=conflict):
                    self.assertEqual(self.resolve(conflict).decision, "deny")

            alternative = self.resolve("npm install")
            self.assertEqual(alternative.alternatives, (("npm", "ci"),))
            self.assertEqual(self.resolve(shlex.join(alternative.alternatives[0])).decision, "defer")
            (self.project / "package-lock.json").unlink()
            self.assertEqual(self.resolve(command).decision, "deny")
            self.assertEqual(self.resolve("npm install").alternatives, ())

        with patch("shutil.which", return_value=None):
            self.assertEqual(self.resolve(command).decision, "deny")

    def test_immutable_requires_a_compatible_installed_yarn_without_running_it(self):
        (self.project / "package.json").write_text('{"packageManager":"yarn@4.5.0"}')
        lock = self.project / "yarn.lock"
        lock.write_text("__metadata:\n  version: 8\n")
        dist = self.project / "distribution"
        binaries = dist / "bin"
        binaries.mkdir(parents=True)
        launcher = binaries / "yarn.js"
        launcher.touch(mode=0o700)
        (binaries / "yarn").symlink_to(launcher)
        command = "yarn install --immutable"
        with patch.dict(os.environ, {"PATH": str(binaries)}):
            self.assertEqual(self.resolve(command).decision, "deny")
            metadata = dist / "package.json"
            metadata.write_text('{"name":"yarn","version":"1.22.0"}')
            self.assertEqual(self.resolve(command).decision, "deny")
            metadata.write_text('{"name":"@yarnpkg/cli-dist","version":"4.5.0","bin":{"yarn":"bin/yarn.js"}}')
            self.assertEqual(self.resolve(command).decision, "deny")
            launcher.write_text("#!/bin/sh\nexit 0\n")
            launcher.chmod(0o600)
            self.assertEqual(self.resolve(command).decision, "deny")
            launcher.chmod(0o700)
            for major in (2, 3, 4):
                metadata.write_text('{"name":"@yarnpkg/cli-dist","version":"%s.5.0","bin":{"yarn":"bin/yarn.js"}}' % major)
                with self.subTest(major=major), patch("subprocess.Popen", side_effect=AssertionError):
                    self.assertEqual(self.resolve(command).decision, "defer")
            self.assertEqual(self.resolve(command, agent="antigravity").decision, "deny")
            for suffix in (" --no-immutable", " --registry=other", " demo"):
                self.assertEqual(self.resolve(command + suffix).decision, "deny")
            lock.unlink()
            self.assertEqual(self.resolve(command).decision, "deny")

    def test_every_frozen_family_validates_its_own_inputs(self):
        rows = (
            ("pnpm install --frozen-lockfile", "package.json", "pnpm-lock.yaml"),
            ("bun install --frozen-lockfile", "package.json", "bun.lock"),
            ("yarn install --frozen-lockfile", "package.json", "yarn.lock"),
            ("uv sync --locked", "pyproject.toml", "uv.lock"),
            ("uv sync --frozen", "pyproject.toml", "uv.lock"),
            ("flutter pub get --enforce-lockfile", "pubspec.yaml", "pubspec.lock"),
            ("dart pub get --enforce-lockfile", "pubspec.yaml", "pubspec.lock"),
            ("pod install --deployment", "Podfile", "Podfile.lock"),
        )
        for command, manifest, lock in rows:
            with self.subTest(command=command), patch("shutil.which", return_value="/test/manager"):
                (self.project / manifest).touch()
                self.assertEqual(self.resolve(command).decision, "deny")
                (self.project / lock).touch()
                self.assertEqual(self.resolve(command).decision, "defer")
                self.assertEqual(self.resolve(command + " --registry=https://example.invalid").decision, "deny")
                (self.project / lock).unlink()

    def test_hashed_requirements_forbid_includes_sources_urls_and_symlinks(self):
        requirements = self.project / "requirements.txt"
        hashed_package = "fixture==1.0 --hash=sha256:" + "a" * 64
        command = "pip install --require-hashes -r requirements.txt"
        with patch("shutil.which", return_value="/test/pip"):
            for content in ("", "fixture>=1", hashed_package + "\n-r sibling.txt", "--index-url https://example.invalid\n" + hashed_package,
                            "fixture @ https://example.invalid/pkg.whl --hash=sha256:" + "a" * 64,
                            "# heading \\\n--index-url https://example.invalid\n" + hashed_package):
                with self.subTest(content=content):
                    requirements.write_text(content, encoding="utf-8")
                    self.assertEqual(self.resolve(command).decision, "deny")
            requirements.write_text(hashed_package, encoding="utf-8")
            self.assertEqual(self.resolve(command).decision, "defer")
            self.assertEqual(self.resolve("python3 -m " + command).decision, "defer")
            self.assertEqual(self.resolve(command + " --no-deps").decision, "deny")
            backing_file = requirements.rename(self.project / "other.txt")
            requirements.symlink_to(backing_file)
            self.assertEqual(self.resolve(command).decision, "deny")

    def test_local_and_preview_families_require_a_complete_argument_shape(self):
        for command in (
            "flutter clean", "xcodebuild clean", "swiftformat .", "pod deintegrate", "xcrun simctl delete unavailable",
            "terraform state list", "kubectl apply --dry-run=server -f fixture.yaml", "gh repo set-default audit/project",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "defer")
        for command in (
            "flutter clean --directory other", "xcodebuild -project other clean", "swiftformat . --output out.swift",
            "pod deintegrate other.xcodeproj", "simctl erase all", "docker rm fixture", "docker compose down -v",
            "docker --context remote compose down", "docker volume prune", "wrangler deploy --dry-run",
            "flyctl deploy --build-only", "netlify deploy", "supabase db reset", "terraform state show fixture",
            "kubectl apply --dry-run=server -f https://example.invalid/fixture.yaml",
            "kubectl apply --dry-run=server -f fixture.yaml --force --dry-run=none",
            "kubectl apply -f --dry-run=server", "kubectl delete pod fixture --dry-run=server",
            "gh repo clone audit/project -- --config core.hooksPath=fixture", "gh pr checkout 7 --force",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "deny")

    def test_alternatives_are_derived_without_adding_effects_and_checked_again(self):
        local_tool = self.project / "node_modules" / ".bin" / "tool"
        local_tool.parent.mkdir(parents=True)
        local_tool.touch(mode=0o700)
        tests = {
            "git push --force origin topic": ("git", "--no-pager", "log", "--oneline",
                                              "refs/remotes/origin/topic...refs/heads/topic", "--"),
            "git reset --hard": ("git", "--no-pager", "diff", "--no-ext-diff", "--no-textconv", "HEAD", "--"),
            "git clean -xfd": ("git", "clean", "-n", "-xd"),
            "git branch -D old": ("git", "--no-pager", "branch", "--merged", "--list", "old"),
            "git -c core.pager=less log -1": ("git", "--no-pager", "log", "-1"),
            "git ls-remote --upload-pack=custom origin": ("git", "--no-pager", "for-each-ref", "refs/remotes/origin/"),
            "npx --yes tool": ("./node_modules/.bin/tool",),
            "terraform plan -out local.plan": ("terraform", "plan"),
        }
        for command, argv in tests.items():
            with self.subTest(command=command):
                result = self.resolve(command)
                self.assertEqual((result.decision, result.alternatives), ("deny", (argv,)))
                self.assertEqual(self.resolve(shlex.join(argv)).decision, "defer")

        command = "git push --force origin topic"
        original = evaluate_security(command, cwd=str(self.project))
        with patch("actx_lib.security_gate.evaluate_security", return_value=original) as gate:
            result = resolve_confirmation(original, agent="codex", command=command, cwd=str(self.project))
            self.assertEqual((result.decision, result.alternatives), ("deny", ()))
            gate.assert_called_once_with(shlex.join(tests[command]), cwd=str(self.project))
        with patch("actx_lib.security_gate.evaluate_security", return_value=SecurityDecision("unknown", None, None)):
            result = resolve_confirmation(original, agent="codex", command=command, cwd=str(self.project))
            self.assertEqual((result.decision, result.alternatives), ("deny", ()))

        local_tool.unlink()
        self.assertEqual(self.resolve("npx --yes tool").alternatives, ())
        local_tool.symlink_to("../../outside")
        (self.project / "outside").touch(mode=0o700)
        self.assertEqual(self.resolve("npx --yes tool").alternatives, ())

    def test_prohibited_and_unknown_cases_cannot_be_cleared_by_an_unrelated_reason(self):
        first = "git push --force origin topic"
        other = "git push --delete origin main"
        for command in (first + " && " + other, other + " && " + first, first + " && " + first):
            with self.subTest(command=command):
                result = self.resolve(command)
                self.assertEqual(result.decision, "deny")
                self.assertGreaterEqual(len(result.reasons), 2)
                self.assertEqual(result.alternatives, ())

        long_body = "x" * 1600
        result = self.resolve(f"gh issue create --title done --body {long_body} && {other}")
        self.assertEqual(result.decision, "deny")
        self.assertTrue(any("protected branch" in reason for reason in result.reasons))
        self.assertNotIn(long_body, repr(result))
        self.assertEqual(self.resolve(first + " && cat .env").decision, "deny")

        for supplied in ("T6_GATE_ERROR", "UNRECOGNIZED"):
            decision = SecurityDecision("ask", "private error detail", supplied)
            result = resolve_confirmation(decision, agent="codex", command=first)
            self.assertEqual(result.decision, "deny")
            self.assertNotIn("private error detail", repr(result))

        asks = []
        decision = SecurityDecision("ask", "requires restricted operation", "T6_HIGH_RISK_GH")
        _record_ask(asks, decision, facts=ConfirmationFacts("F20", "add-only"))
        _record_ask(asks, decision, ("argument", 2))
        result = resolve_confirmation(_confirmed_asks(asks), agent="codex", command="gh")
        self.assertEqual(result.decision, "deny")
        self.assertEqual(len(result.reasons), 1)

    def test_single_branch_delivery_uses_actual_push_targets(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.project, check=True, capture_output=True)

        git("init", "-q", "-b", "fixture")
        command = "git push --no-follow-tags --recurse-submodules=no team HEAD:refs/heads/main"
        self.assertEqual(self.resolve(command).decision, "deny")
        git("remote", "add", "team", "https://one.invalid/repo")
        with patch("actx_lib.security_gate.t6_git._protected_branches_cache", {"stable+a"}):
            for name in ("team/eu", "remote+ops"):
                git("config", f"remote.{name}.url", "https://one.invalid/repo")
                named = command.replace("team", name).replace("/main", "/stable+a")
                self.assertEqual(evaluate_security(named).decision, "ask")
                self.assertEqual(self.resolve(named).decision, "defer")
        git("config", "push.followTags", "true")
        git("config", "remote.team.push", "refs/heads/main:refs/tags/main")
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "fixture")
        for ref in ("refs/heads/main", "refs/tags/main"):
            git("update-ref", ref, "HEAD")
            self.assertEqual(self.resolve("git push team main").decision, "deny")
            self.assertEqual(self.resolve(command).decision, "defer")
            git("update-ref", "-d", ref)
        git("config", "--add", "remote.team.url", "https://two.invalid/repo")
        self.assertEqual(self.resolve(command).decision, "deny")
        git("config", "--add", "remote.team.pushurl", "https://only.invalid/repo")
        self.assertEqual(self.resolve(command).decision, "defer")
        git("config", "--add", "remote.team.pushurl", "https://another.invalid/repo")
        result = self.resolve(command)
        self.assertEqual(result.decision, "deny")
        self.assertNotIn(".invalid", repr(result))

    def test_single_branch_delivery_retains_unrelated_restrictions(self):
        subprocess.run(["git", "init", "-q"], cwd=self.project, check=True)
        subprocess.run(["git", "remote", "add", "team", "https://one.invalid/repo"], cwd=self.project, check=True)
        flags = "--no-follow-tags --recurse-submodules=no"
        target = "team HEAD:refs/heads/main"
        cmd = f"git push {flags} {target}"
        for command in (cmd, "pwd && " + cmd, cmd + " && git status",
                        cmd.replace(flags, "--recurse-submodules=no --no-follow-tags"),
                        cmd.replace("--recurse-submodules=no", "--no-recurse-submodules"),
                        cmd.replace("HEAD", "b" * 40), cmd.replace("HEAD", "refs/heads/topic")):
            with self.subTest(command=command):
                self.assertEqual(evaluate_security(command).decision, "ask")
                self.assertEqual(self.resolve(command).decision, "defer")
        for command in (
            "git push team HEAD:main", f"git push {target}", cmd.replace("HEAD:", "+HEAD:"),
            cmd.replace("HEAD:", ":"), cmd.replace("team ", "team topic "),
            cmd.replace("team", "https://example.invalid/team"), cmd.replace("HEAD", "$src"),
            cmd.replace("HEAD", "0" * 40), cmd.replace("HEAD", "topic..main"),
            "env " + cmd, "cd elsewhere && " + cmd, cmd + " | cat", cmd + " > log",
            f"({cmd})", f"{{ {cmd}; }}", "! " + cmd, cmd + " &", cmd + " && git status &",
            cmd + " && git reset --hard", "git reset --hard && " + cmd, cmd + " && " + cmd,
            cmd + " && sudo true", cmd + " && npm install example",
            *(cmd.replace("push ", f"push {opt} ") for opt in (
                "--force", "--force-w", "-qf", "--mirror", "--tags", "--fol", "--pru", "--delete", "-qd",
                "--exec=other", "--receive-pack=other", "--no-verify", "--unknown", "--push-option=extra",
            )),
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "deny")

    def test_single_branch_delivery_leaves_other_operand_roles_intact(self):
        for command in ("docker logs rm", "kubectl -n delete get pods", "xcodebuild -scheme clean -showBuildSettings",
                        "pip install --help", "yarn why dlx"):
            for wrapped in (f"({command})", f"{{ {command}; }}", "! " + command, command + " &"):
                with self.subTest(wrapped=wrapped):
                    self.assertEqual(evaluate_security(wrapped).decision, "allow")

    def test_single_branch_delivery_needs_a_successful_local_probe(self):
        cmd = "git push --no-follow-tags --recurse-submodules=no origin HEAD:refs/heads/main"
        for failure in (OSError(), subprocess.TimeoutExpired("git", .1),
                        subprocess.CompletedProcess([], 1, b"private\n"),
                        subprocess.CompletedProcess([], 0, b""), subprocess.CompletedProcess([], 0, b"\n")):
            with patch("subprocess.run", side_effect=[failure]):
                result = self.resolve(cmd)
                self.assertEqual(result.decision, "deny")
                self.assertNotIn("private", repr(result))

    def test_errors_and_new_families_remain_protected(self):
        for command in (
            "git push --mirror origin", "git push origin +topic", "git push origin main", "docker push fixture",
            "firebase deploy", "gsutil rm gs://fixture/path", "twine upload fixture.whl", "gem push fixture.gem",
            "poetry publish", "pnpm publish", "yarn publish", "bun publish", "uv publish", "heroku config:set A=B",
            "stripe refunds create", "aws s3 rm s3://fixture/path", "az group delete -n fixture",
            "curl -X POST https://example.invalid", "wget --method=POST https://example.invalid",
            "mysql -e 'DELETE FROM fixture'", "mongosh --eval 'db.fixture.deleteMany({})'", "make publish",
            "npm run deploy", "just release", "gh api -X DELETE repos/a/b", "bq query 'DELETE FROM fixture'",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.resolve(command).decision, "deny")
        with patch("actx_lib.sql_verbs.danger_reason", side_effect=ValueError("private error detail")):
            result = self.resolve("psql -c 'SELECT 1'")
            self.assertEqual(result.decision, "deny")
            self.assertNotIn("private error detail", repr(result))

    def test_tk93_external_effects_keep_independent_confirmations(self):
        first = "gsutil cp ./fixture gs://bucket/target"
        second = "helm delete fixture"
        for command in (f"{first} && {second}", f"{second} && {first}", f"{first} && {first}"):
            with self.subTest(command=command):
                verdict = evaluate_security(command, cwd=str(self.project))
                self.assertEqual(verdict.decision, "ask")
                self.assertEqual(len(verdict.confirmations), 2)
                self.assertEqual(self.resolve(command, reliable_ask=True).decision, "ask")
                self.assertEqual(self.resolve(command).decision, "deny")
        self.assertEqual(self.resolve(f"{first} && cat .env", reliable_ask=True).decision, "deny")
        self.assertEqual(self.resolve("gsutil cp gs://bucket/source ./fixture").decision, "defer")

    def test_sql_check_failure_blocks_even_if_a_client_holds_confirmation(self):
        decision = SecurityDecision("ask", "private error detail", "T6_HIGH_RISK_SQL")
        asks = []
        _record_ask(asks, decision, public_reason="The SQL check could not finish.", facts=ConfirmationFacts("F25"))
        result = resolve_confirmation(_confirmed_asks(asks), agent="codex", command="psql -c 'SELECT 1'",
                                      reliable_ask=True)
        self.assertEqual(result.decision, "deny")
        self.assertEqual(result.reasons, ("[T6_HIGH_RISK_SQL] — The SQL check could not finish.",))


if __name__ == "__main__":
    unittest.main()
