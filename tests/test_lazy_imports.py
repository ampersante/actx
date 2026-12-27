import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HOOK_JSON = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})

PRINT_MODULES = (
    "import sys\n"
    "from actx_lib import cli\n"
    "rc = cli.main(sys.argv)\n"
    "print('\\n'.join(sorted(m for m in sys.modules if m.startswith('actx_lib'))), file=sys.stderr)\n"
    "raise SystemExit(rc)\n"
)

IMPORT_ONLY = (
    "import sys\n"
    "from actx_lib import cli\n"
    "print('\\n'.join(sorted(m for m in sys.modules if m.startswith('actx_lib'))), file=sys.stderr)\n"
)

# CLI filter path (`actx <registry-head> ...`): REGISTRY is a top-level
# import in filters/__init__.py (TK-42 H-F14), so every filter module -
# mobile_filter included - loads here. The hook/rewrite paths above never
# import the filters package.
CLI_FILTER_PATH_MODULES = {
    "actx_lib",
    "actx_lib.cli",
    "actx_lib.cli_families",
    "actx_lib.config",
    "actx_lib.filters",
    "actx_lib.filters.ascii_table_filter",
    "actx_lib.filters.compact_profiles",
    "actx_lib.filters.data_filter",
    "actx_lib.filters.git_filter",
    "actx_lib.filters.infra_filter",
    "actx_lib.filters.linter_filter",
    "actx_lib.filters.mobile_filter",
    "actx_lib.filters.package_filter",
    "actx_lib.filters.read_filter",
    "actx_lib.filters.smart_filter",
    "actx_lib.filters.system_filter",
    "actx_lib.filters.test_runner_filter",
    "actx_lib.filters.tree_filter",
    "actx_lib.hang_policy",
    "actx_lib.redaction",
    "actx_lib.rewriter",
    "actx_lib.rewrite_spec",
    "actx_lib.sql_verbs",
    "actx_lib.runner",
    "actx_lib.tracking",
    "actx_lib.user_filter",
}


class LazyImportTests(unittest.TestCase):
    def run_path(self, args, stdin_text=None):
        env = os.environ.copy()
        proc = subprocess.run(
            [sys.executable, "-c", PRINT_MODULES] + args,
            input=stdin_text,
            capture_output=True,
            text=True,
            cwd=ROOT,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {
            line
            for line in proc.stderr.splitlines()
            if line.startswith("actx_lib")
        }

    def test_import_cli_does_not_import_filters(self):
        proc = subprocess.run(
            [sys.executable, "-c", IMPORT_ONLY],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        modules = {
            line
            for line in proc.stderr.splitlines()
            if line.startswith("actx_lib")
        }
        self.assertEqual(
            modules,
            {"actx_lib", "actx_lib.cli", "actx_lib.cli_families",
             "actx_lib.rewriter", "actx_lib.rewrite_spec", "actx_lib.sql_verbs"},
        )

    def test_rewrite_path_imports_only_allowed(self):
        self.assertEqual(
            self.run_path(["rewrite", "git status"]),
            {"actx_lib", "actx_lib.cli", "actx_lib.cli_families",
             "actx_lib.rewriter", "actx_lib.rewrite_spec", "actx_lib.sql_verbs"},
        )

    def test_hook_path_imports_only_allowed(self):
        # TK-45: the hook path also pulls actx_lib.conventions (pure data,
        # single lazy shlex import inside hint_for - no actx_lib deps).
        # TK-59: security_gate is now a package - __init__ eagerly imports
        # every submodule (common, the seven T-level modules, engine), so
        # all of them land in sys.modules alongside the package itself.
        self.assertEqual(
            self.run_path(["hook"], stdin_text=HOOK_JSON),
            {
                "actx_lib",
                "actx_lib.cli",
                "actx_lib.cli_families",
                "actx_lib.conventions",
                "actx_lib.rewriter",
                "actx_lib.rewrite_spec",
                "actx_lib.sql_verbs",
                "actx_lib.hook",
                "actx_lib.security_gate",
                "actx_lib.security_gate.common",
                "actx_lib.security_gate.t1_paths",
                "actx_lib.security_gate.t2_t3",
                "actx_lib.security_gate.t4_destructive",
                "actx_lib.security_gate.t5_supply",
                "actx_lib.security_gate.t6_git",
                "actx_lib.security_gate.t6_tools",
                "actx_lib.security_gate.t6_sql",
                "actx_lib.security_gate.t7_action",
                "actx_lib.security_gate.engine",
            },
        )

    def test_confirmation_policy_is_lazy_and_scoped_to_affected_clients(self):
        # TK-65: `--agent`/`--payload` parsing and rewriter.is_mutator add
        # no module to the hook path (git push reaches is_mutator).
        # TK-70: the push branch reads `protected_branches` through
        # actx_lib.config (a lazy import inside protected_branches), so a
        # push hook imports exactly that one module more than a non-push
        # hook (git status) - the baseline below is the push path.
        push = json.dumps({"tool_name": "Bash",
                           "tool_input": {"command": "git push origin main"}})
        baseline = self.run_path(["hook"], stdin_text=push)
        self.assertEqual(
            self.run_path(["hook"], stdin_text=HOOK_JSON) | {"actx_lib.config"},
            baseline,
        )
        for args in (["hook", "--agent", "opencode"],
                     ["hook", "--agent", "devin"],
                     ["hook", "--agent", "hermes"],
                     ["hook", "--agent", "dsh"],
                     ["hook", "--agent", "opencode", "--payload", push]):
            with self.subTest(args=args):
                self.assertEqual(self.run_path(args, stdin_text=push), baseline)
        for agent in ("pi", "codex"):
            args = ["hook", "--agent", agent]
            with self.subTest(agent=agent):
                self.assertEqual(self.run_path(args, stdin_text=push),
                                 baseline | {"actx_lib.confirmation_policy"})
                self.assertEqual(self.run_path(args, stdin_text=HOOK_JSON),
                                 baseline - {"actx_lib.config"})
        agy = json.dumps({"toolCall": {"name": "run_command",
                                       "args": {"CommandLine": "git push origin main"}}})
        self.assertEqual(self.run_path(["hook"], stdin_text=agy),
                         baseline | {"actx_lib.confirmation_policy"})
        self.assertEqual(
            self.run_path(["rewrite", "git push origin main"]),
            {"actx_lib", "actx_lib.cli", "actx_lib.cli_families",
             "actx_lib.rewriter", "actx_lib.rewrite_spec", "actx_lib.sql_verbs"},
        )

    def test_cli_filter_path_imports_mobile_filter(self):
        # TK-42 (H-F14): mobile REGISTRY entries are ordinary top-level
        # imports, so the CLI path pulls in actx_lib.filters.mobile_filter.
        # Bare `xcodebuild` is never-wrap (interactive signing prompts): the
        # dispatch is proven deterministically without executing any binary.
        # HOME is isolated - the refusal records tracking telemetry.
        with tempfile.TemporaryDirectory() as home:
            env = os.environ.copy()
            env["HOME"] = home
            proc = subprocess.run(
                [sys.executable, "-c", PRINT_MODULES, "xcodebuild"],
                capture_output=True,
                text=True,
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
            )
        self.assertEqual(proc.returncode, 125, proc.stderr)
        modules = {
            line
            for line in proc.stderr.splitlines()
            if line.startswith("actx_lib")
        }
        self.assertEqual(modules, CLI_FILTER_PATH_MODULES)


if __name__ == "__main__":
    unittest.main()
