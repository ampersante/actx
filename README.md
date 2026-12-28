# actx

**Context compression for AI-agent shell commands.**

`actx` is a small, dependency-free CLI that compresses the output of supported shell commands before it reaches an AI agent — fewer tokens, shorter context windows, cheaper and more focused agent sessions.

```text
$ git status        →   $ actx git status
```

![Python 3.14](https://img.shields.io/badge/Python-3.14-3776AB)
![Stdlib only](https://img.shields.io/badge/dependencies-none-brightgreen)
![Tests](https://img.shields.io/badge/tests-1648-blue)

---

## Why

AI agents run `git status`, `git diff`, `grep`, `find`, `ls`, tests, and installers, then read their full output. Most of that output is noise: progress bars, repeated lines, boilerplate. `actx` sits between the agent and the shell, rewrites supported commands through itself, and returns a compact, structured summary of status and listing output (content such as `git diff`, `grep` or `cat` stays byte-for-byte) — while keeping the original exit code and a recoverable copy. Secret values are masked on every output path.

## Demo

Raw `git status`:

```text
On branch main
Your branch is up to date with 'origin/main'.

Changes not staged for commit:
  (use "git add <file>..." to update what will be committed)
  (use "git restore <file>..." to discard changes in working directory)
	modified:   src/main.py
	modified:   src/utils.py
	modified:   src/models/user.py
```

`actx git status`:

```text
* main
M (3):
  src/main.py
  src/utils.py
  src/models/user.py
```

`actx git diff`, `actx grep` and other content commands print the command's output byte-for-byte except masked secret values:

```text
+API_TOKEN=‹masked›
+DATABASE_URL=postgres://app:‹masked›@db:5432/app
```

## Features

- **L7 Security Gatekeeper (`actx hook`)** — deterministic PreToolUse guard that intercepts dangerous commands before execution. Blocks credential exposure (`.env`, `~/.ssh/id_rsa`, AWS/GCP keys, Keychain), network exfiltration (`curl -d @.env`, `nc`/`socat`), pipe-to-interpreter obfuscation, OS destruction (`rm -rf /`), and insecure package registries. Requests human confirmation (`ask`) on destructive git operations (`git push --force`, `git reset --hard`), on dangerous push forms and by default on pushes to a protected branch (`main`/`master` plus your `protected_branches`), and on one class of external mutations — deploys, publishes and remote-state writes (`docker push`, `helm install|upgrade`, mutating `kubectl` verbs, `terraform import`, cloud deploy/remove verbs, `gh api` mutating methods, `npm`/`uv`/`gem`/`twine` publishes, non-GET `curl`/`wget`, `make`/`npm run`/`just` deploy targets, and similar). A flag written as `--flag=value` counts as the flag being present.
- **Auto-rewrite (observational + narrow mutators)** — observational CLI (`git` RO, `ls`/`grep`/`find`/`wc`/…, test runners, linters without write flags, `docker`/`kubectl`/`gh` RO, …) plus a narrow mutator allow-list (`git add|commit|pull|fetch`; `git push` is left alone — the hook returns no verdict on an ordinary push, so the host's own confirmation stays in force and push output is not compressed; package installs left the list and always ask for confirmation). Safety is metachar/exec/fail-open/write-flag rejects (`--fix`, `ruff format`, …), not “read-only only”. No lexer; no `python3`/`aws` auto-rewrite.
- **Exact exit codes** — the original command's exit code is preserved, including `git status` returning `128` outside a repo and `grep` returning `1` for no matches.
- **Diagnostics** — automatic summaries keep masked stderr, including warnings on success. Explicit selectors such as `actx run --failures` still select only the requested information. If masking fails on structured data, actx withholds the affected stream and reports the loss on stderr. If stderr still carries structured data, the warning replaces the withheld stdout instead. In this case a parser can receive plain text in place of a table or JSON. The original exit code is preserved.
- **Lossless filenames** — `git status`, `ls`, and `find` compress the format, not the names.
- **Optional recovery copies** — eligible calls can save their masked streams as JSON under `~/.local/share/actx/tee`. A rotating copy can expire, so automatic size limits keep unique data inline.
- **Hook failures** normally leave the command with the host. A gate failure on an irreversible command requires confirmation (`T6_GATE_ERROR`). Codex, pi and Antigravity block it. OpenCode uses its permission prompt and can throw to block. Malformed input without a command and a host timeout can leave a command unchecked. Hermes registers `fail_closed: true` (see ³). The output safeguards and their limits are described under recovery below.
- **Escape hatch** — `ACTX_BYPASS=1` or a `bypass_commands` entry runs the matching command unfiltered (byte-for-byte except masked secret values), preserving the exit code.
- **Stdlib only** — Python 3.14 standard library. No pip, no brew, no network, no telemetry.
- **Multi-agent** — deterministic hooks and plugins for Claude Code, Codex, Gemini/Antigravity, GitHub Copilot CLI, ZCode, OpenCode, Devin CLI, pi, and Hermes Agent; deterministic security gate for dsh (the dsh platform cannot rewrite tool arguments); rule-based instructions for Grok, Cline, Windsurf, and Cursor.

## Installation

Requirements: **Python 3.14** (macOS or Linux). No third-party packages.

### From source

```bash
chmod +x actx
# Put `actx` on PATH, e.g. symlink into a bin directory:
ln -s "$(pwd)/actx" ~/.local/bin/actx
```

Then install the adapters for the agents you use:

```bash
actx init              # auto-detect installed agents
actx init --agent all  # install for every supported agent
actx init --agent claude
actx init --agent codex
actx init --agent opencode
actx init --agent devin
actx init --agent pi
actx init --agent hermes
actx init --agent dsh
actx init --agent zcode
```

After installation, restart the agent.

### Via curl (release tarball)

```bash
curl -fsSL https://github.com/ampersante/actx/archive/refs/tags/v2.22.1.tar.gz | tar xz
cd actx-2.22.1
bash install.sh
```

Keep the extracted directory — `install.sh` symlinks the `actx` binary from it.

### Via Homebrew

```bash
brew tap ampersante/actx
brew trust ampersante/actx
brew install actx
```

`brew` installs Python 3.14 automatically via the formula dependency.

## Uninstall

Step 1 first — while `actx` is still installed at the same path:

```bash
actx init --agent all --uninstall
actx init --show    # every agent except Cursor should read "not installed"
```

Cursor always shows `manual (cursor)` — that is fine, it was never written to
disk. You will also see a Cursor "nothing to uninstall" line on stderr; that is
expected. If you pasted the section into Cursor UI, remove it there by hand.
Restart the agent(s) before the next step.

Then remove the program:

```bash
rm ~/.local/bin/actx    # symlink install
brew uninstall actx     # instead, if you installed via Homebrew
```

If you installed by adding the `actx` directory to PATH, remove that line from
your shell config instead. If you installed via curl, also delete the extracted
directory.

Then remove user data (these are actx's own directories):

```bash
rm -rf ~/.config/actx ~/.local/share/actx
```

If you cloned `actx`, delete that folder too.

If you moved `actx` after installing, move it back to its original path, run
Step 1, then delete it; otherwise remove the old hooks from the agent config by
hand.

## Usage

```text
actx [--raw] [-v|-vv|-vvv] <command> [args...]
actx run <cmd...>
actx gain [--graph|--history|--daily|--breakdown] [--format json]
actx discover
actx session
actx tracking [on|off|status|clear]
actx rewrite "<command>"      # pure rewriter, no security gate
actx hook [--agent codex|opencode|devin|pi|hermes|dsh] [--payload <json>]
actx init [--agent <name>|all] [--show] [--uninstall]
actx --version
actx --help
```

| Command | Behavior |
|---|---|
| `actx git status` | Branch header and grouped two-column Git status. X is the index and Y is the worktree. Spaces matter. |
| `actx git diff [args]` | Output byte-for-byte except masked secret values |
| `actx git log [args]` | Requested history including commit messages. Use `git log -n 50 --oneline` for a short view. |
| `actx ls [path]` | Directories first, then files, grouped by path |
| `actx grep [args] <pattern> [path...]` | Output byte-for-byte except masked secret values |
| `actx find [args]` | Groups paths by directory |
| `actx wc/head/tail/sort/uniq [args]` | Read-only; output byte-for-byte except masked secret values |
| `actx read <file> [--level minimal]` | Strips full-line comments for known extensions |
| `actx run <cmd...>` | Generic wrapper with repeat collapsing, format detection and optional recovery copies |
| `actx run --digest <cmd...>` | Head+tail with skipped-line count; use for large `python3` output |
| `actx gain` | Savings summary: calls, bytes/≈tokens, %, top categories and strategies |
| `actx gain --breakdown` | Savings composition by compression strategy |
| `actx discover` | Candidates for new filters (frequent passthrough commands) |
| `actx session` | Adoption across sessions |
| `actx insights [--days N] [--top N] [--verbose-commands] [--json]` | Orchestration analytics: repeats, failures, passthrough, suggestions, verbose-command advisor, wave-head adoption |
| `actx tracking on\|off\|status\|clear` | Enable/disable/inspect/clear local analytics |
| `actx git add/commit/pull/fetch` | Narrow mutators (auto-rewritable); success prints a tiny confirmation. `actx git push` still works, but an ordinary `git push` is never auto-rewritten: the hook returns no verdict and the host's own confirmation stays in force |
| `actx git branch [RO flags]` | Branch list / show-current (RO flags only) |
| `actx --raw <command>` | Bypass filtering; output byte-for-byte except masked secret values |
| `ACTX_BYPASS=1 actx <command>` | Run the command unfiltered (no filter, no tee; secret values masked) |

`ACTX_BYPASS=1` disables filtering for that call; adding a command's first token to `bypass_commands` in the config does the same for every call of that command. Everywhere, `-v`/`-vv`/`-vvv` (before the subcommand) control debug output to stderr.

### Examples

```bash
actx git status
actx git diff --stat       # byte-for-byte; --stat is git's own compact form
actx ls src
actx grep "TODO" src/
actx find . -name "*.py"
actx read main.py --level minimal
actx run pytest tests/
actx run --digest python3 parse_data.py   # large parsing output: head+tail
actx insights --json        # orchestration analytics as JSON
actx insights --verbose-commands   # top verbose passthrough heads + suggested compact flags
actx --raw git status      # unfiltered: byte-for-byte except masked secret values
```

`python3` is never auto-rewritten (arbitrary code, not provably read-only). For large `python3` parsing output, use `actx run --digest python3 ...`; the script itself should print compact structured output where possible.

## How it works

```
agent shell call
      │
      ▼
agent adapter (hook / plugin / rules)
      │
      ▼
actx hook [--agent X]   →  deny | ask | allow + "actx <command>" | nothing
      │
      ▼
actx CLI: parse → route → execute (exec-array) → mask and format → optional tee → print → record sizes
      │
      ▼
compact output + original exit code
```

One rewriter is the single source of truth for every adapter. It rewrites simple allow-listed commands (no compounds/lexer) and returns the original command string verbatim with an `actx ` prefix — never rebuilt from tokens.

## Agent integration

Tier-1 hooks (Claude/Codex; Devin, pi, Hermes and dsh do not deliver it) append a compact-flag hint to `additionalContext` on
allow+rewrite verdicts for known verbose forms (e.g. a bare `git log` gets the
`-n` advice); deny/ask verdicts and the Antigravity schema carry no hints, and a
clean command without a rewrite still returns strict no-op. Tier-2 instruction
files get the same conventions as a "Prefer compact flags" block (`actx init`
regenerates it; a broken render degrades to the section without the block).
Known limitations on the Antigravity (gemini) schema: no `additionalContext`
field (agents rely on the Tier-2 block only), and no true "defer" verdict —
`decision` is required, so commands with no actx verdict and no rewrite return
`ask` (the documented defer primitive; it prompts but honors the "Always Allow"
cache). This handoff can run automatically under skip-permissions.

Codex, pi and Antigravity can receive a request that needs a human decision without a reliable way to verify one. In that case actx blocks the whole command, reports the outstanding reasons and suggests a checked alternative when available. A proven exception hands the original command back to the host with its own permissions. Examples include a plain GitHub comment and `sqlite3 -readonly demo.db .schema`. A new package still needs approval. An exact locked install such as `npm ci` can qualify on Codex and pi only when the hook can verify the working directory, installed tool and project inputs. Antigravity retains the installation restriction. For Yarn `install --immutable`, actx checks for a direct Yarn 2–4 CLI distribution. An unidentified launcher or a missing working directory leaves the request protected.

Ordinary `uv run pytest` and `cargo test` remain eligible for compression. Adding a dependency with `uv run --with`, `--with-editable` or `--with-requirements` requires approval. The hook also checks the command inside the wrapper. With an explicit Cargo `--target-dir`, the hook leaves the output directory decision to the client's permissions after checking the command for other risks.

For ordinary live streams such as `docker logs -f demo` and `kubectl get pods --watch`, the hook leaves execution and cancellation to the client. Explicit actx calls still return 125 for commands classified as unsuitable for capture. In compact logs, `  [×N]` represents N consecutive lines. A literal marker or literal escape at the end of a line gains one `  [actx literal]` suffix. Read that line literally after removing the last suffix.

| Agent | Mechanism | Install | Auto-rewrite |
|---|---|---|---|
| Claude Code | PreToolUse JSON hook | `actx init --agent claude` | ✅ deterministic |
| Codex | PreToolUse JSON hook | `actx init --agent codex` | ✅ deterministic¹ |
| Gemini / Antigravity | PreToolUse JSON hook | `actx init --agent gemini` | ✅ deterministic |
| GitHub Copilot CLI | PreToolUse JSON hook | `actx init --agent copilot` | ✅ deterministic |
| OpenCode ≥ 2.0.0 | TypeScript plugin (v2) | `actx init --agent opencode` | ✅ deterministic² |
| Devin CLI | PreToolUse JSON hook (`exec` tool) | `actx init --agent devin` | ✅ deterministic² |
| pi | TypeScript extension | `actx init --agent pi` | ✅ deterministic² |
| Hermes Agent ≥ 0.23.0 | Shell hook (`pre_tool_call`) | `actx init --agent hermes` | ✅ deterministic³ |
| DeepSeek Harness (dsh) 0.2.2-rc.1 | Cordis pre-execute plugin | `actx init --agent dsh` | 🚫 gate-only³ (no rewrite on this platform) |
| ZCode | PreToolUse JSON hook (config hooks) | `actx init --agent zcode` | ✅ deterministic⁴ |
| Grok Build | Rules instruction | `actx init --agent grok` | soft (~70–85%) |
| Cline / Roo | Rules file | `actx init --agent cline` | soft |
| Windsurf | Rules file | `actx init --agent windsurf` | soft |
| Cursor | Printed for manual UI insert | `actx init --agent cursor` | manual |

¹ Codex requires the user to trust the hook once via `/hooks`. With actx ≥ 2.13.1, the security gate runs first, then eligible Git mutators (`git add|commit|pull|fetch`) are left unrewritten so existing native permission rules match the original command. The hook returns no new allow for these commands. An ordinary `git push` gets no verdict from actx on any harness (see the push policy below). Trusted hook definitions are unchanged.

² These adapters call `actx hook --agent <name>` and require actx ≥ 2.13.0. Per harness:

- **OpenCode** checks its own `permission` rules against the command *after* the plugin has rewritten it. So the git mutators (`git add|commit|pull|fetch`) are left unrewritten, and your rules such as `shell:git commit*` still match them. On OpenCode ≥ 2.3 a gate `ask` (e.g. `git push --force`) becomes a real permission prompt carrying the actx reason — the plugin records the verdict by tool-call id in `execute.before` and raises it in `ctx.permission.hook("evaluate")`; `session.permissions: "prompt"` (the default) must stay on. A shell call that reaches the permission hook without a record is asked (`actx verdict missing`), never run silently. On OpenCode 2.0–2.2 there is no permission channel: a gate `ask` falls back to the deny throw. Not covered: user-typed `!cmd`, the `execute` tool (code-mode bridge for catalog/MCP tools), MCP tools.
- **Devin** also checks its rules after the hook. `git add`/`commit`/`pull`/`fetch` are allowed without being rewritten, so a matching `deny` rule of yours still wins. A gate `ask` prompts; `devin -p` rejects it. An ordinary `git push` gets no answer, so Devin's own confirmation prompt applies (`devin -p` rejects it). Mutator forms actx cannot rewrite (`git -C dir push`) also get Devin's default prompt, which `-p` rejects. `~/.config/devin/config.json` (or `$XDG_CONFIG_HOME/devin/config.json`) is merged in place and keeps mode 0600; if it contains comments or an unexpected shape, `actx init` leaves it untouched, exits 1 and prints the entry to add by hand.
- **pi** blocks unresolved confirmations and reports the reason. An ordinary `git push` gets no answer from actx and runs unmodified (pi has no confirmation system). The extension goes to `$PI_CODING_AGENT_DIR/extensions/actx.ts` (default `~/.pi/agent/extensions/actx.ts`). Not covered: user-typed `!cmd`.
- **`git push` on every harness (TK-70).** An ordinary push — destination not protected, no `--mirror`/`--tags`/`--follow-tags`/`--all`/`--branches`/`--prune`/`--delete`/`-d`/`:dst` refspec and no wildcard refspec — gets no verdict from actx: empty output on Claude Code, Codex, ZCode, OpenCode, Devin, pi, Hermes and dsh, and a fallthrough `ask` on Antigravity (the host can auto-approve this handoff). Push output is not compressed on any host: a live probe showed no guarantee that an `updatedInput` without a verdict keeps the host's confirmation window. Forced, bulk and deleting pushes still require confirmation. Codex, pi and Antigravity block unresolved requests.
- **Protected branches.** On Codex, pi and Antigravity the agent can handle consent for a single explicit branch update. The agent must verify the repository and destination, show the commits and get approval for each push. The hook cannot verify consent in chat. If the agent skips that step, the client may run the push without asking. Other clients retain their native confirmation path.
  - The direct form is `git push --no-follow-tags --recurse-submodules=no <remote> <source>:refs/heads/<branch>`. Use the approved commit as the source. The two options can change order and `--no-recurse-submodules` also works. Short targets, extra effects and ambiguous contexts stay protected.
  - The hook needs the client's working directory and exactly one push URL from the system Git's local `remote get-url --push --all` lookup. It does not contact the server or display the URL. It leaves the original command under client permissions. This check cannot verify server hooks, later configuration changes or workflows triggered by the branch.
- In OpenCode and Devin, a rule of yours on an observational command (e.g. `git log*`) no longer matches once actx rewrites it to `actx git log …`.
- Devin with the Tier-2 rules file only (no hook): `devin -p` rejects a rewritten `actx git status` as "requires confirmation"; add an allow rule for `actx *`. Since actx 2.13.0 Devin is wired as a Tier-1 hook instead.

³ Hermes Agent ≥ 0.23.0 and dsh 0.2.2-rc.1 adapters require actx ≥ 2.16.0. Hermes: the `pre_tool_call` hook entry is written through the `hermes config` CLI and the `shell-hooks-allowlist.json` approval is pre-written, for the default profile and each profile named in `hermes_profiles`; an observational rewrite arrives as `{"decision":"modify",…}`, a gate `deny` as `{"decision":"block",…}`, and a gate `ask` as a human approval (`{"action":"approve",…}`) that blocks non-interactive runs. Git mutators and an ordinary `git push` are left unrewritten so Hermes's own rules see the typed command. Unsupported modes: yolo and `approvals.mode: off` bypass the approve gate. dsh: security gate only — the platform deep-freezes tool arguments and never applies `updatedInput`, so actx never rewrites; gate `deny`/`ask` reach the harness as `{kind:"deny"|"ask"}`, and the headless profile turns `ask` into a deny. Not covered: dsh's `terminal_*` tool family; win32 `pwsh` (the name is allowed, no live Windows check).

⁴ The ZCode adapter merges into `~/.zcode/cli/config.json` — a process hook (`type: "process"`, `args: ["hook"]`, no shell) in a `matcher: "Bash"` entry under `hooks.events.PreToolUse`. Config hooks in ZCode are off by default, so install sets `hooks.enabled: true`, which enables every config hook in that file, not only actx (a note goes to stderr when the key was explicitly `false`). No minimum actx version: the base `hook` interface is used, without `--agent`. `actx init --uninstall` removes only the actx handler and leaves `hooks.enabled` in place. If the file is not strict JSON or has an unexpected shape, `actx init` leaves it untouched, exits 1 and prints the entry to add by hand.

### Headless runs

- A blocked command does not fail the run: Claude `-p` and Codex `exec` both exit 0 and report success. The denial is visible only in `permission_denials[]` (Claude JSON output) or in the model's reply (Codex).
- Codex silently runs `exec` without the hook after the hook definition changes, until you trust it again via `/hooks`.
- OpenCode: a user-typed `!cmd` bypasses plugins, so actx neither rewrites nor gates it.

`actx init` merges — it never overwrites your configuration files. `actx init --show` lists status, and `actx init --uninstall` removes only the actx entry.

## Configuration

Created automatically on first run at `~/.config/actx/config.json`:

```json
{
  "tee": {
    "enabled": true,
    "mode": "failures",
    "dir": "~/.local/share/actx/tee"
  },
  "truncate": {
    "max_lines": 500,
    "max_line_chars": 300
  },
  "bypass_commands": [],
  "protected_branches": ["main", "master"],
  "tracking": {
    "enabled": true,
    "history_days": 90
  }
}
```

- `tee.mode`: `failures` (default), `always`, or `never`.
- `bypass_commands`: list of command names (first token) that run unfiltered, e.g. `["git"]`. Environment variable `ACTX_BYPASS=1` bypasses filtering for the current call only.
- `protected_branches`: extra branches a `git push` must protect; always includes `main` and `master` (the list only adds). A missing key, a non-list value or a read error falls back to `["main", "master"]`.
- `github_collaboration` applies to `gh issue` and `gh pr` create, comment, edit and close in Codex, pi and Antigravity. The default `autonomous` can defer simple creation or a new comment to the host. For a PR, supply an explicit existing head to avoid an implicit push. Replacing text, closing, file input and ambiguous options stay protected. `ask` requires verified confirmation and `disabled` blocks these operations. An invalid setting grants no exception. An alternate spelling or single typo in this key is treated as ambiguous. Other extension keys are preserved.
- A size limit can trigger a recovery copy. Each copy needs both complete masked streams within 10 MiB each. A failed or oversized copy leaves the safe output inline.
- Recovery files use unique names in the tee directory. Only the most recent 100 are retained. Content routes skip tee. If masking fails on a machine-readable stream, actx withholds the unsafe stream and skips the incomplete copy. For a read-only SQL query with ambiguous column boundaries, request one result per invocation in CSV with headers (for example, `psql --csv` instead of `psql -A`). actx never retries the command automatically. A write may already have succeeded.

## Analytics

Tracking is local and on by default. For observed calls, `~/.local/share/actx/history.db` stores the following fields.

- `command_text` holds up to 4096 characters of arguments joined with spaces. Original shell quoting is lost. This can include private paths and arguments, even when output looks harmless. Sensitive output or a masking failure suppresses this field.
- The command hash and `category` (the first token, possibly a path) remain even when the text is empty.
- `strategy` — which compression path ran (`git.status`, `git.diff`, `ls`, `grep`, `read`, `test`, `passthrough`, …);
- `bytes_before/after`, exit code, timestamp.

The directory is `0700` and the database is `0600`, so only your user can read it.

Views:

- `actx gain` reports smaller, larger and equal outputs. Gross savings count reductions only. Net savings subtract growth. The legacy JSON fields `total_saved_bytes`, `saved_bytes`, `estimated_tokens` and percentages use gross savings. The token estimate divides bytes by four. Actual model tokens are unknown.
- `actx gain --breakdown` — full composition by strategy.
- `actx gain --graph|--history|--daily` and `--format json`.
- `actx discover` / `actx session`.
- `actx insights [--days N] [--top N] [--json]` — orchestration analytics: repeated calls, failures, passthrough candidates, and conservative suggestions.
- `actx insights --verbose-commands` — top passthrough heads by raw output volume with a suggested compact-flag convention (from the shared conventions table; heads without a convention show no advice). Reports are head-level: `command_text` never appears in the advisor.
- `actx insights` shows routing and actual size changes for supported heads. The legacy JSON fields `compressed` and `adoption_pct` measure use of filtered routes. Equal-size results count as unchanged. Adoption excludes exits 124 and 125. Repeated calls, failures and suggestions can display stored arguments. Treat these reports as private.

Reports compare recorded sizes. The baseline is the captured child output, which may already reflect modified options such as porcelain status. The size of an unmodified run is unknown. New CLI measurements include bytes written on both streams, hints and recovery links. Old rows may omit diagnostics and carry no measurement version. Historical delivery to the agent is unknown even in a recent selection.

Control:

- `actx tracking off` / `on` — persist the switch in config (`tracking.enabled`).
- `ACTX_TRACKING=0 actx ...` — disable for one call, overriding config.
- `actx tracking status` — show state, db path, and call count.
- `actx tracking clear` — delete the database.
- Rows older than `tracking.history_days` (default 90) are pruned on write; set `0` to keep forever.

Commands outside actx, disabled tracking, synthetic refusals, internal timeouts and in-process listings without child output do not provide new size observations. Failed commands with captured output can contribute to growth. Storage errors can leave gaps.

Failed cloud-CLI calls print an advisory stderr hint (auth: run login manually; rate limit: retry with a pause) — advisory only: exit codes are never altered, the hint never enters tee files, and contextual forms only (`HTTP 401`, `rate limit`) are matched, so a failing test line like `assert response.status_code == 429` never triggers one.

## Safety

- **Deterministic L7 Security Gatekeeper**: Intercepts shell commands in PreToolUse hooks before execution. Blocks credential access (`.env`, `~/.ssh/id_rsa`, AWS/GCP keys, Keychain), network exfiltration, pipe-to-interpreter, OS mutation (`rm -rf /`), and insecure package registries. Requires confirmation on destructive git commands.
- No `shell=True`, `os.system`, `eval`, or `exec` anywhere — every subprocess is an exec-array.
- Auto-rewrite follows the allow-list; the rewriter rejects shell metacharacters, pipes, redirects, command substitution, and write flags (`--fix`, `format`, …).
- No project configs are read; adapters write only to global user files.
- No network calls, accounts, or telemetry.

## Development

Run the full test suite (stdlib `unittest` only):

```bash
python3 -m unittest discover tests
```

The suite covers the rewriter security boundary, hook E2E, all filters, adapter installation, an AST security scan, the bypass escape hatch, lazy-import guards, and performance targets.

## Non-goals

- Windows
- Lexer / compound-command rewrite; `python3` or `aws` auto-rewrite
- Broad mutator auto-rewrite beyond the narrow allow-list
- Remote telemetry

## Releasing

1. Bump `VERSION` in `actx_lib/cli.py`, commit, and tag:

   ```bash
   git add actx_lib/cli.py
   git commit -m "Bump version to X.Y.Z"
   git tag vX.Y.Z
   git push origin master
   git push origin vX.Y.Z
   ```

2. The `update-tap` workflow updates the tap formula automatically when the
   tag is pushed (`.github/workflows/update-tap.yml`). It needs a PAT with
   `contents: write` on `ampersante/homebrew-actx`, stored in the `actx`
   repo as the secret `TAP_PAT` (Settings → Secrets and variables → Actions).

   Manual fallback: edit `Formula/actx.rb` in `ampersante/homebrew-actx`,
   set the tag URL and sha256, then push.

3. Update installed copies:

   ```bash
   brew update
   brew upgrade actx
   ```

`brew update` takes no arguments — `brew update <tap>` does not refresh a
single tap in current Homebrew.

## License

MIT. See `LICENSE`.
