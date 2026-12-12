# Room Manager & Coordinator — CLI & Operational Recipes

On-demand CLI, bridge, recovery, and JSON recipes for [`room-manager/SKILL.md`](SKILL.md),
[`room-manager/rules/`](rules/routing-ladder.md), and [`coordinator/SKILL.md`](../coordinator/SKILL.md).

## 1. `scripts/kovo-dispatch.mjs` Recipes (Claude Opus + Codex Tiers)

Callers pass pure data only — **never hand-write SSH / scp / git-bundle / worktree commands** for a dispatch.

```bash
# Tier 1 Implementation / tests / refactors (own worktree + branch agents/<stream>; remote commits pull back;
# auto-merges by default — pass --hold to leave unlanded)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" \
  --title "<= 8 plain words" --why "<= 15-word purpose" [--hold]

# Codebase research / forensics / architecture lookups (read-only: Read,Grep,Glob; --out written locally)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --out "$OUT"

# Read-only seam audit of an unmerged branch (research/review only; local detached worktree of <ref> + <ref>.diff vs main, removed on exit)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --audit-branch agents/c<N>-cutover --out "$OUT"
#   --dag: per-job "auditBranch": "<ref>" (not combinable with --target-mirror)

# Live ops: SSH w1..w3 / Docker / SQLite / VM / verify-flip-gates.sh / ~/foundry/scripts/arena-cluster-race.mjs
# (Bash,Read,Grep,Glob — no Edit/Write, ALWAYS local, current checkout, no commits; never merges, incompatible with --kernel-review)
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode ops --out "$OUT"

# Independent R3-05 kernel review in a FRESH Opus session (read-only; run from branch worktree)
node scripts/kovo-dispatch.mjs --stream "review-$STREAM" --prompt-file "$BRIEF" --mode review --out "$OUT"

# Parallel wave / DAG: ONE background task, ONE summary table (implement jobs auto-merge via the ONE coalescing merge train by default; --hold / "hold": true opts out)
node scripts/kovo-dispatch.mjs --dag jobs.json [--hold] [--timeout-sec 5400] [--append-window-sec 1800]
#   jobs.json = [{"stream","promptFile","model"?: "opus"|"fable"|"sol"|"sol-fast"|"sol-6"|"sol-61"|"astra","serviceTier"?,
#                 "mode"?: "implement"|"research"|"review"|"ops","out"?,"lease"?,"dependsOn"?,"hold"?,"title"?,"why"?}]
#   or {"title": "<wave title>", "jobs": [...]} (or --wave-title "<str>")

# Dynamically append background coding/repair streams into an already-running --dag (<200ms sync, zero extra background task/wakeup):
node scripts/kovo-dispatch.mjs --append latest --stream "$SLUG" --prompt-file "$BRIEF" [--any-room] [--no-auto-chain] [--dry-run]
node scripts/kovo-dispatch.mjs --append latest --dag extra.json [--any-room] [--no-auto-chain] [--dry-run]
#   latest resolves only to the newest live --dag of the same repo and owner room (KOVO_ROOM_ID, then PINO_ROOM, else default);
#   --any-room widens across rooms (and matches pre-room-scoping runs with no owner room); explicit --append <run-id> always works.
#   --append-window-sec <sec> (default 1800 / 30m; 0 disables); errors: DAG_APPEND_CLOSED, DAG_APPEND_NOT_RUNNING.
#   Omit NotificationTimeoutSeconds: 600 (or raise to match real timeout) on kovo-dispatch.mjs / run-babysitter.mjs calls.

# Codex tiers (verified against codex-cli 0.174; every call passes tier + effort explicitly; auto-merges by default, --hold opts out):
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-fast [--hold]  # default Tier 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-6    [--hold]  # Tier 3 / rush 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol      [--hold]  # rush Tier 1
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode research --model sol --out "$OUT"
#   argv: codex exec --ephemeral --json -m gpt-6.2-sol -c service_tier="ultrafast" -c model_reasoning_effort="high" ...
#         (sol-fast: service_tier="fast"; sol-6: -m gpt-6-sol -c service_tier="fast" ... -c daybreak=true)
#   --service-tier fast|ultrafast|priority overrides the alias default (gpt-6-sol / gpt-6.1-sol reject ultrafast).
```

- **Activity-panel labels:** ALWAYS pass `--title "<= 8 plain words" --why "<= 15-word purpose"` (or per-job `"title"`/`"why"` in `--dag`).
- **Codex CLI backend (`scripts/lib/dispatch-codex.mjs`):** `--model sol` (`sol-62`) = `gpt-6.2-sol` `ultrafast`; `sol-fast` = `gpt-6.2-sol` `fast`; `sol-6` = `gpt-6-sol` `fast` + `-c daybreak=true`; `sol-61` = `gpt-6.1-sol` `priority`; `astra` = `gpt-6.2-astra` `priority`; any `gpt-6.<n>-*` passes through on `priority`. Modes: `research` (`read-only`), `ops` (`workspace-write` + network), `implement` (`workspace-write` on `agents/<stream>`, host commits clean diff), **`review` rejected** (R3-05 Opus pin). Always pinned **local** (never remote pool nodes, even under `--pool auto|remote` — mixed `--dag --pool remote` splits Codex jobs into a sibling local plan because Daybreak Blue hardware-key attestation requires local auth and `~/.codex/auth.json` is never placed on workers); skips Claude quota gate; non-zero exit → next ladder tier (keep hardware-key / auth failures distinct from safety stops). `--dry-run` prints `backend: "codex"`, `expectedModel`, `serviceTier`, `reasoningEffort`, `daybreak`, `codexArgv`.
- **Pool & flags:** `--dag` is canonical (`--batch` deprecated alias). `--pool auto` (default; `local` under CI / `KOVO_POOL_OFF=1`) | `local` | `remote`. Existing local `agents/<stream>` pins to `local` (resume in place). `implement` jobs auto-merge on exit `0` through the ONE coalescing merge train (`scripts/lib/merge-train-queue.mjs`) by default (`research`/`review`/`ops` and `--dry-run` never merge); opt out for staged or held branches with `--hold` (CLI) or `"hold": true` (per DAG job; `--auto-merge` and `"autoMerge": true` still parse as backwards-compat no-ops). Kernel lane is unchanged: kernel diffs still require `--allow-kernel --kernel-review` (R3-05 pre-merge review still blocks; `--allow-kernel` alone fails `KERNEL_REVIEW_REQUIRED` unless `--hold`). `--dry-run` prints the full JSON plan without spawning.

## 2. Bridge Internals & Per-Worker Memory Caps (`scripts/dispatch-worker.mjs`)

- **Fallback kill-switches injected into `claude` env:** `CLAUDE_CODE_NO_MODEL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1`; never passes `--fallback-model`; prompt on stdin.
- **Mode flags:** `implement` → `--permission-mode bypassPermissions`; `review` → `--safe-mode --tools "Read,Grep,Glob"`; `research` → `--safe-mode --tools "Read,Grep,Glob,Agent"` + read-only `explorer` agent (skips Worker Velocity preamble & ~26k hook/CLAUDE.md cache overhead); `ops` → `--permission-mode bypassPermissions --tools "Bash,Read,Grep,Glob"` (no Edit/Write). All add `--no-session-persistence --model opus --output-format stream-json --verbose`.
- **Out-of-repo research/ops handoffs:** `--mode research` / `--mode ops` write `.kovo-handoff.json` to `$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR` (default `$TMPDIR/kovo-research-handoffs/<repo>-<ts>-<pid>.kovo-handoff.json`); worker-registry key `research:<stream>:<pid>`.
- **Live `stream-json` watchdog rejects:** any silent downgrade (`claude-opus-4-8`, `sonnet`, `haiku`, or any id other than pinned `claude-opus-5-5` / `claude-fable-5-2`), `safety_stops > 0`, `is_error`, refusal stops, `usage.fallback_credit != null`, or non-zero exit / missing result frame. Kills `claude` (`SIGTERM` → `SIGKILL`), leaves worktree untouched, writes `.kovo-handoff.json` (never commit it). On remote `exit 42`, rescues WIP commit back to `agents/<stream>` and prints `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 … worktree=<path> handoff=<path> log=<path>`.
- **Per-worker memory cap:** each worker child (`claude` / OpenCode fallback) runs inside `systemd-run --user --scope` (`kovo-worker-<branch>-<ts>-<pid>`) under `kovo-workers.slice` with `MemoryMax` = `18G` on >= 64 GiB hosts else `12G` (`KOVO_WORKER_MEM_MAX`, or `dispatch-worker.mjs --mem-tier heavy` = `32G` for benchmark/VM/dogfood — `kovo-dispatch.mjs` does not accept `--mem-tier`) and `MemorySwapMax=0`; slice caps all workers at `48G` local / `56G` headless (`KOVO_WORKERS_MEM_MAX`). `status=oom exit=137` = memory-cap kill, **not** model failure: **never** escalate to Gemini Neon; split task or re-run with `KOVO_WORKER_MEM_MAX=32G` / `dispatch-worker.mjs --mem-tier heavy`. Every DONE line logs `mem_peak=<bytes|-> mem_cap=<size|off>`. `KOVO_WORKER_MEM_CAP=0` opts out; no user bus (CI/macOS) warns once.

## 3. Tier 5 OpenCode Fallback & Manual Worktree Recovery

Triggered ONLY when Tier 4 Gemini Neon hits a content-safety block on that stream:

```bash
node scripts/dispatch-worker.mjs --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
```

Runs `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived` on the same preserved worktree (never commit `.kovo-handoff.json`; `--mode research` prefixes a read-only directive).

**Manual recipe (native worker content-safety block):** triggers are `A response attempt was blocked by content safety filters`, a `[blocked]` board post, or an immediate drop to `waiting` with zero output after reading security/testing/truth files. Do NOT inspect the file or edit in the host thread; do NOT retry the blocked worker:

1. Record any committed SHA, then `swarm(action="kill", name="<worker>")`.
2. Reuse the preserved worktree if `.kovo-handoff.json` exists; otherwise create an isolated worktree (symlink gitignored `node_modules` if tests need it, and remove the symlink before committing):
   ```bash
   WT="${XDG_CACHE_HOME:-$HOME/.cache}/opencode-wt/<stream>"
   mkdir -p "$(dirname "$WT")"
   git -C <repo> worktree add -b "opencode/<stream>" "$WT" HEAD
   ```
3. Run OpenCode headlessly in the background (`WaitMsBeforeAsync: 500`, `NotificationTimeoutSeconds: 600`; zero secrets, strict disjoint lease):
   ```bash
   cd "$WT" && opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived --title "<stream>" \
     "Task: <concise objective>. Strict file lease (edit ONLY these): <files>. Run <targeted tests> and <repo gate>. Commit cleanly on this branch (do NOT push) and print the commit SHA, changed files, and test summary."
   ```
4. Once the main checkout is idle (no active `inherit` verifier), verify `git diff --stat HEAD..opencode/<stream>`, merge via `scripts/merge-stream.sh opencode/<stream>`, then `git worktree remove --force "$WT" && git branch -d "opencode/<stream>"`.

## 4. Cadence, Merge Train, Greening, Babysitter & Lease Recipes

```bash
# Push main via local keyring credential helper (never print/store tokens; legacy ~/.config/guardian-git/github.pat,
# app vault $KOVO_DATA_DIR/credentials/github.pat, opt-in ~/.config/kovo-fixtures/github.pat, and
# ~/.config/guardian-fixtures/*.key all stay local-only — see .agents/skills/pool-onboarding/SKILL.md)
git -c credential.helper='!gh auth git-credential' push origin main

# Batch merge train (multi-branch wave)
node scripts/merge-queue-daemon.mjs --once --push --cleanup-worktrees --branches <b1>,<b2>,…

# Cluster red merged-tree gate / Opus BLOCKED_OPUS_REVIEW into disjoint leased micro-repairs + serialized ratchet
node scripts/kovo-dispatch-greening.mjs --gate-log <gate.log> [--opus-json <p0.json>] \
  --out <dag.json> [--base-ref agents/c<N>-cutover]
node scripts/kovo-dispatch.mjs --dag <dag.json> [--target-branch agents/c<N>-cutover]

# Babysit every long run (multi-cell benchmark, ~/foundry/scripts/arena-cluster-race.mjs, ~/foundry/scripts/oss-dogfood-vm.sh, ~/foundry/scripts/kovo-bench.ts)
node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <command>

# Live multi-tool provider canary before wide matrices (<60s)
node scripts/preflight-provider-canary.mjs

# Active velocity watchdog on suspected slowdown or stall
node scripts/velocity-watchdog.mjs --scan-once --json
# If any signal fires: rerun with --triage (gpt-6.2-sol ultrafast -> automatic opus fallback)

# Recall pre-compaction room history before acting or re-asking Will
node ~/dev-aux/priorities/bin/agy-recall.mjs --room <room> "<query>"
```

**Autonomous lease file (`${KOVO_STATE_DIR:-~/.config/kovo}/autonomous-lease.json`, outside repo):**

```jsonc
{
  "goal": "...",
  "untilIso": "<ISO8601>",
  "spendCapUsd": 40,
  "goalMet": false,
  "nextQueue": ["<bottleneck 1>", "<bottleneck 2>", "<bottleneck 3>"],
}
```
