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

# Small host-plumbing job on Opus (mechanical non-kernel work defaults to Codex sol: rules/routing-ladder.md)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --no-pre-enqueue-check [--hold]

# Codebase research / forensics / architecture lookups (read-only: Read,Grep,Glob,Agent; --out written locally)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --out "$OUT"

# Read-only seam audit of an unmerged branch (research/review only; local detached worktree of <ref> + <ref>.diff vs main, removed on exit; fails with LOCAL_POOL_DISABLED where local is parked: use --pool remote and --attach the diff)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --audit-branch agents/c<N>-cutover --out "$OUT"
#   --dag: per-job "auditBranch": "<ref>" (not combinable with --target-mirror)

# Live ops: SSH w1..w3 / Docker / SQLite / VM / verify-flip-gates.sh / ~/foundry/scripts/arena-cluster-race.mjs
# (Bash,Read,Grep,Glob — no Edit/Write, local current checkout (remote if the pool registry parks `local`), no commits; never merges, incompatible with --kernel-review)
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode ops --out "$OUT"

# Manual extra kernel review in a FRESH Opus session (read-only; run from branch worktree). Normal landings need none: --kernel-review reviews the branch before it is enqueued
node scripts/kovo-dispatch.mjs --stream "review-$STREAM" --prompt-file "$BRIEF" --mode review --out "$OUT"

# Parallel wave / DAG: ONE background task, ONE summary table (auto-merge and `--hold` as above)
node scripts/kovo-dispatch.mjs --dag jobs.json [--hold] [--timeout-sec 5400] [--append-window-sec 1800]
#   jobs.json = [{"stream","promptFile", …}] or {"title","jobs":[…]}; full key list: `kovo-dispatch.mjs --help` (--dag) / JOB_KEYS.

# Dynamically append background coding/repair streams into an already-running --dag (<200ms sync, zero extra background task/wakeup):
node scripts/kovo-dispatch.mjs --append latest --stream "$SLUG" --prompt-file "$BRIEF" [--any-room] [--no-auto-chain] [--dry-run]
node scripts/kovo-dispatch.mjs --append latest --dag extra.json [--any-room] [--no-auto-chain] [--dry-run]
#   latest resolves only to the newest live --dag of the same repo and owner room (KOVO_ROOM_ID, then PINO_ROOM, else default);
#   --any-room widens across rooms (and matches pre-room-scoping runs with no owner room); explicit --append <run-id> always works.
#   --append-window-sec <sec> (default 1800 / 30m; 0 disables); errors: DAG_APPEND_CLOSED, DAG_APPEND_NOT_RUNNING.
#   kovo-dispatch.mjs / run-babysitter.mjs calls: omit NotificationTimeoutSeconds (or set it to the real timeout), never a fixed 600.

# Codex tiers (effort `high` built in; `--effort` is Claude-only; standard tier unless `--service-tier`):
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-fast [--hold]  # default Tier 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-6    [--hold]  # Tier 3 / rush 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol      [--hold]  # rush Tier 1
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode research --model sol --out "$OUT"
```

- **Codex CLI backend (`scripts/lib/dispatch-codex.mjs`):** `--model sol` (`sol-fast` = legacy alias) = `gpt-6.2-sol`; `sol-6` = `gpt-6-sol` + `-c daybreak=true`; `sol-61` = `gpt-6.1-sol`; `astra` = `gpt-6.3-astra`; any `gpt-6.<n>-*` passes through. All Codex aliases use the standard (non-fast) tier by default; `--service-tier fast` (or `priority` | `flex`) is an explicit opt-in. Modes: `research` (`-s read-only`), `ops` and `implement` (`--yolo`; implement runs on `agents/<stream>` and the host commits the clean diff), **`review` rejected** (R3-05 Opus pin). Placed local when the local node is `codexAttested` (the default), else over SSH on attested remote nodes; no attested node → `CODEX_AUTH_MISSING` (`CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE` when `local` is parked) (`~/.codex/auth.json` is never copied or synced to workers); skips Claude quota gate; non-zero exit → next ladder tier (keep hardware-key / auth failures distinct from safety stops).
- **Keep progress visible:** run a dispatch as a background task whose output goes straight to its log file. Never pipe it through `tail`, `head` or another filter that prints only at the end, because that hides `POOL_WAIT` (waiting for a free worker). Never wrap it in an outer `timeout`: a busy pool can queue a job for many minutes, and the kill looks like a failed job. Use `--timeout-sec` to limit the job itself.
- **Pool & flags:** `--pool auto` (default; `local` under `KOVO_POOL_OFF=1`) | `local` | `remote`. When `compute-pool.json` disables `local` (devbox), `--pool local` fails closed (`LOCAL_POOL_DISABLED`): use `--pool remote` + `--attach`. An existing clean `agents/<stream>` resumes remotely from its tip; uncommitted local edits, an unresolvable tip or `--pool local` pin it to `local`. `implement` jobs auto-merge via `scripts/lib/merge-train-queue.mjs` unless `--hold` / `"hold": true`; kernel diffs need `--allow-kernel --kernel-review` (details: `--help`).

## 2. Bridge Internals & Per-Worker Memory Caps (`scripts/dispatch-worker.mjs`)

- **Fallback kill-switches injected into `claude` env:** `CLAUDE_CODE_NO_MODEL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1`; never passes `--fallback-model`; prompt on stdin.
- **Mode flags:** `implement` → `--permission-mode bypassPermissions`; `review` → `--safe-mode --tools "Read,Grep,Glob"`; `research` → `--safe-mode --tools "Read,Grep,Glob,Agent"` (built-in subagents only, no velocity preamble); `ops` → `--permission-mode bypassPermissions --tools "Bash,Read,Grep,Glob"` (no Edit/Write). All add `--strict-mcp-config --no-session-persistence --model <pinned> --effort <e> --output-format stream-json --verbose`.
- **Out-of-repo research/ops handoffs:** `--mode research` / `--mode ops` write `.kovo-handoff.json` to `$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR` (default `$TMPDIR/kovo-research-handoffs/<repo>-<ts>-<pid>.kovo-handoff.json`); worker-registry key `research:<stream>:<pid>`.
- **Live `stream-json` watchdog rejects:** any silent downgrade (`claude-opus-4-8`, `sonnet`, `haiku`, or any id other than the job's pinned model (`claude-opus-5-6` or `claude-fable-5-2`)), `safety_stops > 0`, `is_error`, refusal stops, `usage.fallback_credit != null`, or non-zero exit / missing result frame. Kills `claude` (`SIGTERM` → `SIGKILL`), leaves worktree untouched, writes `.kovo-handoff.json` (never commit it). On remote `exit 42`, rescues WIP commit back to `agents/<stream>` and prints `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 … worktree=<path> handoff=<path> log=<path>`.
- **Per-worker memory cap:** each worker child (`claude` / OpenCode fallback) runs inside `systemd-run --user --scope` (`kovo-worker-<branch>-<ts>-<pid>`) under `kovo-workers.slice` with `MemoryMax` = `18G` on >= 56 GiB hosts else `12G` (`KOVO_WORKER_MEM_MAX`, or `dispatch-worker.mjs --mem-tier heavy` = `32G` for benchmark/VM/dogfood — `kovo-dispatch.mjs` does not accept `--mem-tier`) and `MemorySwapMax=0`; slice uses proportional `kovo.slice` caps (host RAM minus the role reserve, `scripts/lib/worker-memcap-proportional.mts`; `KOVO_WORKERS_MEM_MAX`). `status=oom exit=137` = memory-cap kill, not a model failure ([`rules/routing-ladder.md`](rules/routing-ladder.md#guardrails--non-escalations)). Every DONE line logs `mem_peak=<bytes|-> mem_cap=<size|off>`. `KOVO_WORKER_MEM_CAP=0` opts out; no user bus (CI/macOS) warns once.

## 3. Tier 5 OpenCode Fallback & Manual Worktree Recovery

Implement jobs reach OpenCode automatically after `neon` (`AUTO_ESCALATE`); to force it manually: `node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model opencode`. Direct bridge (debug only):

```bash
node scripts/dispatch-worker.mjs --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
```

Runs `opencode run --format json -m opencode-go/deepseek-v4.1-flash --auto --archived` on the same preserved worktree (never commit `.kovo-handoff.json`; `--mode research` prefixes a read-only directive).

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
# Push main (`@merge-ops` / non-`~/guardian` rooms only) via local keyring credential helper (never print/store tokens; legacy ~/.config/guardian-git/github.pat,
# app vault $KOVO_DATA_DIR/credentials/github.pat, opt-in ~/.config/kovo-fixtures/github.pat, and
# ~/.config/guardian-fixtures/*.key all stay local-only — see .agents/skills/pool-onboarding/SKILL.md)
git -c credential.helper='!gh auth git-credential' push origin main

# Enqueue verified branch (`@merge-ops` / `@meta-agent-docs-skills`; coordinator uses `scripts/merge-stream.sh`)
node scripts/lib/merge-train-queue.mjs enqueue --branch <b>   # per branch
# Drain the merge train — `@merge-ops` only; coordinator rooms never run merge-queue-daemon.mjs
node scripts/merge-queue-daemon.mjs --drain --push

# Cluster red merged-tree gate / Opus BLOCKED_OPUS_REVIEW into disjoint leased micro-repairs + serialized ratchet
node scripts/kovo-dispatch-greening.mjs --gate-log <gate.log> [--opus-json <p0.json>] \
  --out <dag.json> [--base-ref agents/c<N>-cutover]
node scripts/kovo-dispatch.mjs --dag <dag.json> [--target-branch agents/c<N>-cutover]

# Babysit every long run (rules/proactive-reflexes.md #10)
node scripts/run-babysitter.mjs [--nodes <w1,w2>] [--out <incident.json>] -- <command>

# Live multi-tool provider canary before wide matrices (<60s) — `@foundry-warm-farm-ops` only
node scripts/preflight-provider-canary.mjs

# Velocity watchdog — `@qa-bug-hunt-hygiene-ops` only; coordinator rooms hand it the stalled DAG id instead
node scripts/velocity-watchdog.mjs --scan-once --json
# If any signal fires: rerun with --triage (gpt-6.2-sol standard tier -> automatic opus fallback)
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
