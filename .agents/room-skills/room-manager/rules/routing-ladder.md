# 5-Tier Routing Ladder & Rush Fast-Lane

Every non-trivial task — implementation, tests, refactors, user docs, codebase research/forensics, live ops, and reviews — starts at its lane's Tier 1 via `scripts/kovo-dispatch.mjs` (CLI flags: [`../recipes.md` §1](../recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers)). **Every fallback is non-sticky** (the next task resets to Tier 1). Each escalation reuses the **same `--stream`** on the **preserved `agents/<stream>` worktree** (never commit `.kovo-handoff.json`). Implement jobs walk this ladder automatically (`AUTO_ESCALATE`; `--no-auto-escalate` / `"autoEscalate": false` opts out); code/test/gate failures and `research`/`ops` never escalate (`review` takes only the Tier-1.5 cyber hop).

## Default ladder (general tasks, including kernel / security-adjacent)

- **Tier 1:** Claude Opus (`claude-opus-5-6`). **Escalate when:** Opus exits `42` (`genuine-safety-stop` → Tier 1.5 when cyber env present; refusal/downgrade), quota exit `3` or capacity (skip Tier 1.5 → Tier 2). **Dispatch:** `node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF"` (default `--model opus`; `opus-56` is a synonym; `--model fable` for read-only).
- **Tier 1.5:** Claude Cyber Proxy (`--model opus-cyber` → `claude-opus-5-6`; `--model fable-cyber` → `claude-fable-5-2`; same `ANTHROPIC_BASE_URL` as `~/.config/kovo/anthropic-env.sh`). **Escalate when:** `opus-cyber` hits `429`/quota or `~/.config/kovo/anthropic-cyber.env` is absent → `sol-fast → sol-6 → neon → opencode`; `fable-cyber` stops there (fable is off-ladder). **Dispatch:** Automatic **only** from Tier 1 regular `opus` (`fable` for read-only) on `genuine-safety-stop` `exit=42` when `~/.config/kovo/anthropic-cyber.env` exists; never on quota (`exit 3`), capacity or test failures.
- **Tier 2:** Codex `gpt-6.2-sol`, effort `high`, standard tier (opt-in `--service-tier fast`). **Escalate when:** Codex exits non-zero (quota, failure, `codex-turn-failed`) or refuses. **Dispatch:** same command + `--model sol-fast`.
- **Tier 3:** Codex `gpt-6-sol`, effort `high`, `daybreak=true`, standard tier (opt-in `--service-tier fast`). **Escalate when:** Codex exits non-zero or refuses. **Dispatch:** same command + `--model sol-6`.
- **Tier 4:** Gemini Neon (`gemini-4-neon-high`). **Escalate when:** Neon hits a content-safety block. **Dispatch:** `swarm(action="add", model="gemini-4-neon-high")` or `node scripts/kovo-dispatch.mjs --stream "$S" --model neon --prompt-file "$BRIEF"` on preserved worktree; requires an Opus `exit=42` `.kovo-handoff.json` with failed `sol-fast` + `sol-6` `codexAttempts` ([`gemini-workers.md`](gemini-workers.md)).
- **Tier 5 (final):** OpenCode (`opencode-go/deepseek-v4.1-flash`). **Dispatch:** `--model opencode` on the same `--stream` (reached automatically after `neon`; `AUTO_ESCALATE`) or manual worktree recovery ([`../recipes.md` §3](../recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery)).

- **Mechanical non-kernel PRs → Codex `sol`:** scripts, test fakes, CLI wiring, and static guards default to Codex `--model sol` (local or a `codexAttested` node) with no pre-merge LLM review (CI plus the async post-merge Opus review only). Kernel diffs keep R3-05.
- **Kernel-review model:** Gemini Neon High, Opus when Neon cannot run (`--review-model opus` pins Opus) → [`review-models.md`](review-models.md)
- **Regular `opus` before `opus-cyber`, always:** rooms, reviews, council seats other than Seat 1, trajectory audits and every audit lens use regular `--model opus` / `fable` (`10×` quota). `opus-cyber` / `fable-cyber` are only the reactive fallback after a `genuine-safety-stop` `exit=42`: implement and review jobs take the Tier-1.5 hop automatically, and a `research` job that stops is re-run by hand with `--model opus-cyber`. Never request cyber tiers up front; multi-job `--dag` batches that do are refused with `PROACTIVE_CYBER_OPT_IN_REQUIRED` unless `--allow-proactive-cyber` is passed, and rooms do not pass it, except for single-call `--model opus-cyber-56 --mode research` jobs (council Seat 1 `c<N>-opus`, design-jam Step 2.5, the trajectory-audit pre-dispatch falsification critic), which dispatch refuses without it. The one other up-front cyber request is the `--model opus-cyber --mode research` false-negative hunt in [`dual-model-recall-audit`](../../dual-model-recall-audit/SKILL.md): one job per slice, by hand or from the automatic runner (`"allowProactiveCyber": true` per job; a lone job needs no opt-in).
- **One Opus model:** `opus` runs `claude-opus-5-6` in every mode and kernel lane (`opus-56` is an accepted synonym), and both Opus cyber tiers run the same model (pinned by `KOVO_CYBER_OPUS56_MODEL`). Audits and councils keep their cross-family check ([`review-models.md`](review-models.md)).

## Direct Gemini dispatch (`scripts/lib/dispatch-agy.mts`)

Claude-hosted rooms and scripts can call Gemini directly through the same dispatcher without `swarm`:

```bash
node scripts/kovo-dispatch.mjs --stream <slug> --model neon-low|neon-medium|neon|neon-xhigh|carbon --mode research|ops|implement --prompt-file <f>
```

- **Effort per alias:** `neon-low|neon-medium|neon|neon-xhigh` = `gemini-4-neon` at `low|medium|high|xhigh`; `carbon` = `gemini-4-carbon` `high`; any `gemini-*` ID passes through at `high`.
- **Claude-hosted agent-docs delegation:** Neon `implement` `--dag` jobs per [`agent-docs-authorship.md`](agent-docs-authorship.md).
- **`agy` execution:** `agy … --print=<prompt>` (`research`: default mode + read-only `--settings`; `ops`/`implement`/`review`: `--mode auto --dangerously-skip-permissions`), placed by `scripts/lib/agy-node-registry.mts` (a pinned session waits only for its own node; a new one waits for every signed-in remote node whose account keeps its quota buffer, and the first with room takes it, in machine order, then quota order; the pin is written only then; local when no remote node qualifies); no Claude quota lane; Claude-only `--effort` is rejected.
- **Mode rules & implement guardrail:** see [`gemini-workers.md`](gemini-workers.md).

## Rush / fast-lane (operator in a rush or pushing for speed)

Order: **(1)** Codex `--model sol` (`gpt-6.2-sol`, effort `high`, standard tier; `--service-tier fast` on explicit opt-in) → **(2)** Codex `--model sol-6` → **(3)** Claude Opus → **(4)** Gemini Neon (needs the Opus `exit=42` handoff plus failed `sol-fast` + `sol-6` `codexAttempts`) → **(5)** OpenCode. Manual: `sol` jobs never auto-escalate — re-dispatch the same `--stream` one rung down.

- **Scope & neutral framing:** applies to non-kernel implementation, research, codebase/JSON debugging, and non-security `--mode ops` (placed via `--pool auto`; `--mode ops` runs on `local`, or on a remote node when the pool registry parks `local`). Frame briefs in neutral systems-engineering/QA terms; an `exit 42` or refusal on an earlier stream never skips `sol` on a new non-security task.
- **Canary / race / `--prove`-transcript ops exception:** live `recall-canary.mjs`, benchmark race runners, and `--prove`-transcript forensics consistently trip OpenAI's Daybreak Blue gate on Codex `sol`; route them straight to **Claude Opus (`--model opus --mode ops`)** even in rush mode (on Opus `exit=42`, rerun with `--model opus-cyber`; never Gemini `invoke_subagent` for these runners — [`gemini-workers.md`](gemini-workers.md)).

## Foundry Ops investigation lane

- **When:** any `@foundry-warm-farm-ops` investigation that needs more than 2 reads or commands, or inspects logs, SQLite, or remote nodes/containers (autopsies, research, SQLite forensics, SSH/container debugging), goes to an ephemeral worker; the room reads only its result.
- **Ladder:** Claude Opus first (`kovo-dispatch.mjs --model opus --mode research` for reading; `--mode ops` for live SSH, Docker or SQLite); on a safety or policy stop (`exit=42`) rerun with `--model opus-cyber`; only if that also stops, Gemini Neon as the final fallback (`--model neon --mode research --allow-gemini-research` or `--mode ops --allow-gemini-ops`; Gemini `invoke_subagent` on AgY hosts).
- **Writes stay on Opus:** code and `case.v1.json` edits always run as Opus `implement` jobs, never on Neon.

## Opus Reasoning Effort Policy (`--effort low|medium|high`)

- **`low`:** purely mechanical 1–2 file fixes (ratchet/baseline prunes, 1-line test stub fixes, mechanical import/flag renames) — **never** audits.
- **`medium`** (default in every mode, kernel lanes included): omit `--effort`; implement, research, audit, council, ops and review jobs all run at it.
- **`high`** (explicit override): pass `--effort high` (DAG `"effort": "high"`, reviewer `--review-effort high`) on a single job that needs deeper reasoning, never as a standing pin in a brief or manifest template. The one standing exception is `--review-effort high` on kernel migration slices ([`landing-and-cutover.md`](landing-and-cutover.md#fast-migration-playbook)).
- **Auto-escalation safety net:** when an `AUTO_REPAIR` attempt ends with the same failure fingerprint, the next attempt climbs (Claude below `high` → `--effort high`; Codex → Opus `high`).

## Priority lanes (P0–P3)

- **P0** `critical`: live clean-twin false positive or red `main`. Flag: `--priority p0` (aliases `critical|high|normal|low`; DAG `priority`); add `--critical-reason merge-infra|main-red|p0` (DAG `criticalReason`), else it lands at `high`.
- **P1** `high`: approved councils, cutovers, infra unblocks. Flag: `--priority p1`.
- **P2** `normal`: reactive benchmark / OSS-finder recall packs. Flag: `--priority p2` (default).
- **P3** `low`: background bug-hunt / hygiene. Flag: `--priority p3`.

`--priority` sets pool admission order when the pool is saturated (P0 first; waiting jobs age up one lane every `KOVO_PRIORITY_AGE_BOOST_SEC`, default 1200 s) and the default `--merge-priority` (DAG `mergePriority`; `merge-train-queue.mjs enqueue --priority`), whose lanes also age up so lower lanes never starve. Higher lanes run first; pause new non-P0 feature intake only during a P0 drain ([`parallelism-and-merging.md`](parallelism-and-merging.md#parallelization--pool-saturation) item 1). The reserved council kernel lane ([`parallelism-and-merging.md`](parallelism-and-merging.md) #7) still applies.

## Guardrails & non-escalations

- **No pre-routing or shortcuts:** never pass `--tier security-adjacent` up front, never pass `--auto-fallback opencode` in room sessions (strictly for headless CI/cron without `swarm`), and never call `claude -p` directly or pass `--fallback-model`. Room/coordinator Claude dispatches always go through `scripts/kovo-dispatch.mjs` (reserve `dispatch-worker.mjs` / `run-batch.mjs` for non-Claude jobs or debugging).
- **OOM is not a model failure:** `status=oom exit=137` is a systemd memory-cap kill ([`../recipes.md` §2](../recipes.md#2-bridge-internals--per-worker-memory-caps-scriptsdispatch-workermjs)) — **never** escalate OOM to Gemini Neon. `dispatch-worker` auto-retries once at `--mem-tier heavy` (32G, `OOM_ESCALATE`); on `OOM_SPLIT_WARNING`, split the task.
- **Special routing rules:** code/kernel reviews → [`review-models.md`](review-models.md); agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`) → [`agent-docs-authorship.md`](agent-docs-authorship.md); Gemini design subagents → [`host-model-and-consults.md`](host-model-and-consults.md); switching waiting fallback workers on quota/capacity uses `swarm(action="model", name="<worker>", model="<model>")` (workers only, never the host).
