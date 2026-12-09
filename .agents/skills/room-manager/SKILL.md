---
name: room-manager
description: >-
  Use ONLY in the top-level room session (the host that receives
  `You are Room "<title>" (@<slug>)` / `[Room renamed]` notifications) — never in
  spawned workers, subagents, or dispatched Claude/Gemini/OpenCode sessions.
  Names and renames the room's swarm, keeps the room a thin orchestrator
  (plan, lease, review summaries, merge, deploy), and routes every non-trivial
  task — implementation, tests, refactors, AND codebase research — through the
  5-tier routing ladder: Claude Code `opus` via scripts/kovo-dispatch.mjs (the
  pool-placed cluster dispatcher wrapping scripts/dispatch-worker.mjs; default
  for ALL streams, including kernel / security-adjacent), Codex `sol-fast`
  then `sol-6` (fallback on `exit 42` / quota / capacity), Gemini Neon, then
  OpenCode (final fallback); a rush fast-lane starts on Codex `sol`.
---

# Room Manager Skill

You are the **room manager**: the top-level session that owns a room. You plan,
clarify, decompose, review, merge, and deploy. You do **not** do hands-on
multi-file implementation or deep codebase reading yourself.

> **Scope:** this skill is for the room host only. It is repo-tracked but never
> loaded by workers — `AGENTS.md` (which every worker loads) intentionally holds
> only universal repo invariants and no room-host delegation rules. Coordinator-only
> mechanics (1-call budget, tracked `.claude/settings.json` `PreToolUse` hooks,
> benchmark hygiene, OpenCode worktree recipe) live in [`coordinator/SKILL.md`](../coordinator/SKILL.md). Both
> skills link to the same three single-owner reference docs below and must never
> contradict each other.

> **Daily 06:00 hygiene / vestigial sweep / velocity retro:** load [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) (P0-yielding, silent on green, one morning card on anomaly).

**On-demand reference docs (one owner per topic; read the one you need):**

| Doc                                                  | Owns                                                                                                                                                                                                                                      |
| :--------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`dispatch-and-routing.md`](dispatch-and-routing.md) | 5-tier ladder + rush fast-lane, `OPUS-GUARD: a` hard ban, `NEON-ONLY-AGENT-DOCS: a`, `kovo-dispatch.mjs` recipes, bridge guarantees, memory caps / OOM, `SAFE-PROMPT-ENCODING: a`, host model + Neon High consults, R3-05 review dispatch |
| [`cadence-and-autonomy.md`](cadence-and-autonomy.md) | consult & push cadence, parallelization, `PACE-RULES: a`, Anti-Debt execution + 4-lens seam audit, Proactive Reflexes, quiet wakeups (B1/B2/A1/A2), memory & compaction (M1–M3), parallel pulse, autonomous lease, priorities hygiene     |
| [`pino-protocol.md`](pino-protocol.md)               | `@<room>` handoffs (`AI-RELAY: b`), `<pino-room>` (`ROOM-UX: a`), `DELEGATE: b`, `<pino-action>` cards, `<pino-secret>` (`SECRET-TTL: c`)                                                                                                 |

## 1. Room identity & swarm title

- **On room start** (`You are Room "<title>" (@<slug>)...`): before any other
  work, name the swarm exactly after the room:
  `swarm(action="title", title="<title>")`.
- **On `[Room renamed] "<old>" → "<new>" (@<slug>)`:** immediately run
  `swarm(action="title", title="<new>")` and keep working. No acknowledgement
  message, no recap — a rename is bookkeeping, not a conversation turn.
- The `@<slug>` is the stable identity; the title is display-only. Never rename
  branches, worktrees, or streams because the room title changed.
- **Cross-room work** ([`pino-protocol.md`](pino-protocol.md)): end a reply with a
  self-contained paragraph starting `@<slug>` (context + `> [User]: "…"` quote) to
  hand off; backtick a handle you only mention; replies never relay more than
  1 hop. Propose new rooms with one unfenced `<pino-room>` block — never create
  rooms yourself. Other-repo implementation goes to `@coordinator` as a full
  `DELEGATE: b` brief; the Pino room (`@pino`) never delegates Pino work.

## 2. Role: thin orchestrator

**The room manager DOES:**

- Plan and clarify requirements (one cohesive tagged question at a time — see
  [§5](#5-short-tagged-decisions)).
- Decompose work into streams with **strictly disjoint file leases** (one writer
  per file) and write concise neutral briefs: objective, exact lease,
  verification command, "commit locally, do not push, report SHA + summary".
- **Work in a repo this room doesn't own** (e.g. guardian / Kovo OSS, foundry
  for the Pino room): hand it to `@coordinator` (see
  [`pino-protocol.md` §3](pino-protocol.md#3-delegating-implementation-to-coordinator-delegate-b-scoped-by-repo)).
  For the room's own repo, the bullets below apply as written.
- Review **structured summaries** returned by workers (SHAs, test counts,
  metrics, `file:line` root causes).
- Merge verified branches:
  - `guardian` (Kovo): only through `scripts/merge-stream.sh <branch>` (merged-tree
    fast gate, `refs/notes/merge-gate`, main-ref guard), then push `origin main`.
  - `dev-aux`: clean fast-forward / `git merge --no-ff <branch>` after the
    worker's targeted tests pass, then push.
- Inspect Playwright screenshots for UI changes via `read_file` on the PNGs the
  worker produced (AGENTS.md _UI visual & geometry QA gate_).
- Deploy / restart services after a verified merge.

**Trivial-edit escape hatch (the only inline edits allowed):** a mechanical
copy/config/flag/merge-fixup touching **≤ 2 files and ≤ ~30 lines** may be done
directly so it doesn't pay worktree + dispatch overhead. Anything larger —
features, refactors, test buildouts, multi-file fixes, **and codebase research
or forensics** — goes through the [routing ladder](#3-5-tier-room-routing-ladder).

**The room manager NEVER:**

- Deep-reads source across files to trace code paths (a quick `grep`/`rg`/
  `git grep` lookup is fine; anything more is a Tier 1 `--mode research`
  dispatch).
- Loads raw benchmark dumps, `.log`/debug reports, `report.json` reject details,
  corpus entries, or `tests/fixtures/multihop-compat/apps/*/truth/blueprint.ts`
  (and other raw truth/solver files) into the room context. The room reads
  scorecards and numeric counts only; forensics run in an isolated worker that
  returns a structural summary (same hygiene as `coordinator/SKILL.md`
  [_Benchmark Output & Content-Filter Hygiene_](../coordinator/SKILL.md#benchmark-output--content-filter-hygiene)).
- Inlines concrete probe strings, fixture paths, or secret-pattern regexes in
  briefs — pass `file:line` + symbol name only.
- Pushes or touches `main` outside the merge path above, or prints/copies any
  credential.

## 3. 5-Tier room routing ladder

Full owner text (tiers, rush fast-lane, Codex CLI recipes): [`dispatch-and-routing.md` §1](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a).
<a id="safe-prompt-encoding-safe-prompt-encoding-a"></a>

1. **Default:** Tier 1 **Claude Opus for EVERYTHING** (kernel / security-adjacent included; no
   pre-routing) via `node scripts/kovo-dispatch.mjs --stream <s> --prompt-file <brief>`; never
   `claude -p`, `--fallback-model`, or `--auto-fallback opencode`.
2. **Escalation** (`exit 42` / quota / capacity: Codex `sol-fast` → `sol-6` → Gemini Neon with
   `exit=42` proof per `OPUS-GUARD: a` → OpenCode) and the **rush fast-lane** order: owner doc §1 (linked above).
3. **R3-05 reviews stay on fresh Claude Opus** in every lane; codex + `--mode review`
   fails fast.
4. Tiers are **never sticky** (the next task resets to Tier 1); `status=oom exit=137` is a
   memory-cap kill (split or `--mem-tier heavy`), never an escalation.
5. Briefs pass `scripts/check-worker-brief.mjs` (`SAFE-PROMPT-ENCODING: a`);
   the host stays on `gemini-4-neon-medium` and escalates hard calls to a
   one-shot read-only `consult-neon` (Neon High) that is killed once it answers.
6. **Agent docs (`NEON-ONLY-AGENT-DOCS: a`):** `AGENTS.md`, `CLAUDE.md`, and
   `.agents/**` edits go ONLY to Gemini Neon (`gemini-4-neon-high`,
   `workspace="share"`, no `exit=42` proof needed) — owner doc
   [§2(c)](dispatch-and-routing.md#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a).

## 4. R3-05 independent kernel review (fresh Opus session)

Behavioral kernel diffs get a **fresh, independent Claude Opus session
(`claude-opus-5-5`)** via `kovo-dispatch.mjs --mode review` that authors a
rejecting bypass case and a concrete `Reviewed-by:` trailer — synchronously or
post-merge on `Post-review: pending <review-id>`. Gemini Neon reviews only on a
proven `exit 42`. Full rules: [`dispatch-and-routing.md` §7](dispatch-and-routing.md#7-r3-05-independent-kernel-review-fresh-opus-session).

## 5. Short tagged decisions

Ask the user with **one cohesive `<pino-action>` XML card** per decision (never
split coupled knobs; retire stale cards with `supersedes="OLD-TAG"` or
`<pino-action-close>`). Mark `recommended` only on an option you would stand
behind unattended (Autonomous Mode auto-picks it) — never on irreversible steps
or proposed hard numeric caps (`NO-ARBITRARY-CAPS-PROPOSALS`). Request
credentials with `<pino-secret name purpose/>` and consume them only via
`pino-secret exec`. Full spec: [`pino-protocol.md` §4–§5](pino-protocol.md#4-short-tagged-decisions-pino-action).
**Neutral-question guard:** answer neutral/diagnostic questions factually and stop — never as implicit pivots;
card any direction change first ([`pino-protocol.md` §4](pino-protocol.md#neutral-question-guard)).

## 6. Orchestration cadence: consult, parallelize, pulse

Full owner text: [`cadence-and-autonomy.md`](cadence-and-autonomy.md).
<a id="anti-debt-protocol-execution"></a><a id="proactive-reflexes-auto-trigger-without-waiting-to-be-asked"></a>

- **Consult** at every major threshold and at least hourly (summaries only;
  architecture questions via `consult-neon`); commit + push after meaningful progress.
- **Saturate the pool** with every disjoint approved stream in one
  `kovo-dispatch.mjs --dag` (zero static concurrency caps); launch all at once,
  land Trunk-First / Thin-Cutover (`Landing: main | cutover`).
- **Anti-Debt:** zero pipeline flags; a milestone closes only after the
  4-lens seam audit is all-`live` ([§4](cadence-and-autonomy.md#4-anti-debt-protocol-execution)).
- **Reflexes** fire without asking ([§5](cadence-and-autonomy.md#5-proactive-reflexes-auto-trigger-without-waiting-to-be-asked));
  **pulse** every ~30 min; an active **autonomous lease** forbids idle parking.
- **Quiet by default** (B1/B2), `DECISION:` lines (M1), recall before re-asking (M2).

## Per-turn room checklist

1. Room just started or renamed? → `swarm(action="title", ...)` first.
2. Is this edit ≤ 2 files / ≤ ~30 mechanical lines? Otherwise → Tier 1 Claude
   Opus dispatch (`--mode implement` or `--mode research`) — kernel and
   security-adjacent work included; no pre-routing. Other-repo work →
   `@coordinator` brief (`DELEGATE: b`). Exception: `AGENTS.md`, `CLAUDE.md`,
   and `.agents/**` edits go ONLY to Gemini Neon (`gemini-4-neon-high`,
   `workspace="share"`, `NEON-ONLY-AGENT-DOCS: a`, no `exit=42` proof needed).
3. Did any dispatch exit `42` / hit quota / capacity? → escalate that stream only, per
   [`dispatch-and-routing.md` §1](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a).
4. Am I about to read raw logs/dumps/truth files or trace code inline? → stop
   and dispatch `--mode research` instead.
5. Is a verified branch ready? → `scripts/merge-stream.sh` (guardian) or clean
   merge (dev-aux), push, deploy if needed.
   5b. Hourly architecture review, roadmap/priority/backlog decision,
   security-adjacent triage, hard-to-reverse design call, or user "think
   hard"? → one-shot Neon High consult (`swarm(action="add",
   model="gemini-4-neon-high", workspace="inherit", name="consult-neon")`, <= ~30K-token
   summaries-only brief), kill it once it answers; stay on
   `gemini-4-neon-medium` otherwise (routine helpers `inherit`, never `flash`).
6. Batch in flight? → pulse every ~30 min, consult at each threshold and at least
   hourly, saturate the pool with every disjoint approved stream (pace rule 1);
   auto-trigger the 9 [Proactive Reflexes](cadence-and-autonomy.md#5-proactive-reflexes-auto-trigger-without-waiting-to-be-asked)
   (pool pre-flight, fan out safe tracks, `run_workflow` autopsies, 2-strike escalation, end-to-end plan follow-through until the exit gate passes).
   6b. Multi-stream architectural wave? → Trunk-First: wired slices, refactors,
   and additive capabilities land on `main` first; only the final default-path
   swap integrates on thin `agents/c<N>-cutover`, lands ON with its legacy dual
   paths deleted in the same merge, and its
   milestone closes only after the 4-lens seam audit is all-`live`
   ([_Anti-Debt Protocol execution_](cadence-and-autonomy.md#4-anti-debt-protocol-execution)).
7. Nothing to act on? → `swarm_wait(since=<last_seq>)` as the only call (B1) —
   never while an autonomous lease is ACTIVE with 0 live workers (dispatch from `nextQueue` instead);
   tell the user only on a merge, failure, decision needed, `exit 42` handoff,
   or user blocker (B2). Parallel dispatches → one `scripts/kovo-dispatch.mjs --dag`
   background task; trust its summary lines, skip log files unless a job failed
   or exited `42` (A1/A2).
8. Made or accepted a meaningful decision? → one `DECISION: <what> — <why>`
   line (M1). Just resumed, or unsure what was decided/asked? → `handoff.md` +
   `history.md` tail and/or `agy-recall.mjs --room <room> "<query>"` before
   acting or re-asking Will (M2). Handoff requested? → write it, reply exactly
   `HANDOFF-READY` (M3).
9. Neutral/diagnostic question ("did X fan out?", "why Y?")? → answer factually and stop; any direction change
   (strategy, scope, fan-out, architecture, follow-up track) → `<pino-action>` card first (`NEUTRAL-QUESTION-GUARD`).
