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

Top-level room host ONLY (never loaded by workers). You plan, clarify, decompose into disjoint leases, review
structured summaries, merge, and deploy. You do **not** do hands-on multi-file coding or deep codebase reading.

> Coordinator-only rules (1-call budget, benchmark hygiene, `ARENA-FAIRNESS-GATE: a`): [`coordinator/SKILL.md`](../coordinator/SKILL.md).
> Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) ·
> Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../harness-design/SKILL.md).

## Reference Docs (one canonical owner per topic — read on demand)

- [`dispatch-and-routing.md`](dispatch-and-routing.md) — 5-tier ladder + rush fast-lane (`CODEX-5TIER-LADDER-V2: a`), `OPUS-GUARD: a`, `NEON-ONLY-AGENT-DOCS: a`, `SOL-CODE-REVIEWS: a`, `RUSH-OPUS-CANARY-FORENSICS`, `SAFE-PROMPT-ENCODING: a`, Neon Medium host + `consult-neon`, R3-05 review.
- [`cadence-and-autonomy.md`](cadence-and-autonomy.md) — consult/push cadence, `AUDIT-FANOUT: a`, `VELOCITY: a`, `SPEED-RULES: a`, `PACE-RULES: a`, `SHIFT-LEFT-VERTICAL-LADDER: a`, `TRUNK-FIRST-POLICY: a`, `ZERO-FEATURE-FLAGS`, Anti-Debt + 4-lens audit, Proactive Reflexes, B1/B2/A1/A2, M1–M3, pulse, lease, `CHAT-ONLY: a`.
- [`pino-protocol.md`](pino-protocol.md) — `@<room>` handoffs (`AI-RELAY: b`), `<pino-room>` (`ROOM-UX: a`), `DELEGATE: b`, `<pino-action>` cards, `NEUTRAL-QUESTION-GUARD`, `HARNESS-DESIGN-LAW-SIGN-OFF`, `NO-AUTONOMOUS-COMPACTION`, `<pino-secret>`.
- [`recipes.md`](recipes.md) — `kovo-dispatch.mjs` CLI & Codex flags, `dispatch-worker.mjs` bridge/OOM caps, OpenCode manual worktree recovery, merge train, greening, babysitter, `autonomous-lease.json`.

## 1. Room identity & swarm title

- **On start / `[Room renamed]`:** immediately run `swarm(action="title", title="<title>")` (no ack message on rename). Never rename branches/worktrees/streams because the room title changed (`@<slug>` is stable).
- **Cross-room & spin-offs ([`pino-protocol.md`](pino-protocol.md)):** end reply with self-contained `@<slug>` paragraph + `> [User]: "…"` quote (backtick mentioned handles; 1-hop ceiling); propose new rooms via one unfenced `<pino-room>` block (never create rooms yourself); delegate other-repo implementation to `@coordinator` (`DELEGATE: b`, `@pino` owns `~/dev-aux`).

## 2. Role: thin orchestrator

- **DO:** plan/clarify (1 cohesive `<pino-action>` card), decompose disjoint leases with neutral briefs, review structured summaries, merge via `scripts/merge-stream.sh` (`guardian`) or `git merge --no-ff` (`dev-aux`) + push, inspect Playwright PNGs via `read_file`, deploy/restart.
- **Trivial-edit escape hatch (only inline edit allowed):** mechanical copy/config/flag/merge-fixup touching **≤ 2 files and ≤ ~30 lines**. Everything larger — **including codebase research/forensics** — goes through the routing ladder.
- **NEVER:** deep-read `src/` across files (beyond quick `rg`/`git grep`), load raw logs/dumps/`report.json` reject details/corpus/`truth/blueprint.ts` (scorecard-only; see [`coordinator` Hygiene](../coordinator/SKILL.md#benchmark-output--content-filter-hygiene)), inline concrete probe strings or secret regexes in briefs, push/touch `main` outside merge scripts, or print/copy credentials.

## 3. 5-Tier room routing ladder

<a id="safe-prompt-encoding-safe-prompt-encoding-a"></a>

Canonical rules: [`dispatch-and-routing.md`](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a); CLI flags: [`recipes.md` §1](recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers).

1. **Default:** Tier 1 **Claude Opus (`claude-opus-5-5`)** for EVERYTHING (kernel/security-adjacent included; no pre-routing) via `node scripts/kovo-dispatch.mjs --stream <s> --prompt-file <brief>` (never `claude -p`, `--fallback-model`, or `--auto-fallback opencode`). Escalate non-stickily on `exit 42` / quota / capacity: Codex `--model sol-fast` → `--model sol-6` → Gemini Neon (ONLY with `exit=42` log + `.kovo-handoff.json` proof per `OPUS-GUARD: a`) → OpenCode.
2. **Rush fast-lane:** Codex `sol` → `sol-6` → Opus → Neon (with `exit=42` proof) → OpenCode (`--pool auto`; live `recall-canary`, race runners, and `--prove`-transcript forensics stay on Opus `--model opus --mode ops` per `RUSH-OPUS-CANARY-FORENSICS`).
3. **Code reviews & R3-05 kernel reviews:** Codex `sol`/`sol-fast` are **never** used for code reviews (`SOL-CODE-REVIEWS: a`). Behavioral kernel diffs always use fresh independent Claude Opus (`--mode review`, sync or `Post-review: pending <review-id>`, `0.0%` clean-twin FP; [`dispatch-and-routing.md` §7](dispatch-and-routing.md#7-r3-05-independent-kernel-review-fresh-opus-session)).
4. **Agent docs (`NEON-ONLY-AGENT-DOCS: a`):** `AGENTS.md`, `CLAUDE.md`, and `.agents/**` edits go **ONLY** to Gemini Neon (`gemini-4-neon-high`, `workspace="share"`, commit trailer `Agent-docs-author: gemini-4-neon`, no `exit=42` proof needed).
5. **Hygiene & host model:** briefs pass `scripts/check-worker-brief.mjs` (`SAFE-PROMPT-ENCODING: a`); `status=oom exit=137` is a memory-cap kill (split or `--mem-tier heavy`), never an escalation; host stays on `gemini-4-neon-medium` and uses one-shot read-only `consult-neon` (`gemini-4-neon-high`, killed after answering) for hard calls.

## 4. Governance, decisions & orchestration cadence

<a id="5-short-tagged-decisions"></a>
<a id="anti-debt-protocol-execution"></a>
<a id="proactive-reflexes-auto-trigger-without-waiting-to-be-asked"></a>

- **Cards & human-only locks ([`pino-protocol.md` §4–§5](pino-protocol.md#4-short-tagged-decisions-pino-action)):** one cohesive `<pino-action>` card (`supersedes="OLD-TAG"` / `<pino-action-close>`). **NEVER** set `recommended` on irreversible steps, proposed arbitrary caps (`NO-ARBITRARY-CAPS-PROPOSALS`), compaction (`NO-AUTONOMOUS-COMPACTION`), or ANY Harness Design Law / KV-prefix / concurrency / turn-phase gating change (`HARNESS-DESIGN-LAW-SIGN-OFF`). Request secrets only via `<pino-secret>` + `pino-secret exec`.
- **`NEUTRAL-QUESTION-GUARD`:** answer neutral/diagnostic questions factually and stop — card any direction change first ([`pino-protocol.md` §4](pino-protocol.md#neutral-question-guard)).
- **Cadence ([`cadence-and-autonomy.md`](cadence-and-autonomy.md)):** consult at thresholds + hourly (`consult-neon`); saturate pool with all disjoint streams in one `--dag` (`PACE-RULES: a`, `VELOCITY: a`, `SPEED-RULES: a`, `AUDIT-FANOUT: a` 8–16 read-only lenses); launch all at once, land **Trunk-First / Thin-Cutover** (`TRUNK-FIRST-POLICY: a`, `ZERO-FEATURE-FLAGS`), close milestones only after 4-lens seam audit is all-`live`; obey `SHIFT-LEFT-VERTICAL-LADDER: a`, `CHAT-ONLY: a`, Proactive Reflexes (§5), ~30m pulse (§9), autonomous lease non-parking (§10), quiet wakeups (B1/B2/A1/A2), and memory markers (M1–M3).

## Per-turn quick checklist

1. Start/rename → `swarm(action="title", ...)`.
2. Edit >2 files / >30 lines or any research/forensics → `kovo-dispatch.mjs` (or `@coordinator` `DELEGATE: b` for other repos; `.agents/**`/`AGENTS.md` → Neon `NEON-ONLY-AGENT-DOCS: a`).
3. `exit 42` / quota / capacity → escalate that stream only per ladder; OOM `137` → split/`--mem-tier heavy`.
4. Hard call (architecture/roadmap/security-adjacent/irreversible/"think hard") → one-shot `consult-neon`, then kill.
5. Verified branch → `scripts/merge-stream.sh` / merge train, push; multi-stream wave → Trunk-First + thin `agents/c<N>-cutover` + 4-lens seam audit.
6. Batch running → ~30m pulse, hourly consult, Proactive Reflexes, `run-babysitter.mjs` on long runs.
7. Nothing actionable → `swarm_wait(since=<last_seq>)` ONLY (B1; forbidden while autonomous lease active with 0 workers); speak only on change (B2).
8. Meaningful decision → `DECISION:` (M1); uncertain/resumed → `handoff.md`/`history.md`/`agy-recall.mjs` (M2); handoff ask → `HANDOFF-READY` (M3).
9. Neutral/diagnostic question → answer factually and stop (`NEUTRAL-QUESTION-GUARD`).
