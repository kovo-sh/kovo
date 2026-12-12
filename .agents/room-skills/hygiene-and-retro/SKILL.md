---
name: hygiene-and-retro
description: >-
  Daily 06:00 local (off-peak) Hygiene, Vestigial Code Sweep & Productivity
  Retro playbook for the room host / coordinator, also invocable on demand
  ("run hygiene retro", "vestigial sweep", "velocity retro"). Every night it
  runs the fast `$0`-LLM check of ALL Playbooks A–H, stays silent when all are
  green, and on any red surfaces one morning card plus Opus fix workers.
  A velocity retro, B vestigial sweep, C test health, D baseline ratchet,
  E prompt/runtime/skill drift, F pool GC, G warm-farm / cassette freshness,
  H AGENTS.md + skill meta-hygiene, I idle-cluster single-read file diet,
  J daily merge-gate & test-speed audit. Deep sweeps fan out 6–12 read-only Opus
  lenses in one `kovo-dispatch.mjs --dag`; heavy work yields to an active P0 wave.
---

# Hygiene, Vestigial Code Sweep & Productivity Retro

Run daily at **06:00 local** (`0 6 * * *`) or on demand ("run hygiene retro", "vestigial sweep", "velocity retro").
Every heavy step is delegated, read-only by default, and **100% silent on green**.

> Loaded alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) and [`room-manager/SKILL.md`](../room-manager/SKILL.md).
> Never overrides the [5-tier routing ladder](../room-manager/rules/routing-ladder.md).
> Full commands, scripts, lens schemas, and exit checklist: **[`playbooks.md`](playbooks.md)**.

## Decision Flow (every 06:00 or on-demand run)

1. **Step 0 — Busy / P0 guardrail (~1s, `$0`)** ([`playbooks.md` §0](playbooks.md#0-busy--p0-guardrail-always-first-1s)):
   Check `worker-registry.json`, `merge-queue-state.json`, `main-red.lock`, and curated `priorities.md`.
   If busy (active P0/release worker, `mergeReady > 0`, `mainRed`, or open P0/release): run and log all `$0` A–H checks,
   but **defer** Playbook B, deep lenses, and fix dispatches to the next 06:00.
2. **Nightly `$0` sweep of ALL Playbooks A–H (unconditional, seconds, zero LLM):**
   Every check prints structured JSON classified `green` or `red` (drift = red).
   - **ALL of A–H green → silent.** Append the 6-line retro log to `~/.config/kovo/priorities.md` ([A3](playbooks.md#a3-green-night-all-of-ah-green-silent)) and post nothing to chat.
   - **Any red → ONE morning card + fixes:** fold every red playbook into one `<pino-action>` card (A4 step 3) and dispatch its playbook fix path (or mark `queued behind P0` when busy); red playbooks join one 06:00 deep fan-out batch.
3. **Playbook I (`single-read-diet-gate.mjs --json`):** also runs on `30 */2 * * *` idle-cluster cron; silent on `YIELD`, dispatches disjoint Opus modularization splits on `DISPATCH`.
4. **Playbook J (`test-speed-gate.mts --json`):** runs daily at **06:37 local** in `@qa-bug-hunt-hygiene-ops`; silent on yield/`GREEN`, dispatches Track A zero-tradeoff speedups and cards Track B tradeoffs on `RUN_AUDIT`.

## Playbook Index (full scripts & lens contracts in [`playbooks.md`](playbooks.md))

- [**A — Velocity retro:**](playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily) nightly A1 metrics (`exit42 < 5%`, `flake < 2%`, `p90/p50 < 2.5x`, `postReviewPending == 0`, `unwiredDelta <= 0`, `unjustified_gemini_spawns == 0`) + A2b `velocity-gate.mjs` (also 6h cron); red/Monday → 3 Opus lenses (`stragglers`, `flakes`, `coord`), auto-fix concrete gate flakes (`tests/` only) + one card (A4).
- [**B — Vestigial sweep:**](playbooks.md#playbook-b--6-slice-vestigial-code--dead-path-sweep) nightly B0 `check-unwired.ts --json` + `check-unwired.ts --prod-only --json` (test-only dead code / `test-only-orphan` detection) + `0` stale >14d `open` rows in `~/.config/kovo/vestigial-ledger.md`; weekly/red → 6–12 Opus slices with grep proof → propose bounded Tier-A batches (≤3 batches, ≤~1.5k LOC).
- [**C — Test health:**](playbooks.md#playbook-c--test-suite-health) nightly C1 (`>10s` fast tests), C2 (`fast-test-batches.mjs` `isolated`), C3 (24h flakes), C4 (`QUARANTINE.json`); weekly/red → lens pass + `agents/test-batch-*` (never weaken kernel or `0.0%` FP assertions).
- [**D — Downward ratchet:**](playbooks.md#playbook-d--downward-baseline-ratchet) nightly D0 (`check-unwired.ts`, `check-function-growth.ts --baseline`, `check-empty-catch.ts` zero slack); weekly/red → removal-only `agents/ratchet-<date>`.
- [**E — Prompt/runtime/skill drift:**](playbooks.md#playbook-e--prompt--runtime--skill-drift-audit) nightly E0 `node --test tests/sys-contract-canary.test.ts`; weekly/red/post-schema-merge → 3–4 Opus lenses (`tool-schemas`, `prompts`, `skills`, `foundry`); card Option 7 drift.
- [**F — Pool GC:**](playbooks.md#playbook-f--every-pool-node-worktree--docker--log-gc-daily) daily dry-run + safe GC across `local` + remote pool nodes (`pool-scheduler.mjs status --json`), `>= 15%` disk free, all nodes `online`.
- [**G — Warm-farm & cassettes:**](playbooks.md#playbook-g--warm-farm--0-cassette-freshness-daily) daily G1 farm healthy (1 retry/reset), G2 `kovo:local-dev` fresh vs `origin/main`, G3 `$0` cassette playback green (red → `merge/flakes`, never blindly re-record).
- [**H — Meta-hygiene (`AGENTS.md`/`.agents/**`):**](playbooks.md#playbook-h--meta-hygiene-agentsmd--agents) nightly H1 (`AGENTS.md <= 22528 B`, warn `>= 21000 B`, `check-skill-read-limits.ts`) + H3 (`stale: 0`); weekly/red → H2 lenses + H4 `agents/meta-hygiene-<date>` authored ONLY by Gemini Neon ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
- [**I — Single-read file diet:**](playbooks.md#playbook-i--idle-cluster-single-read-file-diet-scriptssingle-read-diet-gatemjs) `single-read-diet-gate.mjs --json`; silent on `YIELD`; `DISPATCH` → disjoint Opus splits under `800L / 46,080B` (kernel via `--kernel-review` or `Kernel-cosmetic:`).
- [**J — Merge-gate & test-speed audit:**](playbooks.md#playbook-j--daily-merge-gate--test-speed-audit-scriptstest-speed-gatemts) daily `06:37` `test-speed-gate.mts --json`; silent on yield/`GREEN`; `RUN_AUDIT` → ≤4 Opus lenses, Track A zero-tradeoff dispatches (`<= 5` files, gate infra → `@merge-ops`), Track B human-only card.
- **Compression Debt check (weekly retro):** audit violations of [`compression-and-flush.md`](../room-manager/rules/compression-and-flush.md) — `20m` SaaS debugging without a `<20s/$0` Rung 1–2 guard, already-green micro-apps re-run without `--frontier-only`, `>= 2` same-class P0/P1s patched 1-by-1 without a 12–16 lens flush, unchallenged dual-path bridges, micro-app/benchmark runs on `local`, or frontier/paid spend before cheap-tier confirmation — and fold structural fixes into the Monday retro card.

## Hard Invariants (always in force)

- **Broad off-peak fan-out:** deep sweeps launch **6–12 parallel read-only Claude Opus lenses** in one `node scripts/kovo-dispatch.mjs --pool auto --dag lenses.json` across `guardian`, `foundry` (`"targetMirror"`), and test/CI; ≤30-line structured tables only (zero raw logs, bodies, probe strings, or secrets).
- **Gemini worker ban & Neon-only agent docs:** A1 enforces `unjustified_gemini_spawns == 0` ([`gemini-workers.md`](../room-manager/rules/gemini-workers.md)); `AGENTS.md`, `CLAUDE.md`, and `.agents/**` edits go ONLY to Gemini Neon ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
- **R3-05 kernel & telemetry boundaries:** **Never touch** confirmation-kernel files ([`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md)) or telemetry privacy surfaces ([`.agents/rules/telemetry-privacy.md`](../../rules/telemetry-privacy.md)) except Playbook I kernel splits routed strictly through `--kernel-review` (`check-kernel-review.ts --fail-on-pending`, 0 open post-reviews) or AST-verified `Kernel-cosmetic:`.
- **Zero weakened assertions & no direct `main` edits:** never weaken `0.0%` clean-twin FP, kernel, or verdict assertions; never push or edit `main` directly (`scripts/merge-stream.sh` only when P0 queue is empty).
- **Human-only decisions:** any change to Harness Design Laws, compaction, KV-prefix middleware, concurrency architecture, turn/phase gating, or proposed non-budget caps requires a human-only `<pino-action>` card with no `recommended` option ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)).
- **Priority lane:** fix streams run in lane P3 (`low`), except a confirmed false positive or red `main` (P0) ([`routing-ladder.md`](../room-manager/rules/routing-ladder.md#priority-lanes-p0p3)).
- **Exit checklist:** verify all 11 items in [`playbooks.md` §Exit checklist](playbooks.md#exit-checklist) before closing a run.
