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
  H AGENTS.md + skill meta-hygiene, I idle-cluster single-read file diet.
  Deep sweeps fan out 6–12 read-only Opus lenses in one
  `kovo-dispatch.mjs --dag`; heavy work yields to an active P0 wave.
---

# Hygiene, Vestigial Code Sweep & Productivity Retro

Run daily at **06:00 local** (`0 6 * * *`) or on demand ("run hygiene retro", "vestigial sweep", "velocity retro").
Every heavy step is delegated, read-only by default, and **100% silent on green**.

> Loaded alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) and [`room-manager/SKILL.md`](../room-manager/SKILL.md).
> Never overrides the [5-tier routing ladder](../room-manager/dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a).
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
3. **Playbook I (`single-read-diet-gate.mjs --json`, `BG-FILE-DIET: b`):** also runs on `30 */2 * * *` idle-cluster cron; silent on `YIELD`, dispatches disjoint Opus modularization splits on `DISPATCH`.

## Playbook Index (full scripts & lens contracts in [`playbooks.md`](playbooks.md))

- [**A — Velocity retro:**](playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily) nightly A1 metrics (`exit42 < 5%`, `flake < 2%`, `p90/p50 < 2.5x`, `postReviewPending == 0`, `unwiredDelta <= 0`, `unjustified_gemini_spawns == 0`) + A2b `velocity-gate.mjs` (also 6h cron); red/Monday → 3 Opus lenses (`stragglers`, `flakes`, `coord`), auto-fix concrete gate flakes (`tests/` only) + one card (A4).
- [**B — Vestigial sweep:**](playbooks.md#playbook-b--6-slice-vestigial-code--dead-path-sweep) nightly B0 `check-unwired.ts --json` + `0` stale >14d `open` rows in `~/.config/kovo/vestigial-ledger.md`; weekly/red → 6–12 Opus slices with grep proof → propose bounded Tier-A batches (≤3 batches, ≤~1.5k LOC).
- [**C — Test health:**](playbooks.md#playbook-c--test-suite-health) nightly C1 (`>10s` fast tests), C2 (`fast-test-batches.mjs` `isolated`), C3 (24h flakes), C4 (`QUARANTINE.json`); weekly/red → lens pass + `agents/test-batch-*` (never weaken kernel or `0.0%` FP assertions).
- [**D — Downward ratchet:**](playbooks.md#playbook-d--downward-baseline-ratchet) nightly D0 (`check-unwired.ts`, `check-function-growth.ts --baseline`, `check-empty-catch.ts` zero slack); weekly/red → removal-only `agents/ratchet-<date>`.
- [**E — Prompt/runtime/skill drift:**](playbooks.md#playbook-e--prompt--runtime--skill-drift-audit) nightly E0 `node --test tests/sys-contract-canary.test.ts`; weekly/red/post-schema-merge → 3–4 Opus lenses (`tool-schemas`, `prompts`, `skills`, `foundry`); card Option 7 drift.
- [**F — Pool GC:**](playbooks.md#playbook-f--every-pool-node-worktree--docker--log-gc-daily) daily dry-run + safe GC across `local` + remote pool nodes (`pool-scheduler.mjs status --json`), `>= 15%` disk free, all nodes `online`.
- [**G — Warm-farm & cassettes:**](playbooks.md#playbook-g--warm-farm--0-cassette-freshness-daily) daily G1 farm healthy (1 retry/reset), G2 `kovo:local-dev` fresh vs `origin/main`, G3 `$0` cassette playback green (red → `merge/flakes`, never blindly re-record).
- [**H — Meta-hygiene (`AGENTS.md`/skills):**](playbooks.md#playbook-h--meta-hygiene-agentsmd--agentsskills) nightly H1 (`AGENTS.md <= 22528 B`, warn `>= 21000 B`, `check-skill-read-limits.ts`) + H3 (`stale: 0`); weekly/red → H2 lenses + H4 `agents/meta-hygiene-<date>` authored ONLY by Gemini Neon (`NEON-ONLY-AGENT-DOCS: a`).
- [**I — Single-read file diet:**](playbooks.md#playbook-i--idle-cluster-single-read-file-diet-scriptssingle-read-diet-gatemjs-bg-file-diet-b) `single-read-diet-gate.mjs --json`; silent on `YIELD`; `DISPATCH` → disjoint Opus splits under `800L / 46,080B` (kernel via `--kernel-review` or `Kernel-cosmetic:`).

## Hard Invariants (always in force)

- **Broad off-peak fan-out:** deep sweeps launch **6–12 parallel read-only Claude Opus lenses** in one `node scripts/kovo-dispatch.mjs --pool auto --dag lenses.json` across `guardian`, `foundry` (`"targetMirror"`), and test/CI; ≤30-line structured tables only (zero raw logs, bodies, probe strings, or secrets).
- **`OPUS-GUARD: a` & `NEON-ONLY-AGENT-DOCS: a`:** A1 enforces `unjustified_gemini_spawns == 0`. `AGENTS.md`, `CLAUDE.md`, and `.agents/**` edits go **ONLY** to Gemini Neon (`gemini-4-neon-high`, `workspace="share"`, trailer `Agent-docs-author: gemini-4-neon`; exempt from `OPUS-GUARD`).
- **R3-05 kernel & telemetry boundaries:** **Never touch** confirmation-kernel files (`scripts/kernel-manifest.json` / `src/server/kernel/*`) or telemetry privacy surfaces (`src/server/orchestration/telemetry/*`, `tests/telemetry-privacy.test.ts`) except Playbook I kernel splits routed strictly through `--kernel-review` (fresh Opus review + `check-kernel-review.ts --fail-on-pending`, 0 open post-reviews) or AST-verified `Kernel-cosmetic:`.
- **Zero weakened assertions & no direct `main` edits:** never weaken `0.0%` clean-twin FP, kernel, or verdict assertions; never push or edit `main` directly (`scripts/merge-stream.sh` only when P0 queue is empty).
- **`HARNESS-DESIGN-LAW-SIGN-OFF` & `NO-ARBITRARY-CAPS-PROPOSALS`:** any change to Harness Design Laws, compaction (`NO-AUTONOMOUS-COMPACTION`), KV-prefix middleware, concurrency architecture, turn/phase gating, or invented hard numeric caps requires a human-only `<pino-action>` card with **NO `recommended` option**.
- **Exit checklist:** verify all 10 items in [`playbooks.md` §Exit checklist](playbooks.md#exit-checklist) before closing a run.
