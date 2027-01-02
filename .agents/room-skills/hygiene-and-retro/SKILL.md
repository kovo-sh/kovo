---
name: hygiene-and-retro
description: >-
  Daily 06:00 local (off-peak) hygiene, vestigial-code sweep & productivity retro (Playbooks A–G, I, J) for `@qa-bug-hunt-hygiene-ops`; also on demand ("run hygiene retro", "vestigial sweep", "velocity retro"). Runs `$0` A–G checks nightly, silent on green; any red → one morning card + Opus fix workers; heavy work yields to an active P0 wave.
---

# Hygiene, Vestigial Code Sweep & Productivity Retro

Cron `0 6 * * *` (or on demand); every heavy step is delegated, read-only by default, and **100% silent on green**.

> Runs in `@qa-bug-hunt-hygiene-ops` alongside [`room-manager/SKILL.md`](../room-manager/SKILL.md).
> Never overrides the [5-tier routing ladder](../room-manager/rules/routing-ladder.md).
> Full commands, scripts, lens schemas, and exit checklist: **[`playbooks.md`](playbooks.md)**.

## Decision Flow (every 06:00 or on-demand run)

1. **Step 0 — Busy / P0 guardrail (~1s, `$0`)** ([`playbooks.md` §0](playbooks.md#0-busy--p0-guardrail-always-first-1s)):
   Check `pool-leases.json`, `merge-train-queue.json`, `main-red.lock`, and curated `priorities.md`.
   If busy (active P0/release worker, `mergeReady > 0`, `mainRed`, or open P0/release): run and log all `$0` A–G checks,
   but **defer** Playbook B, deep lenses, and fix dispatches to the next 06:00.
2. **Nightly `$0` sweep of ALL Playbooks A–G (unconditional, seconds, zero LLM):**
   Every check prints structured JSON classified `green` or `red` (drift = red); 0 samples is `NO_DATA`, never green ([A2](playbooks.md#a2-health-thresholds-all-must-hold-for-green)).
   - **ALL of A–G green → silent.** Append the 6-line retro log to `~/.config/kovo/priorities.md` ([A3](playbooks.md#a3-green-night-all-of-ag-green-silent)) and post nothing to chat.
   - **Any red → ONE morning card + fixes:** fold every red playbook into one `<pino-action>` card (A4 step 3) and dispatch its playbook fix path (or mark `queued behind P0` when busy); red playbooks join one 06:00 deep fan-out batch.
3. **Golden-arch drift scorecard (`$0`):** run `node scripts/golden-arch-scorecard.mts [--json] [--dry-run]` to track week-over-week tenet 1–8 drift (tenet 9 is reviewed per diff, never scored) ([`AGENTS.md`](../../../AGENTS.md#golden-architecture)); the scorecard files one deduped p2 `coord-backlog` row per regressing tenet; p2 rows do not start by themselves.

## Playbook Index (full scripts & lens contracts in [`playbooks.md`](playbooks.md))

- [**A — Velocity retro:**](playbooks.md#playbook-a--telemetry-grounded-velocity-retro-daily) nightly A1 metrics vs [A2 thresholds](playbooks.md#a2-health-thresholds-all-must-hold-for-green) + A2b `velocity-gate.mjs` (also 6h cron); red/Monday → 3 Opus lenses (`stragglers`, `flakes`, `coord`), auto-fix concrete gate flakes (`tests/` only) + one card (A4).
- [**B — Vestigial sweep:**](playbooks.md#playbook-b--vestigial-code--dead-path-sweep) nightly `$0` `check-unwired.ts --json` + `check-unwired.ts --prod-only --json` (test-only exports: `testOnlyExports`, `testOnlyFiles`) + `0` stale >14d `open` rows in `~/.config/kovo/vestigial-ledger.md`; weekly/red → 8–16 Opus slices with grep proof → propose bounded Tier-A batches (≤3 batches, ≤~1.5k LOC); weekly stale-script sweep across the three repos (step 5).
- [**C — Test health:**](playbooks.md#playbook-c--test-suite-health) nightly C1 (`>10s` fast tests), C2 (`fast-test-batches.mjs` `isolated`), C3 (test files failing on 3+ branches now), C4 (`QUARANTINE.json`); weekly/red → lens pass + `agents/test-batch-*` (never weaken kernel or `0.0%` FP assertions).
- [**D — Downward ratchet:**](playbooks.md#playbook-d--downward-baseline-ratchet) nightly `$0` (`check-unwired.ts`, `check-empty-catch.ts` zero slack); weekly/red → removal-only `agents/ratchet-<date>`.
- [**E — Prompt/runtime/skill drift:**](playbooks.md#playbook-e--prompt--runtime--skill-drift-audit) nightly `$0`, on a pool node: `bash scripts/run-fast-tests.sh --suites-only --file tests/sys-contract-canary.test.ts`; weekly/red/post-schema-merge → one Opus lens per surface (`tool-schemas`, `prompts`, `skills`, `foundry`); card Option 7 drift.
- [**F — Pool GC:**](playbooks.md#playbook-f--every-pool-node-worktree--docker--log-gc-daily) daily dry-run + safe GC across `local` + remote pool nodes (`pool-scheduler.mjs status --json`), `>= 15%` disk free, all nodes `online`.
- [**G — Warm-farm & cassettes:**](playbooks.md#playbook-g--warm-farm--0-cassette-freshness-daily) daily G1 farm healthy (1 retry/reset), G2 `kovo:local-dev` fresh vs `origin/main`, G3 `$0` cassette playback green (red → `merge/flakes`, never blindly re-record).
- [**I — Single-read file diet:**](playbooks.md#playbook-i--idle-cluster-single-read-file-diet-scriptssingle-read-diet-gatemjs) `single-read-diet-gate.mjs --json` (also `30 */2 * * *` idle cron); silent on `YIELD`; `DISPATCH` → disjoint Opus splits under `800L / 46,080B` (kernel via `--kernel-review` or `Kernel-cosmetic:`).
- [**J — Merge-gate & test-speed audit:**](playbooks.md#playbook-j--daily-merge-gate--test-speed-audit-scriptstest-speed-gatemts) daily `06:37` `test-speed-gate.mts --json`; silent on yield/`GREEN`; `RUN_AUDIT` → Track A auto-dispatch, Track B human-only card.
- **Compression Debt check (weekly retro):** audit violations of [`compression-and-flush.md`](../room-manager/rules/compression-and-flush.md) and fold structural fixes into the Monday retro card.

## Hard Invariants (always in force)

- **Broad off-peak fan-out:** codebase-wide sweeps (e.g. Playbook B) fan out per [`audit-fanout.md`](../room-manager/rules/audit-fanout.md) across `guardian`, `foundry` (`"targetMirror"`), and test/CI; ≤30-line structured tables only (zero raw logs, bodies, probe strings, or secrets).
- **Gemini worker ban & Neon-only agent docs:** A1 enforces `unjustified_gemini_spawns == 0` ([`gemini-workers.md`](../room-manager/rules/gemini-workers.md)); `AGENTS.md`, `CLAUDE.md`, and `.agents/**` edits hand off to `@meta-agent-docs-skills` ([`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md)).
- **Kernel & telemetry:** confirmation-kernel files may be edited; run the job with `--kernel-review`. Identical compiled code (types, formatting, unused exports) passes the automatic check without a review (hand edits carry `Kernel-cosmetic: <reason>`); changed behaviour gets one independent review before landing ([R3-05 rules 3 and 6](../../rules/r3-05-kernel-review.md)). **Never touch** telemetry privacy surfaces ([`telemetry-privacy.md`](../../rules/telemetry-privacy.md)).
- **Zero weakened assertions & no direct `main` edits:** never weaken `0.0%` clean-twin FP, kernel, or verdict assertions; never push or edit `main` directly (merge train only, never ahead of P0 merges).
- **Human-only decisions:** items #2–#3 of [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) → one human-only `<pino-action>` card per that rule (no `recommended`; `Lean:` line + per-option `lean=`).
- **Priority:** only [serious bugs](../bug-hunt-factory/SKILL.md#step-3b--prosecutor-pass) are p0 or p1 tickets, the rest p2. Changes land in lane P3 (`low`), except serious bugs (P2) and a confirmed false positive or red `main` (P0) ([`routing-ladder.md`](../room-manager/rules/routing-ladder.md#priority-lanes-p0p3)).
- **Exit checklist:** verify all 10 items in [`playbooks.md` §Exit checklist](playbooks.md#exit-checklist) before closing a run.
