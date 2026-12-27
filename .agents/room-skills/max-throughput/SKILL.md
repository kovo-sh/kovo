---
name: max-throughput
description: >-
  Use when the operator asks to go faster, parallelize harder, or offload
  compute: load-aware placement on the local + kovo-worker pool, the 4-rung
  verification ladder, the Continuous AIMD Feeder, and 4-track cluster
  saturation — never relaxing `0` FP, no-heuristic, or structured-evidence
  guardrails.
---

# Max-Throughput Skill — Compute Pool, Fast Inner Loop, Continuous AIMD Feeder

Load alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) / [`room-manager/SKILL.md`](../room-manager/SKILL.md). Tells you **where** work runs and **how wide** — never overrides `AGENTS.md`, R3-05, the [5-tier routing ladder](../room-manager/rules/routing-ladder.md), or `0.0%` clean-twin FP.

> Full workload routing matrix, pool reserves/backpressure, transport invariants, velocity primitives, and 4-track gate tables: **[`reference.md`](reference.md)**.

## 1. General multi-node remote compute pool (`scripts/pool-scheduler.mjs`)

- Treat `local` + headless `kovo-worker-1..3` as one **compute pool** (`local` only where `compute-pool.json` enables it; a parked `local` fails closed with `LOCAL_POOL_DISABLED`, so use `--pool remote` plus `--attach`) (`kovo-worker-3` admits only merge-gate work: `NODE_ROLE_ASSIGNMENTS` in `scripts/lib/pool-profiles.mjs`); never pick hosts by hand or invent a static `--max-parallel N`.
- **Mandatory pre-flight:** run `node scripts/pool-scheduler.mjs status` (`--json`) before heavy batches/scans/gates and place with `--pool auto` / `--remote-gate auto` (live + predicted headroom, `POOL_WAIT` backpressure, `POOL_FLOOR` progress floor; [`reference.md` §1](reference.md#1-multi-node-compute-pool-topology--workload-routing)).
- **No tests on the Pino host:** never run `node --test`, e2e suites or gate checks on kovo-devbox (the Pino host), including from sub-agents; run them with `node scripts/kovo-dispatch.mjs --pool remote --mode ops`.
- **Transport invariant:** committed `HEAD` in via SSH-stdin `git bundle` only; ephemeral `0600` credentials via SSH stdin wiped on `EXIT`; secret-free bundles/JSON/SQLite out; merges & `main` ref updates stay local only.

## 2. 20× faster inner loop (canonical 4-rung ladder)

Follow the canonical 4-rung ladder in [`.agents/rules/test-ladder.md`](../../rules/test-ladder.md); never jump up a rung a lower rung can prove.

## 3. Continuous AIMD Feeder & kernel post-review lane

- **Standing policy (locked):** feed continuously via `node scripts/recall-feeder.mjs run` against `pool-scheduler.mjs status` utilization; no wave barriers ([`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md#sprint-velocity-defaults) item 5); queue checks per [`reference.md` §2](reference.md#2-the-5-standing-velocity-primitives-continuous-aimd-feeder).
- **5 standing velocity primitives:** [`reference.md` §2](reference.md#2-the-5-standing-velocity-primitives-continuous-aimd-feeder) (incl. async R3-05 post-merge review).

## 4. Autonomous Opus bug-hunt & `kovo.sqlite` forensics factory

- Fire Proactive Reflexes #1–#3 ([`proactive-reflexes.md`](../room-manager/rules/proactive-reflexes.md)).
- Run `--mode research` Opus audits ([`audit-fanout.md`](../room-manager/rules/audit-fanout.md)) and parallel `kovo.sqlite` miners; convert each cluster into a class-level fix with a `0.0%` clean-twin FP guard and a `<5s` guard ([`reference.md` §3](reference.md#3-autonomous-opus-bug-hunt--forensics-factory)).

## 5. Non-negotiable guardrails

- **Zero target-app heuristics:** general mechanisms only; never per-app paths, names, or tables.
- **`0.0%` clean-twin FP** on every dev & held-out claim; `agentic` strictly dominates `--no-llm`.
- **Structured `kovo.sqlite` evidence** before every conversion edit.
- **Standing governance & routing limits (never waived by throughput):** [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md), [`.agents/rules/r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md), [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md), [`agent-docs-authorship.md`](../room-manager/rules/agent-docs-authorship.md), [`gemini-workers.md`](../room-manager/rules/gemini-workers.md), file leases, and secret hygiene.

## 6. Anti-Debt waves at full speed

Owner specs: [`council-plan/SKILL.md`](../council-plan/SKILL.md) and [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md); full-speed execution steps: [`reference.md` §4](reference.md#4-anti-debt-wave-execution-details).

## 7. 4-Track Cluster Saturation

Keep all 4 `$0`-gated lanes full — orthogonal coding, always-warm deliberation, idle-Docker shadow verification, continuous QA; caps, gates and approval boundary: [`reference.md` §5](reference.md#5-4-track-cluster-saturation).
