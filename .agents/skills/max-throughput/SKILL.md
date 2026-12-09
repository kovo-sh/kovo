---
name: max-throughput
description: >-
  Use when the operator asks to go faster, parallelize harder, or offload
  compute. Operational playbook for maximum engineering throughput: treat the
  remote lab nodes (`kovo-worker-1` … `kovo-worker-N`) as a general compute
  pool, place every batch job load-aware with `scripts/pool-scheduler.mjs` /
  `run-batch.mjs --pool auto` (live + predicted headroom, admission
  backpressure, no static concurrency caps), route heavy container / VM /
  browser / fuzz / overflow-coding work onto it over secret-free git-bundle
  transport, run a 20× faster zero-blind-debugging
  inner loop (warm target farm → seed-surface ablation → `$0` cassette playback →
  KVM only for certification), run a Continuous AIMD Feeder (hard cap 32,
  target cluster utilization via `pool-scheduler.mjs status`, never stall on
  wave barriers) with the optimistic kernel post-review lane, and run an
  autonomous Opus bug-hunt /
  `kovo.sqlite` forensics factory — without ever relaxing the `0` FP, no-heuristic,
  and structured-evidence guardrails.
---

# Max-Throughput Skill — Compute Pool, Fast Inner Loop, Continuous AIMD Feeder

Load alongside [`coordinator/SKILL.md`](../coordinator/SKILL.md) / [`room-manager/SKILL.md`](../room-manager/SKILL.md)
when the operator asks to go faster, parallelize harder, or offload compute. Tells you **where** work runs and
**how wide** — never overrides `AGENTS.md`, R3-05, the 5-tier ladder, or `0.0%` clean-twin FP.

> Full workload routing matrix, pool reserves/backpressure, transport invariants, velocity primitives, and 4-track
> gate tables: **[`reference.md`](reference.md)**. _(Items marked **(planned)** need a build stream before use.)_

## 1. General multi-node remote compute pool (`scripts/pool-scheduler.mjs`)

- Treat `local` + headless `kovo-worker-1..3` as one **general compute pool**; never pick hosts by hand or invent
  a static `--max-parallel N`.
- **Mandatory pre-flight:** run `node scripts/pool-scheduler.mjs status` (`--json`) before heavy batches/scans/gates
  and place with `--pool auto` / `--remote-gate auto` (live + predicted headroom, `POOL_WAIT` backpressure,
  `POOL_FLOOR` anti-thrash; [`reference.md` §1](reference.md#1-multi-node-compute-pool-topology--workload-routing)).
- **Transport invariant:** committed `HEAD` in via SSH-stdin `git bundle` only; ephemeral `0600` credentials via SSH
  stdin wiped on `EXIT`; secret-free bundles/JSON/SQLite out; merges & `main` ref updates stay local only.

## 2. 20× faster inner loop (zero blind VM debugging)

Climb in order — never jump up a rung to test a fix a lower rung can prove:

1. **Persistent warm target farm** (`foundry/scripts/warm-oss-farm.sh` **(planned)**): always-on OSS targets + clean twins on NVMe, `<5s` DB reset, `--record-cassettes` on.
2. **Gate A — stage ablation (`<60s`):** `kovo-bench … --seed-surface --seed-surface-only` **(planned)**.
3. **`3s` / `$0` cassette playback:** `--playback-cassettes <dir>` / `KOVO_LLM_CASSETTE_PLAYBACK`.
4. **Full warm-farm E2E (`$15–$25` / app):** live multi-provider Flash failover + `stall_timeout` circuit breaker; re-record cassettes.
5. **Clean-room KVM** (`oss-dogfood-vm.sh --local-images --parallel-vms`): milestone/release cert ONLY, async on pool.

## 3. Continuous AIMD Feeder & kernel post-review lane

- **Standing policy (locked):** feed continuously via `node scripts/recall-feeder.mjs run --hard-cap 32` targeting
  cluster utilization from `pool-scheduler.mjs status`. Never stall on wave barriers — launch the next disjoint
  stream the instant a lease frees (read `~/.config/kovo/recall-queue.md` on EVERY wakeup/post-compaction turn).
- **5 standing velocity primitives** ([`reference.md` §2](reference.md#2-the-5-standing-velocity-primitives-continuous-aimd-feeder)):
  on-disk queue · `$0` 5s auto-forensics · rolling per-app cassette + 5m probe on merge · `merge-batch.mjs --remote-gate auto`
  (3–5 non-kernel branches, `O(log N)` bisect) · R3-05 optimistic `Post-review: pending <review-id>` + background
  `scripts/kernel-redblue-loop.mjs` (`check-kernel-review.ts --fail-on-pending` blocks flips and releases until closed).
- **Overlap phases:** start Phase N+1 coding while Phase N certifies; keep kernel PRs micro-scoped (`<= 250–300` LOC).

## 4. Autonomous Opus bug-hunt & `kovo.sqlite` forensics factory

- Fire Proactive Reflexes ([`room-manager` §4](../room-manager/SKILL.md#proactive-reflexes-auto-trigger-without-waiting-to-be-asked)):
  `0` TP / `<50%` recall / reject cluster `>= 10` → parallel `run_workflow` autopsy in 60s; 2 failed waves → multi-seat
  first-principles diagnosis; fan out conflict-free tracks immediately.
- Run 3-angle `--mode research` Opus audits and parallel `kovo.sqlite` miners (`top_rejected_attempts` tuples only;
  zero raw bodies/logs/probes) and convert each cluster into a class-level capability fix, `0.0%` clean-twin FP guard,
  and `<5s` guard ([`reference.md` §3](reference.md#3-autonomous-opus-bug-hunt--forensics-factory)).

## 5. Non-negotiable guardrails

- **`NO-ARBITRARY-CAPS-PROPOSALS` ("let the models cook"):** only operator USD/request/wall-clock budgets + stall/OOM
  ceilings in `src/server/run-safety-budgets.ts` with truncation telemetry. Concurrency is paced by `pool-scheduler.mjs`.
- **Zero target-app heuristics:** general mechanisms only; never per-app paths, names, or tables.
- **`0.0%` clean-twin FP** on every dev & held-out claim; agentic strictly dominates `--no-llm`.
- **Structured `kovo.sqlite` evidence** before every conversion edit.
- Throughput never waives R3-05, `HARNESS-DESIGN-LAW-SIGN-OFF`, `NO-AUTONOMOUS-COMPACTION`, `NEON-ONLY-AGENT-DOCS: a`,
  `OPUS-GUARD: a`, file leases, or secret hygiene.

## 6. Anti-Debt waves at full speed

Owner specs: [`council-plan`](../council-plan/SKILL.md#anti-debt-protocol-canonical-planning-spec) &
[`cadence-and-autonomy.md` §4](../room-manager/cadence-and-autonomy.md#4-anti-debt-protocol-execution) (`ZERO-FEATURE-FLAGS`, `TRUNK-FIRST-POLICY: a`).
Run fast ([`reference.md` §4](reference.md#4-anti-debt-wave-execution-details)): put every Seam-Edge owner in the first
`--dag` manifest → batch-merge (`merge-batch.mjs --base agents/<wave>-int --remote-gate auto`) → run Layer 1/2 cert
and the ~3m 4-lens seam audit **in parallel** → land ON to `main` with legacy paths deleted in the same merge.

## 7. 4-Track Cluster Saturation (`LOCK-SATURATION-PRACTICE-2: a`)

Keep all 4 `$0`-gated lanes full ([`reference.md` §5](reference.md#5-4-track-cluster-saturation-lock-saturation-practice-2-a)):
**1. Orthogonal coding** (up to 3 disjoint councils) · **2. Always-warm deliberation** (up to 2 read-only `--pool remote`
councils, headless `>=50%`, Claude quota `<60%`) · **3. Idle-Docker shadow verification** (`$0` `--no-llm` + 6 clean-twin
sweep when idle & `>10` non-test commits) · **4. Continuous QA**.
Auto-run `$0`/read-only Lanes 2–3 silently (including on `ACTION CLUSTER_UNDERUTILIZED`); keep a 1-tap `<pino-action>`
before any new coding DAG, kernel diff, release cut, or live Flash spend.
