---
name: merge-train-ci
description: >-
  Use in the Merge Ops room (@merge-ops) only. Owns the merge train end to end as a CI engineer — throughput,
  latency and first-try land rate at a fixed quality bar (main green, R3-05 untouched, 0 gate bypass). Covers the
  operate loop (drain, triage, single-owner repair, fix-forward post-merge P0s) and the improve loop (measure the
  bottleneck, ship one guarded speedup at a time, prove the delta).
---

# Merge Train CI Skill

Use in the Merge Ops room (`@merge-ops`) only.

## 0. Mission & invariants

Maximise **landed commits/hour** and minimise **enqueue→land latency** without ever trading these invariants:

- `origin/main` green and pushed (fast-forward only, never force-push); `main-red.lock` stops the train.
- R3-05 kernel review is pre-merge and blocking (fresh `claude-opus-5-5` `Reviewed-by:` + rejecting FP pin +
  `check-kernel-review --fail-on-pending`). Never weakened for speed.
- Gate (tests / static / typecheck) is never skipped, sampled, or bypassed; speed comes from selection, sharding,
  pipelining, caching — not from running less of what matters.
- Non-kernel Opus review is post-merge (`POSTMERGE-REVIEW-*: a`); open P0s get a single-owner fix-forward and block
  releases (`check-post-merge-review --fail-on-open`).
- Held branches stay held; caps only from `run-safety-budgets.ts`; governance items escalate to `@coordinator`.
- No silent failure: every background action (dispatch, consumer, review, heal) must confirm it started; every failure
  must land in a ledger that `merge-queue-daemon.mjs --status` reports; never pipe a check's exit code through
  `tail`/`head`; kill processes by `pid`, never `pkill -f`.

## 1. SLOs (measured, not guessed)

Source of truth: `~/.config/kovo/merge-train-queue.json`, `merge-logs/`, `post-merge-reviews.jsonl`.
Baseline 2026-12-10 (24h): 336 landed, enqueue→land p50 2.6 min / p90 21.2 min, 324/336 first-try.

| SLO                             | Target                             |
| ------------------------------- | ---------------------------------- |
| enqueue→land p50 / p90          | ≤ 2 min / ≤ 5 min                  |
| first-try land rate             | ≥ 97%                              |
| main-red minutes / day          | 0 (any red → fix-forward ≤ 15 min) |
| failed entry with no live owner | 0 for > 3 min (orphan sweeper)     |
| post-merge P0 open age          | claim ≤ 3 min, resolve ≤ 60 min    |
| gate wall time p50              | ≤ 60 s                             |

Publish them on the merge-train dashboard artifact (live, refreshed from the queue); stay silent when green, report on breach.

- **Breach → card (same turn):** whenever Merge Ops sees an SLO breach — enqueue→land p50 `> 2 min` or p90 `> 5 min`, gate p50 `> 60 s`, any main-red minute, any unowned failure older than `3 min`, or a post-merge P0 open longer than `60 min` — it **must** post a `<pino-action>` proposal card in the same turn (not just log or narrate the breach).
- **Monitor contract:** the monitor emits `SLO_BREACH <targets> SLO landed=N p50=..m p90=..m gate_p50=..s` on state change and hourly while a breach persists; `SLO_OK` follows recovery, and `STANDING_CONSUMER_DOWN` fires if the systemd consumer `kovo-merge-queue-daemon.service` stops.
- **Post-merge P0 single-owner claim (`≤ 3 min`):** an open post-merge P0 must be claimed by a single fix-forward owner within `3 min` (not merely surfaced as an alert) and resolved within `≤ 60 min`.

## 2. Operate loop (every tick)

1. Drain: every failed entry gets exactly one owner (its dispatcher, the orphan sweeper, or Merge Ops).
2. Triage by failure class, not by branch: `MAIN_RED` → fix main first; `CONFLICT` → rebase repair; `GATE_FAILED` → real
   vs flake (re-run on main; flake → quarantine + owner ticket); `BLOCKED_KERNEL_REVIEW` → kernel repair lane;
   `POST_MERGE_P0` → fix-forward. Route per routing ladder (Codex `sol` local for mechanical non-kernel; Opus for kernel /
   repeats).
3. Same failure class twice in a day → stop patching branches, fix the class at the source (systemic-fixes rule 6).

## 3. Improve loop (continuous)

1. Find the current bottleneck from data (queue wait, gate time, repair rounds, conflicts, flakes, red minutes).
2. Propose the top 3–5 levers as one card; ship each as its own stream with a `<5 s` worker-gate guard test.
3. Measure before/after on the SLO table; revert or iterate if the delta is not there.
4. Lever catalogue: speculative pipelined batches, adaptive batch size, test-impact selection, shard balancing by
   historical timings, remote gate caching, conflict precheck at enqueue, deleted-export radar, repair-model
   escalation, orphan sweeper, flake quarantine automation.

## 4. Ownership & leases

Merge Ops owns (standing lease, single writer at a time via its own streams): `scripts/merge-batch.mjs`,
`scripts/lib/merge-train-*`, `scripts/worker-gate.sh`, `scripts/lib/post-merge-review*`, the repair section of
`scripts/kovo-dispatch*.mjs`, merge-train tests. Everything else → `@coordinator`. `~/foundry` →
`@foundry-warm-farm-ops`; hygiene/reaping → `@qa-bug-hunt-hygiene-ops`.

## 5. Escalate to `@coordinator`

`main-red.lock` that Merge Ops cannot fix in one fix-forward; a branch failing repair twice on a design issue; any R3-05
rejection of a semantic diff; any lever that would touch Harness Design Laws, concurrency architecture, non-budget caps
or releases (human-only).
