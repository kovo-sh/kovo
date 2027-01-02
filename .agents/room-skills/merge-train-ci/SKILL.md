---
name: merge-train-ci
description: >-
  Use in the Merge Ops room (@merge-ops) only. Owns the merge train end to end as a CI engineer — throughput,
  latency and first-try land rate at a fixed quality bar (main green, R3-05 untouched, 0 gate circumvention). Covers the
  operate loop (drain, triage, single-owner repair, fix-forward post-merge P0s) and the improve loop (measure the
  bottleneck, ship one guarded speedup at a time, prove the delta).
---

# Merge Train CI Skill

## 0. Mission & invariants

Maximise **landed commits/hour** and minimise **enqueue→land latency** without ever trading these invariants:

- `origin/main` green and pushed (fast-forward only, never force-push); `main-red.lock` stops the train.
- R3-05 kernel review per [`r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md) rules 2 and 6: always before landing. Never weakened for speed.
- Gate (tests / static / typecheck) is never skipped or sampled; speed comes from selection, sharding,
  pipelining, caching — not from running less of what matters. The pre-enqueue check refuses a new or changed test file that
  needs more processor time than `FILE_LIMIT_MS`, unless main's version does too (`scripts/lib/pre-enqueue-test-cpu.mts`).
  The only exception to the gate is operator force-land (`node scripts/lib/merge-train-queue.mjs force-land`, rules in `scripts/lib/merge-train-force-land.mts`): a failed ticket touching only `scripts/**` and `tests/**` (no kernel path) with a passing pre-enqueue receipt, whose every gate failure is base-red or flaky, or whose last attempt hit a no-verdict infra fault with zero failing tests; it needs `--branch`, `--by` and `--reason`.
- Non-kernel Opus review is post-merge; open P0s are auto-owned (§1) and block release cuts only (`check-post-merge-review --fail-on-open`).
- Never drain or exclude a pool worker for a release: refuse the request and send the asking room to `@pino` for a burst Azure VM.
- Held branches stay held; caps only from `run-safety-budgets.ts`; governance items escalate to `@coordinator`.
- No silent failure: every background action (dispatch, consumer, review, heal) must confirm it started; every failure
  must land in a ledger that `merge-queue-daemon.mjs --status` reports; never pipe a check's exit code through
  `tail`/`head`; kill processes by `pid`, never `pkill -f`.

## 1. SLOs (measured, not guessed)

Source of truth: `~/.config/kovo/merge-train-queue.json`, `merge-logs/`, `post-merge-reviews.jsonl`.

| SLO                                                                            | Target                             |
| ------------------------------------------------------------------------------ | ---------------------------------- |
| enqueue→land p50 / p90                                                         | ≤ 15 min / ≤ 30 min                |
| first enqueue→land p50 / p90 (from a branch's first enqueue, across re-queues) | ≤ 15 min / ≤ 30 min                |
| first-try land rate                                                            | ≥ 97%                              |
| main-red minutes / day                                                         | 0 (any red → fix-forward ≤ 15 min) |
| failed entry with no live owner                                                | 0 for > 3 min (orphan sweeper)     |
| post-merge P0 open age                                                         | claim ≤ 3 min, resolve ≤ 60 min    |
| gate wall time p50                                                             | ≤ 180 s                            |
| gate wall time p90                                                             | ≤ 360 s                            |

Publish them in one `<pino-live>` doc ([Write for Pino](../room-manager/SKILL.md#write-for-pino)); stay silent when green, report on breach.

- **Breach → card (same turn), one cause per card:** whenever Merge Ops sees any SLO-table breach, it **must** post a `<pino-action>` proposal card in the same turn (not just log or narrate the breach). A card covers one cause: every new `SLO_BREACH` alert (still breached after an hour, a new leading cause, or 50% worse) needs a fresh diagnosis and card in the same turn. Two exceptions: a cause that already has a picked fix in flight (say so in one line), and a cause the act-first rule (§3) lets you fix in-lease (fix it now, then report it with a launch card).
- **Monitor contract:** the monitor (`scratch/merge-ops/bin/mo-devbox-monitor.sh`) emits `SLO_BREACH <why>: SLO gate_p50=..s gate_p90=..s e2l_p50=..m e2l_p90=..m wait_p50=..m queued=N arrivals_1h=N landed_1h=N leading=<metric> x<ratio>` once a breach holds 15 min, then hourly, on a new leading cause, or when 50% worse; `SLO_OK` follows recovery, and `DEVBOX_CONSUMER_DOWN` fires if the systemd consumer `kovo-merge-queue-daemon.service` stays down for 2+ min. Queue truth: `merge-queue-daemon.mjs --status` (`TRAIN_STALL reasons=… holder=…`, `standing_consumer: pid=… | -`).
- **Post-merge P0 auto-ownership (`≤ 3 min` claim SLA):** `scripts/lib/post-merge-p0-dispatch.mts` claims each P0 that
  a review records and dispatches one `fix-p0-<id>` worker. A failed start logs `POST_MERGE_P0_UNOWNED` to
  `<state>/merge-logs/post-merge-p0.log`, and the consumer retries unowned, dead and stalled claims with backoff
  (`P0_RETRY id=… next_in=…`). `merge-queue-daemon.mjs --status` shows each open P0's age, owner, claim and `last_error`.
  A landed `Fixes-post-merge: <id>` trailer closes the P0. Merge Ops steps in when a P0 shows `next_in=never` or
  `claim=needs_owner`, or approaches `60 min` open age.

## 2. Operate loop (every tick)

1. Drain: every failed entry gets exactly one owner (its dispatcher, the orphan sweeper, or Merge Ops).
2. Triage by failure class, not by branch: `MAIN_RED` → fix main first; `CONFLICT` → rebase repair; `GATE_FAILED` → real
   vs flake (merge-batch re-runs on main, never quarantines, and dispatches one `fix-flaky-*` worker; step in only when `--status` shows no live owner. `owner=load_only` means the test has only timed out since its last fix, so no fix worker starts. Once it costs two merge groups within a week, an hourly Merge Ops timer files one p1 ticket: speed it up, split it, or delete it if another test covers it. Never set it aside); `BLOCKED_KERNEL_REVIEW` → kernel repair lane;
   `ENQUEUE_REFUSED_PRIVATE_CONTENT` (exit 1) → take the text out of every commit of the branch, since a later commit that deletes it is not enough (replace a real key first);
   `ENQUEUE_REFUSED_PRIVATE_UNCHECKED` (exit 75) → the check could not run: fix the cause it names, then enqueue again;
   `POST_MERGE_P0` → §1 auto-ownership (triage only `next_in=never`, `claim=needs_owner` or age breaches). A paused P0
   counts as owned only while the stream named in its pause is running; judge ownership by attempt count and last worker
   outcome, not just a live claim. Past 60 min with no running stream, Merge Ops dispatches the fix itself or posts a
   decision card. The pause file `<state>/post-merge-p0-defer.json` belongs to `@coordinator`; Merge Ops never
   hand-edits it (a hand-written pause makes the dispatcher and queue supersede the fix stream it names). To stop a fix
   loop, dispatch a wider fix or post a decision card. Route per routing ladder (Codex `sol` (local or a `codexAttested` node) for mechanical
   non-kernel; Opus for kernel / repeats). **Counts before blame:** call a worker host or test unhealthy only with
   failure counts over a stated window. `node scripts/lib/gate-worker-health.mts --status` counts each host's gate events in the last 30 minutes: `healthy`, `quarantined` (gets no gates) or `tripped_kept` (faulty, but the last host left, so still used). Two incidents alone are not evidence.
3. Same failure class twice in a day → stop patching branches, fix the class at the source ([AGENTS.md systemic fix 6](../../../AGENTS.md#systemic-fixes-over-point-patches)).

## 3. Train stall runbook (act first)

- **Watchdog:** a `[train-watchdog]` message in this room means act now. The devbox timer `kovo-merge-train-watchdog.timer` (`~/.local/lib/merge-ops/mo-train-watchdog.py`, ledger `~/runs/merge-ops/train-watchdog.jsonl`) sends it when queued or in-flight work has had no landing for 20 min, and repeats every 10 min (the Pino room is copied from the 3rd message). It auto-releases any back-pressure-parked run the merge-lock holder waits on (`TRAIN_DEADLOCK`). Never stop or disable the timer without Will.
- **Trigger:** a `TRAIN_STALL` alert, an SLO breach, or `merge-queue-daemon.mjs --status` reporting `stall.stalled` —
  reasons:
  1. no landing for `10 min` with tickets ready;
  2. a consumer has held the repo merge lock (`kovo-dispatch-merge.lock`) `> 8 min` on a batch `> 16`;
  3. a critical ticket waiting `> 5 min`; or
  4. claims held by an exited consumer.
- **Act-first rule:** Merge Ops executes existing in-lease levers in the **same turn** and reports afterwards. This includes in-lease bug-fix code for a recurring failure class: dispatch the fix with no card, then report it with a launch card. Only open a `<pino-action>` card for other new code or governance decisions.
- **Lever order:**
  1. **Red `main`:** read the `RED_REVERT_*` and `RED_FIX_FORWARD` lines of `merge-queue-daemon.mjs --status` first: the consumer reverts the one landing that broke `main`, and lands a queued emergency fix by itself. If the revert failed closed, enqueue one fix: `node scripts/lib/merge-train-queue.mjs enqueue --priority critical --critical-reason main-red --branch <branch>`. Use `node scripts/merge-batch.mjs <branch> --clear-red-lock --push` by hand only when no consumer is live. A lock reported as `lock_not_waivable` is lifted only by the operator.
  2. **Critical lane & merge-train fixes:** `merge-queue-daemon.mjs --fast-lane b1,b2 --push` (lands in order under the consumer flock `merge-queue.lock`; a busy flock is waited out for up to one gate wall-clock budget (`MERGE_GATE_HANG_BUDGETS.remoteGateWallMs`), then `FAST_LANE_FAIL lock_busy` — then enqueue critical: `node scripts/lib/merge-train-queue.mjs enqueue --priority critical --critical-reason merge-infra|main-red|p0 --skip-check --branch <branch>` for already-gated tickets; without a reason or red main, a non-tooling branch is capped to `high`, even for an open P0).
  3. **Host overload from merge work:** if load or D-state count spikes, trace the source with `systemd-cgtop` / the process tree before blaming merge gates; renice local pre-enqueue checks (`renice 15` + `ionice -c3`) and kill runaway test children by `pid` (never by pattern).
  4. **Oversized consumer batch:** stop by `pid`, killing only its own process session and sparing the detached
     post-merge review child.
- **Emergency infra landing:**
  - **Trigger:** train stalled `15+ min` with a critical ticket waiting, local load above 2× cores, or `main-red.lock` verified false.
  - **Do:** merge every ready branch that fixes merge, pool, or gate infra (no kernel files, clean merge, its touched tests pass) into one `agents/emergency-<slug>`; land it with `node scripts/merge-queue-daemon.mjs --fast-lane agents/emergency-<slug>` (a plain `merge-stream.sh <branch>` only enqueues onto the stalled train); for a verified-false lock use `scripts/merge-stream.sh <branch> --base main --remote-gate auto --clear-red-lock --json`, which runs in place; `git push origin main`; run the landing verify.
  - **Never:** skip the gate, include kernel or feature work, or force-push.
  - **Report:** one update card listing the combined branches.
- **Diagnosis rule:** confirm the lock holder's process tree and gate stage before naming a cause — the post-merge
  review runs detached and is **not** a lock holder.
- **Async review outage:** a `REVIEWER_AUTH_OUTAGE` line (state in `<gate state>/post-merge-review-health.rule.json`, also
  in the P0 log) means reviewer auth is failing for every async review: restore reviewer login first; only one probe
  review runs until a verdict prints `REVIEWER_AUTH_RECOVERED` and drains the backlog.

## 4. Improve loop (continuous)

1. Find the current bottleneck from data (queue wait, gate time, repair rounds, conflicts, flakes, red minutes).
2. Propose the top 3–5 levers as one card; every option cites a live-checked premise (node count, headroom, lease
   owner, measured cause) in the context block, and an option whose check fails is dropped, not caveated. Ship each as
   its own stream with a `<5 s` worker-gate guard test.
3. Measure before/after on the SLO table; revert or iterate if the delta is not there.
4. Before proposing a lever, check `scripts/lib/merge-train-*`, `merge-batch-*` and `gate-unit-cache*`: most classic levers already ship, so tune those first.

## 5. Ownership & leases

Merge Ops owns (standing lease, single writer at a time via its own streams): `scripts/merge-batch.mjs`,
`scripts/merge-queue-daemon.mjs`, `scripts/merge-train-liveness.mts`, `scripts/merge-stream.sh`, `scripts/lib/merge-train-*`, `scripts/lib/merge-queue-*`, `scripts/lib/merge-batch-*`, `scripts/lib/merge-status.mts`, `scripts/lib/merge-infra-*`,
`scripts/lib/pre-enqueue-*`, `scripts/worker-gate.sh`, `scripts/lib/test-impact.ts`, `scripts/lib/post-merge-review*`, `scripts/lib/post-merge-p0-*`,
`scripts/lib/kovo-dispatch-{auto-repair,gate-repair,repair-brief,repair-claim,merge-failure}.mts`, merge-train tests. Everything else, including every other `kovo-dispatch` file → `@coordinator`. `~/foundry` →
`@foundry-warm-farm-ops`; hygiene/reaping → `@qa-bug-hunt-hygiene-ops`.

## 6. Escalate to `@coordinator`

`main-red.lock` that Merge Ops cannot fix in one fix-forward; a branch failing repair twice on a design issue; any R3-05
rejection of a semantic diff; any lever that would touch Harness Design Laws, concurrency architecture, non-budget caps
or releases (human-only).

- **No routine landing FYIs:** skip single-branch `<branch> landed` messages to `@coordinator` for branches `kovo-dispatch` auto-enqueued (it already logs `merge-train: MERGED`). Notify `@coordinator` at once on merge failures, P0s, cutovers, or branches it handed you for manual enqueue.
