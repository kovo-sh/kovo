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
- Non-kernel Opus review is post-merge (`POSTMERGE-REVIEW-*: a`); open P0s are auto-owned via
  `scripts/lib/post-merge-p0-dispatch.mts` (single-owner fix-forward dispatch; kernel files still require R3-05
  `--allow-kernel --kernel-review`) and block releases (`check-post-merge-review --fail-on-open`).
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
- **Post-merge P0 auto-ownership (`≤ 3 min` claim SLA):** when a post-merge review records a P0,
  `scripts/lib/post-merge-p0-dispatch.mts` automatically takes a single-owner PID claim (`<state>/post-merge-p0/<id>.pid`)
  and dispatches one `fix-p0-<id>` fix-forward worker (`POST_MERGE_P0_OWNED` on confirmed start; any failure releases the
  claim, ledgers `p0_dispatch_error`, and logs `POST_MERGE_P0_UNOWNED` to `<state>/merge-logs/post-merge-p0.log`).
  `merge-queue-daemon.mjs --status` reports every open P0's age, owner stream, claim state, and `last_error`. Landing a
  fix-forward commit with the `Fixes-post-merge: <id>` trailer auto-closes the P0 (`POST_MERGE_P0_CLOSED`); Merge Ops
  steps in on `POST_MERGE_P0_UNOWNED` or any P0 approaching `60 min` open age.

## 2. Operate loop (every tick)

1. Drain: every failed entry gets exactly one owner (its dispatcher, the orphan sweeper, or Merge Ops).
2. Triage by failure class, not by branch: `MAIN_RED` → fix main first; `CONFLICT` → rebase repair; `GATE_FAILED` → real
   vs flake (re-run on main; flake → quarantine + owner ticket); `BLOCKED_KERNEL_REVIEW` → kernel repair lane;
   `POST_MERGE_P0` → auto-owned by `post-merge-p0-dispatch.mts` (triage only `POST_MERGE_P0_UNOWNED` / dead claim / age
   breaches; verify fix commits carry `Fixes-post-merge: <id>`). Route per routing ladder (Codex `sol` local for mechanical
   non-kernel; Opus for kernel / repeats).
3. Same failure class twice in a day → stop patching branches, fix the class at the source (systemic-fixes rule 6).

## 3. Train stall runbook (act first)

- **Trigger:** a `TRAIN_STALL` alert, an SLO breach, or `merge-queue-daemon.mjs --status` reporting `stall.stalled` —
  reasons:
  1. no landing for `10 min` with tickets ready;
  2. merge lock (`merge-queue.lock`) held `> 8 min` by a batch `> 16`;
  3. a critical ticket waiting `> 5 min`; or
  4. claims held by an exited consumer.
- **Act-first rule:** Merge Ops executes existing in-lease levers in the **same turn** and reports afterwards; only open
  a `<pino-action>` card for new code or governance decisions.
- **Lever order:**
  1. **Red `main`:** one fix-forward via `merge-batch --clear-red-lock`.
  2. **Critical lane & merge-train fixes:** `merge-queue-daemon.mjs --fast-lane <branches>` — holds the shared consumer
     flock `merge-queue.lock` (so other consumers return `LOCK_BUSY`), lands each branch solo, then releases. Because
     `--fast-lane` itself returns `LOCK_BUSY` while a consumer is draining, the practical lever while a consumer holds
     the lock is enqueueing as critical (`node scripts/lib/merge-train-queue.mjs enqueue --priority critical --skip-check --branch <branch>` for already-gated tickets).
  3. **Host overload from merge work:** if the coordinator's load or D-state count spikes, inspect `systemd-cgtop` and
     trace the source in the process tree before blaming merge gates (e.g. a test spawning `sync-priorities.mjs`
     against the real repo and fanning `git status` across hundreds of worktrees). Lower local pre-enqueue checks to
     background priority (`renice 15` + `ionice -c3`; stopgap helper: `scratch/merge-ops/bin/mo-renice-preenq.sh`) and
     kill runaway test children by `pid`, never by pattern.
  4. **Oversized consumer batch:** stop by `pid`, killing only its own process session and sparing the detached
     post-merge review child.
- **Emergency infra landing:**
  - **Trigger:** train stalled `15+ min` with a critical ticket waiting, local load above 2× cores, or `main-red.lock` verified false.
  - **Do:** merge every ready branch that fixes merge, pool, or gate infra (no kernel files, clean merge, its touched tests pass) into one `agents/emergency-<slug>`; land it with `scripts/merge-stream.sh <branch> --base main --remote-gate auto --json` (add `--clear-red-lock` only for a verified-false lock); `git push origin main`; run the landing verify.
  - **Never:** skip the gate, include kernel or feature work, or force-push.
  - **Report:** one update card listing the combined branches. Precedent: 53fcd52a8 and agents/emergency-load-relief.
- **Diagnosis rule:** confirm the lock holder's process tree and gate stage before naming a cause — the post-merge
  review runs detached and is **not** a lock holder.
- **Merge-train fixes land first:** always route merge-train / daemon fixes through the fast lane ahead of the backlog
  they fix.
- **Code refs:** `scripts/merge-queue-daemon.mjs` (`acquireQueueLock`, `--status`, `--fast-lane`) and
  `scripts/lib/merge-train-queue.mjs`.

## 4. Improve loop (continuous)

1. Find the current bottleneck from data (queue wait, gate time, repair rounds, conflicts, flakes, red minutes).
2. Propose the top 3–5 levers as one card; ship each as its own stream with a `<5 s` worker-gate guard test.
3. Measure before/after on the SLO table; revert or iterate if the delta is not there.
4. Lever catalogue: speculative pipelined batches, adaptive batch size, test-impact selection, shard balancing by
   historical timings, remote gate caching, conflict precheck at enqueue, deleted-export radar, repair-model
   escalation, orphan sweeper, flake quarantine automation.

## 5. Ownership & leases

Merge Ops owns (standing lease, single writer at a time via its own streams): `scripts/merge-batch.mjs`,
`scripts/lib/merge-train-*`, `scripts/worker-gate.sh`, `scripts/lib/post-merge-review*`, the repair section of
`scripts/kovo-dispatch*.mjs`, merge-train tests. Everything else → `@coordinator`. `~/foundry` →
`@foundry-warm-farm-ops`; hygiene/reaping → `@qa-bug-hunt-hygiene-ops`.

## 6. Escalate to `@coordinator`

`main-red.lock` that Merge Ops cannot fix in one fix-forward; a branch failing repair twice on a design issue; any R3-05
rejection of a semantic diff; any lever that would touch Harness Design Laws, concurrency architecture, non-budget caps
or releases (human-only).
