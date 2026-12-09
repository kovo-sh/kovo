/**
 * run-batch-admission: one pool admission attempt for run-batch's head-of-line pending job, plus the
 * operator-visible wait-streak status lines (extracted from scripts/run-batch.mjs).
 *
 *  - `admitPending(ledger, job, view)`: ONE pool-leases transaction through `ledger.place` (selectNode + the
 *    global POOL_FLOOR token). A `lightweight` job (a thin driver such as kovo-dispatch `--mode ops`: billed
 *    I/O-bound, no local CPU work of its own, and the diagnostic tool operators reach for exactly when the
 *    pool IS saturated) is never parked behind a transient capacity wait (`CAPACITY_WAIT_REASONS`): it is
 *    leased on that wait decision's best node via `ledger.place(job, { force })`, so its cost stays visible to
 *    every other placer. Capability refusals (`no_eligible_node`) still fail it like any other job.
 *  - `createWaitReporter`: a wait streak prints POOL_WAIT once, then POOL_REPROBE on re-probes 1, 2, 4, 8, ...
 *    (never silent, yet log volume grows only with log2 of the wait), and POOL_ADMIT the moment the waiting
 *    job starts. POOL_FLOOR / POOL_LIGHT lines say `admitted`: the job starts in the same tick.
 *
 * Zero dependencies.
 */

import { CAPACITY_WAIT_REASONS } from '../pool-scheduler.mjs'

const pct = ratio => `${Math.round((Number(ratio) || 0) * 100)}%`
const isPowerOfTwo = n => n > 0 && (n & (n - 1)) === 0

/**
 * Select + lease `job` over its probed eligible nodes `view`. Returns `ledger.place`'s
 * `{ decision, lease, activeLeases }`; a lightweight job's bypassed capacity wait comes back as a forced
 * place carrying `lightweight: true` and the wait's `bestHeadroom` / `waitReason`.
 */
export function admitPending(ledger, job, view) {
  const res = ledger.place(job, { nodes: view })
  const d = res.decision
  if (!job.lightweight || d.action === 'place' || !CAPACITY_WAIT_REASONS.includes(d.reason))
    return res
  const force = view.find(n => n.name === d.bestNode)
  if (!force) return res
  const forced = ledger.place(job, { nodes: view, force })
  const decision = {
    ...forced.decision,
    lightweight: true,
    bestHeadroom: d.bestHeadroom,
    waitReason: d.reason,
  }
  return { ...forced, decision }
}

/** Batch-level wait streak reporter (the head-of-line pending job blocks the batch). deps: { stderr, now }. */
export function createWaitReporter({ stderr, now = Date.now }) {
  let streak = null
  const line = s => stderr.write(`[run-batch] ${s}\n`)
  return {
    get waiting() {
      return streak !== null
    },
    /** One capacity-wait outcome for `job` (the first opens the streak; later ones are re-probes). */
    wait(job, decision, { activeLeases, pending, pollMs }) {
      const best = decision.bestNode
        ? ` best=${decision.bestNode}:${pct(decision.bestHeadroom)}`
        : ''
      if (!streak) {
        streak = { since: now(), probes: 0 }
        line(
          `POOL_WAIT reason=${decision.reason}${best} running=${activeLeases} pending=${pending} retry=${pollMs / 1000}s`,
        )
        return
      }
      streak.probes++
      if (!isPowerOfTwo(streak.probes)) return
      const waited = Math.round((now() - streak.since) / 1000)
      line(
        `POOL_REPROBE job=${job.name} probes=${streak.probes} waited=${waited}s reason=${decision.reason}${best} running=${activeLeases}`,
      )
    },
    /** `job` was placed on `decision.node` (it starts now): explain floor / lightweight admission, close the streak. */
    admit(job, decision) {
      const at = `job=${job.name} node=${decision.node}`
      if (decision.lightweight) {
        const why = `lightweight job: ${decision.waitReason} wait bypassed; lease recorded`
        line(`POOL_LIGHT ${at} headroom=${pct(decision.bestHeadroom)} admitted (${why})`)
      } else if (decision.floor) {
        line(
          `POOL_FLOOR ${at} headroom=${pct(decision.bestHeadroom)} admitted (pool saturated; no live lease on eligible nodes)`,
        )
      }
      if (!streak) return
      const waited = Math.round((now() - streak.since) / 1000)
      const headroom = decision.effectiveFreeRatio ?? decision.bestHeadroom
      line(`POOL_ADMIT ${at} headroom=${pct(headroom)} waited=${waited}s probes=${streak.probes}`)
      streak = null
    },
  }
}
