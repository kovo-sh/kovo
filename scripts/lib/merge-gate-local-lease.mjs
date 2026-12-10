/**
 * merge-gate-local-lease: THE single logged path by which a merge-batch gate runs on `local` without a leased
 * scheduler pick on `local` (no admitted remote after the bounded POOL_WAIT, an unreachable remote with no sibling, a
 * `local` pin that could not place, or `--remote-gate off`). The gate is already admitted (it must not strand), so a
 * `merge-gate` lease is forced onto `local` on the canonical ledger (journaled as a `place` event with its jobKind),
 * renewed while the gate runs, and released after it. One stderr line records why:
 * `<tag>: PLACE node=local job=merge-gate reason=<reason> lease=<id> (<label>)`.
 */

import { startLeaseHeartbeat } from './merge-gate-placement.mjs'
import { forceLocalLease } from './pool-lease-rehome.mts'
import { releasePlacementLease, renewPlacementLease } from './pool-leases.mjs'
import { JOB_PROFILES, leaseTtlMs } from './pool-profiles.mjs'

const JOB = 'merge-gate'
const REASON_RE = /^[a-z_]{1,48}$/

/**
 * Lease `local` for one gate run. Returns an idempotent release(). `log` (tests) replaces the stderr line writer.
 * A lease the ledger could not record is reported (`lease=unrecorded`); the gate still runs, never silently.
 */
export function leaseLocalGate({
  reason,
  label,
  tag = 'merge-batch',
  log = m => process.stderr.write(`${m}\n`),
}) {
  if (!REASON_RE.test(reason))
    throw new TypeError(`merge-gate-local-lease: invalid reason ${JSON.stringify(reason)}`)
  const prof = JOB_PROFILES[JOB]
  const got = forceLocalLease({
    env: process.env,
    jobKind: JOB,
    caller: `${tag}:local-gate`,
    ttlSec: leaseTtlMs(JOB) / 1000,
    profile: { cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers },
  })
  const id = got.ok ? got.leaseId : 'unrecorded'
  log(`${tag}: PLACE node=local job=${JOB} reason=${reason} lease=${id} (${label})`)
  if (!got.ok) return () => {}
  const ledger = got.ledger
  const stop = startLeaseHeartbeat(got.leaseId, {
    renew: leaseId => renewPlacementLease(leaseId, ledger),
    tag,
    log,
  })
  let done = false
  return () => {
    if (done) return
    done = true
    stop()
    releasePlacementLease(got.leaseId, ledger)
  }
}
