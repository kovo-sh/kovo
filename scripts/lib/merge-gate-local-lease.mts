/**
 * merge-gate-local-lease: THE single logged path by which a merge-batch gate runs on `local` without a leased
 * scheduler pick on `local` (no admitted remote after the bounded POOL_WAIT, an unreachable remote with no sibling, a
 * `local` pin that could not place, or `--remote-gate off`). The gate is already admitted (it must not strand), so a
 * `merge-gate` lease is forced onto `local` on the canonical ledger (journaled as a `place` event with its jobKind),
 * renewed while the gate runs, and released after it. One stderr line records why:
 * `<tag>: PLACE node=local job=merge-gate reason=<reason> lease=<id> (<label>)`.
 * Never reached with `local` parked in the compute-pool registry: merge-local-gate-state `localGateRefusal` turns
 * every would-be local gate into a GATE_UNAVAILABLE retry before it leases here.
 */

import type { JobWait } from './pool-critical-waiter.mts'
import { forceLocalLease } from './pool-lease-rehome.mts'

const JOB = 'merge-gate'
const REASON_RE = /^[a-z_]{1,48}$/

type LedgerOpts = Readonly<Record<string, unknown>>
/** The untyped .mjs members this module uses (typed dynamic import, as in remote-sharded-gate.mts). */
interface LeaseLibs {
  JOB_PROFILES: Record<string, { cores: number; ramGb: number; containers: number }>
  leaseTtlMs(job: string): number
  renewPlacementLease(id: string, o: LedgerOpts): unknown
  releasePlacementLease(id: string, o: LedgerOpts): boolean
  startLeaseHeartbeat(
    id: string,
    o: { renew: (id: string) => unknown; tag: string; log: (m: string) => void },
  ): () => void
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
let libs: Promise<LeaseLibs> | null = null
function leaseLibs(): Promise<LeaseLibs> {
  libs ??= Promise.all([
    import(sibling('./pool-profiles.mjs')),
    import(sibling('./pool-leases.mjs')),
    import(sibling('./merge-gate-placement.mjs')),
  ]).then(([pp, pl, mgp]) => ({ ...pp, ...pl, ...mgp }) as LeaseLibs)
  return libs
}

/**
 * Lease `local` for one gate run. Resolves an idempotent release() that never throws (a ledger failure is logged).
 * `log` (tests) replaces the stderr line writer.
 * A lease the ledger could not record is reported (`lease=unrecorded`); the gate still runs, never silently.
 */
export async function leaseLocalGate({
  reason,
  label,
  tag = 'merge-batch',
  wait = null,
  log = (m: string) => void process.stderr.write(`${m}\n`),
}: {
  readonly reason: string
  readonly label: string
  readonly tag?: string
  /** The wait of the gate that found no remote. */
  readonly wait?: JobWait | null
  readonly log?: (m: string) => void
}): Promise<() => void> {
  if (!REASON_RE.test(reason))
    throw new TypeError(`merge-gate-local-lease: invalid reason ${JSON.stringify(reason)}`)
  const lib = await leaseLibs()
  const prof = lib.JOB_PROFILES[JOB]
  const got = forceLocalLease({
    env: process.env,
    jobKind: JOB,
    wait,
    caller: `${tag}:local-gate`,
    ttlSec: lib.leaseTtlMs(JOB) / 1000,
    profile: { cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers },
  })
  const why = !got.ok && got.detail ? ` ledger_error=${JSON.stringify(got.detail)}` : ''
  log(
    `${tag}: PLACE node=local job=${JOB} reason=${reason} lease=${got.ok ? got.leaseId : 'unrecorded'}${why} (${label})`,
  )
  if (!got.ok) return () => {}
  const { leaseId, ledger } = got
  const renew = (id: string) => lib.renewPlacementLease(id, ledger)
  const stop = lib.startLeaseHeartbeat(leaseId, { renew, tag, log })
  let done = false
  return () => {
    if (done) return
    done = true
    stop()
    // A release failure must never replace the finished gate's verdict (this runs in the caller's `finally`).
    try {
      lib.releasePlacementLease(leaseId, ledger)
    } catch (err) {
      const msg = String((err as Error)?.message ?? err).split('\n')[0]
      log(`${tag}: lease release failed lease=${leaseId} (${msg}); it expires with its TTL`)
    }
  }
}
