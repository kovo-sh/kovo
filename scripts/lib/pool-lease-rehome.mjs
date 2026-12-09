/**
 * pool-lease-rehome: THE remote -> `local` lease re-home of a job whose remote node turned out unreachable
 * (`pool-exec --node auto` fallback and run-batch REMOTE_FALLBACK_LOCAL). The unreachable remote's lease is released
 * FIRST, then a lease is forced onto `local` (the job was already admitted against pool capacity; the fallback must
 * never strand it in a wait), so the ledger never shows a job on a dead node and the local run is never lease-less.
 *
 * Zero dependencies.
 */

import { createMemoryLeaseStore, leasesDisabled, transactPlacement } from './pool-leases.mjs'

/** The reserved registry name of this host (`scripts/lib/pool-registry.mts`). */
export const LOCAL_NODE_NAME = 'local'

/**
 * Release the remote lease, then place the job on `local`. Synchronous when both steps are (run-batch's in-flight
 * ledger), else a Promise of `placeLocal()`'s result (pool-daemon client); `placeLocal` never runs before the release.
 */
export function rehomeLeaseToLocal({ release, placeLocal }) {
  const released = release()
  return typeof released?.then === 'function' ? released.then(() => placeLocal()) : placeLocal()
}

let memoryStore = null
/** The canonical ledger this process writes; a process-wide memory store when the file ledger is off (node --test). */
function processLedger(env) {
  if (!leasesDisabled(env, process.execArgv)) return { env }
  memoryStore ??= createMemoryLeaseStore()
  return { store: memoryStore }
}

/**
 * Record a lease forced onto `local` straight on the canonical ledger (pool-daemon's `/lease` has no force verb).
 * Returns an acquireLease-shaped `{ ok, leaseId, node, local, via: 'ledger', ledger }`: release / heartbeat it
 * through pool-daemon's releaseLease / heartbeatLease with `{ via, ledger }`.
 */
export function forceLocalLease({ env = process.env, jobKind, caller, ttlSec, profile }) {
  const ledger = processLedger(env)
  const { lease } = transactPlacement({
    ...ledger,
    jobKind,
    select: () => ({ action: 'place', node: LOCAL_NODE_NAME, local: true, forced: true }),
    lease: () => ({
      jobKind,
      caller,
      pid: process.pid,
      ttlMs: Math.max(1000, Math.round(Number(ttlSec) * 1000) || 0),
      cores: profile.cores,
      ramGb: profile.ramGb,
      containers: profile.containers,
    }),
  })
  if (!lease) return { ok: false, reason: 'local_lease_unrecorded' }
  return { ok: true, leaseId: lease.id, node: LOCAL_NODE_NAME, local: true, via: 'ledger', ledger }
}
