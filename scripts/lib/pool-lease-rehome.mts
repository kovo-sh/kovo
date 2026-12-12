/**
 * pool-lease-rehome: THE remote -> `local` lease re-home of a job whose remote node turned out unreachable
 * (`pool-exec --node auto` fallback and run-batch REMOTE_FALLBACK_LOCAL). The unreachable remote's lease is released
 * FIRST, then a lease is forced onto `local` (the job was already admitted against pool capacity; the fallback must
 * never strand it in a wait), so the ledger never shows a job on a dead node and the local run is never lease-less.
 *
 * Zero dependencies.
 */

import { createMemoryLeaseStore, leasesDisabled, transactPlacement } from './pool-leases.mjs'
import type { MemoryLeaseStore } from './pool-leases.mjs'

type Env = Readonly<Record<string, string | undefined>>
type Ledger = { readonly env: Env } | { readonly store: MemoryLeaseStore }

/** The reserved registry name of this host (`scripts/lib/pool-registry.mts`). */
export const LOCAL_NODE_NAME = 'local'

/**
 * Release the remote lease, then place the job on `local`. Synchronous when both steps are (run-batch's in-flight
 * ledger), else a Promise of `placeLocal()`'s result (pool-daemon client); `placeLocal` never runs before the release.
 */
export function rehomeLeaseToLocal<T>(steps: {
  readonly release: () => unknown
  readonly placeLocal: () => T
}): T | Promise<T> {
  const released = steps.release()
  return released instanceof Promise ? released.then(() => steps.placeLocal()) : steps.placeLocal()
}

let memoryStore: MemoryLeaseStore | null = null
/** The canonical ledger this process writes; a process-wide memory store when the file ledger is off (node --test). */
function processLedger(env: Env): Ledger {
  if (!leasesDisabled(env, process.execArgv)) return { env }
  memoryStore ??= createMemoryLeaseStore()
  return { store: memoryStore }
}

export type ForcedLocalLease =
  | {
      readonly ok: true
      readonly leaseId: string
      readonly node: string
      readonly local: true
      readonly via: 'ledger'
      readonly ledger: Ledger
    }
  /** `detail`: why (empty when the ledger simply recorded no lease, else the ledger write's first error line). */
  | { readonly ok: false; readonly reason: 'local_lease_unrecorded'; readonly detail: string }

/**
 * Record a lease forced onto `local` straight on the canonical ledger (pool-daemon's `/lease` has no force verb).
 * Acquire-shaped result: release / heartbeat it through pool-daemon's releaseLease / heartbeatLease with
 * `{ via, ledger }`. Never throws: a ledger write error is the `local_lease_unrecorded` failure (with `detail`), so a
 * caller that must still run the job (merge-gate local fallback) keeps its fallback path.
 */
export function forceLocalLease(o: {
  readonly env: Env
  readonly jobKind: string
  readonly caller: string
  readonly ttlSec: number
  readonly profile: { readonly cores: number; readonly ramGb: number; readonly containers: number }
}): ForcedLocalLease {
  let ledger: Ledger
  let lease: { readonly id: string } | null | undefined
  try {
    ledger = processLedger(o.env)
    ;({ lease } = transactPlacement({
      ...ledger,
      jobKind: o.jobKind,
      select: () => ({ action: 'place', node: LOCAL_NODE_NAME, local: true, forced: true }),
      lease: () => ({
        jobKind: o.jobKind,
        caller: o.caller,
        pid: process.pid,
        ttlMs: Math.max(1000, Math.round(o.ttlSec * 1000) || 0),
        cores: o.profile.cores,
        ramGb: o.profile.ramGb,
        containers: o.profile.containers,
      }),
    }))
  } catch (err) {
    const detail = String((err as Error)?.message ?? err).split('\n')[0] || 'ledger error'
    return { ok: false, reason: 'local_lease_unrecorded', detail }
  }
  if (!lease) return { ok: false, reason: 'local_lease_unrecorded', detail: '' }
  return { ok: true, leaseId: lease.id, node: LOCAL_NODE_NAME, local: true, via: 'ledger', ledger }
}
