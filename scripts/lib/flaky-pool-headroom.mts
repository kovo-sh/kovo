/**
 * Flaky fix-worker pacing by real pool headroom (no numeric cap). `probeFlakyHeadroom(wanted)` probes the pool
 * (pool-scheduler `probePool`, the registry `loadPoolConfig` resolves) and folds the live placement leases
 * (pool-leases `readLeaseSnapshot`) through the shared turbo model (pool-headroom `leaseInflight`). Then it places
 * `coding-worker` jobs (the kovo-dispatch job kind) one at a time with pool-scheduler `selectNode`, adding each
 * placement back as a fresh in-flight lease, until the scheduler answers `wait` or `wanted` jobs are placed.
 * The result is the number of fix workers the pool can take right now. `reason` is the scheduler's wait reason
 * (`pool_saturated`, `insufficient_ram`, `gate_priority`, ...), or '' when every wanted job fits.
 * Nothing is leased: kovo-dispatch places (and leases) each real job itself.
 */
import { readLeaseSnapshot } from './pool-leases.mjs'
import { loadPoolConfig } from './pool-registry.mts'

type Decision = { action: 'place'; node: string } | { action: 'wait'; reason: string }
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { leaseInflight, probePool, resolveProfile, selectNode } = (await import(
  sibling('../pool-scheduler.mjs')
)) as {
  leaseInflight(leases: readonly Lease[], now: number): Record<string, unknown>
  probePool(opts: { nodes: unknown[] }): Promise<{ nodes: unknown[] }>
  resolveProfile(kind: string): { cores: number; ramGb: number; containers?: number }
  selectNode(nodes: unknown[], kind: string, inflight: unknown, opts: object): Decision
}
const { withContainerReservations } = (await import(sibling('./pool-leases.mjs'))) as {
  withContainerReservations(nodes: unknown[], leases: readonly Lease[], now: number): unknown[]
}

/** kovo-dispatch's job kind for an implement worker (the dispatcher's JOB_KIND). */
const FIX_WORKER_JOB_KIND = 'coding-worker'

export interface FlakyHeadroom {
  /** Fix workers the pool admits right now (<= wanted). */
  readonly slots: number
  /** The scheduler's wait reason once it stopped placing; '' when all `wanted` fit. */
  readonly reason: string
}

interface Lease {
  readonly node: string
  readonly jobKind: string
  readonly cores: number
  readonly ramGb: number
  readonly containers?: number
  /** Epoch ms; ledger leases carry it untyped (pool-leases `LedgerLease`). */
  readonly startedAt?: unknown
}

export async function probeFlakyHeadroom(wanted: number): Promise<FlakyHeadroom> {
  if (wanted <= 0) return { slots: 0, reason: '' }
  const state = await probePool({ nodes: loadPoolConfig() })
  const snap = readLeaseSnapshot()
  const prof = resolveProfile(FIX_WORKER_JOB_KIND)
  const now = Date.now()
  const leases: Lease[] = [...snap.leases]
  for (let slots = 0; slots < wanted; slots++) {
    const nodes = withContainerReservations(state.nodes, leases, now)
    const d = selectNode(nodes, FIX_WORKER_JOB_KIND, leaseInflight(leases, now), {
      lastPlacedAt: snap.lastPlacedAt,
      gateDemand: snap.gateDemand,
    })
    if (d.action !== 'place') return { slots, reason: d.reason }
    leases.push({
      node: d.node,
      jobKind: FIX_WORKER_JOB_KIND,
      cores: prof.cores,
      ramGb: prof.ramGb,
      containers: prof.containers,
      startedAt: now,
    })
  }
  return { slots: wanted, reason: '' }
}
