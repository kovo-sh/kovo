/**
 * Is the gate pool busy? (CPU-MELTDOWN a.) A merge gate's CPU cost is nearly fixed however many branches it holds, and
 * gates that overlap on a saturated pool slow each other. So while the pool is busy the train runs one gate at a time
 * (merge-train-speculative.mts `SPECULATIVE_DEFER reason=pool_busy`) and the waiting tickets join the next batch.
 *
 * The signal is the scheduler's own probe over the remotes a merge gate could take (pool-headroom `gateDemandRemotes`):
 * each node's free share is `1 - load1 / usable cores`, capped by its sustained CPU stall (`psi cpu` peak), and the
 * pool's is their core-weighted mean. The one-minute load is read instead of the 200 ms busy sample because a train
 * decision outlives a sample: a two-second lull between two test shards is not room for another gate.
 *
 * Hysteresis reuses the scheduler's two admission bars: busy below STANDARD_ADMISSION_RATIO, room again from
 * HEALTHY_HEADROOM_RATIO. In between, and while no node can be read, the last state stands.
 */
type Headroom = {
  readonly STANDARD_ADMISSION_RATIO: number
  readonly HEALTHY_HEADROOM_RATIO: number
  computeHeadroom(node: ProbedGateNode): { readonly usableCores: number }
  gateDemandRemotes(nodes: readonly ProbedGateNode[]): readonly ProbedGateNode[]
}
const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as Headroom

/** The probed node fields this reads (pool-scheduler `probePool`); the rest feed pool-headroom. */
export type ProbedGateNode = {
  readonly name: string
  readonly nproc?: number
  readonly load1?: number
  readonly pressure?: { readonly cpu?: { readonly peak?: number | null } | null } | null
  readonly [field: string]: unknown
}

/** `free`: the pool's free share in [0, 1], or null when no gate node could be read. */
export type PoolLoad = { readonly kind: 'busy' | 'room'; readonly free: number | null }
export interface PoolBusy {
  /** The pool's state now; readings younger than one kernel load sample are shared. */
  readonly read: () => Promise<PoolLoad>
}

/** The kernel recomputes the load average every 5 s (LOAD_FREQ): a fresher probe reads the same number. */
const LOAD_SAMPLE_MS = 5000

/** Core-weighted free share of the gate nodes in `nodes` (null: none could be read). */
export function gatePoolFreeShare(nodes: readonly ProbedGateNode[]): number | null {
  let free = 0
  let cores = 0
  for (const n of headroom.gateDemandRemotes(nodes)) {
    const { usableCores } = headroom.computeHeadroom(n)
    if (!Number.isFinite(n.load1) || !(usableCores > 0)) continue
    const unstalled = 1 - (n.pressure?.cpu?.peak ?? 0) / 100
    const share = Math.min(1 - Number(n.load1) / usableCores, unstalled)
    free += Math.max(0, share) * usableCores
    cores += usableCores
  }
  return cores > 0 ? free / cores : null
}

/** Below the scheduler's admission bar: the pool has no room for another gate. */
export const enteringBusy = (free: number | null): boolean =>
  free !== null && free < headroom.STANDARD_ADMISSION_RATIO

const nextKind = (last: PoolLoad['kind'], free: number | null): PoolLoad['kind'] => {
  if (free === null) return last
  if (last === 'busy') return free >= headroom.HEALTHY_HEADROOM_RATIO ? 'room' : 'busy'
  return enteringBusy(free) ? 'busy' : 'room'
}

/** A stateful reader over `probe` (one per consumer process, so the hysteresis spans its cycles). */
export function createPoolBusy(io: {
  readonly probe: () => Promise<readonly ProbedGateNode[]>
  readonly now?: () => number
}): PoolBusy {
  const now = io.now ?? Date.now
  let kind: PoolLoad['kind'] = 'room'
  let sampledAt = -Infinity
  let sample: Promise<PoolLoad> | null = null
  const measure = async (): Promise<PoolLoad> => {
    // An unreadable pool keeps the last state: it never opens or closes the train by itself.
    const free = await io.probe().then(gatePoolFreeShare, () => null)
    kind = nextKind(kind, free)
    return { kind, free }
  }
  return {
    read: () => {
      if (sample === null || now() - sampledAt >= LOAD_SAMPLE_MS) {
        sampledAt = now()
        sample = measure()
      }
      return sample
    },
  }
}

/** The reader of a train that gates on no real pool (injected gates in tests). */
export const POOL_HAS_ROOM: PoolBusy = {
  read: () => Promise.resolve({ kind: 'room', free: null }),
}
