/**
 * arena-race cell placement over the warm farm (pmr-42dc475d1eb4). A `kovo-bench` cell runs on its operator-pinned
 * topology home node when one exists, else on the verified rootless registry node that warm-farm-placement's
 * `withFarmPeakRssLease({ anyNode: true, app })` admits at run time by the app's peak-RSS headroom (the same
 * primitive rolling-app-probe `--host auto` uses). Either way the cell holds that peak-RSS lease while it runs. No
 * admitted node fails the cell closed (`warm_farm_slot_unavailable`); it never silently runs on this host.
 * `--local` cells and in-process experiment cells run here, unleased.
 */

export type ArenaPlacement =
  | { readonly kind: 'local' }
  | { readonly kind: 'home'; readonly node: string }
  | { readonly kind: 'any_node' }

/** Static plan entry: `--local` / in-process cells stay here; bench cells keep a pinned home, else place at run time. */
export function planArenaPlacement(o: {
  readonly local: boolean
  readonly inProcess: boolean
  readonly homeNodeOf: () => string | null
}): ArenaPlacement {
  if (o.local || o.inProcess) return { kind: 'local' }
  const node = o.homeNodeOf()
  return node === null ? { kind: 'any_node' } : { kind: 'home', node }
}

/** Leased slot fields this runner reads (`acquireSlot`: `host` = the registry ssh host, else the node name). */
interface FarmSlot {
  readonly node: string
  readonly host?: string
}

type LeaseOutcome<T> =
  | { readonly placed: true; readonly slot: FarmSlot | null; readonly value: T }
  | { readonly placed: false; readonly reason: string }

/** warm-farm-placement exports this module uses (untyped .mjs: loaded through a typed dynamic import). */
interface WarmFarmPlacementLib {
  withFarmPeakRssLease<T>(
    spec: Record<string, unknown>,
    fn: (slot: FarmSlot | null) => Promise<T>,
  ): Promise<LeaseOutcome<T>>
}

/** An ssh destination that cannot be read as an ssh option (no leading `-`, no shell metacharacters). */
const SSH_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/

export interface ArenaPlacementContext {
  readonly target: string
  readonly topology: unknown
  readonly env: NodeJS.ProcessEnv
  /** How long admission may wait for a node (the per-cell `--timeout-sec`, else 0 = one admission attempt). */
  readonly waitMs: number
  /** Lease overrides (`probe`, `power`, `leaseOpts`, `measurePeakRss`) forwarded to `withFarmPeakRssLease`. */
  readonly lease: Readonly<Record<string, unknown>>
}

/**
 * Run `fn(node)` on the cell's placement: `null` = this host; a home node or the leased node's ssh host otherwise.
 * Throws `warm_farm_slot_unavailable` when no node is admitted and `warm_farm_placement_host_invalid` when the leased
 * slot names no ssh-safe host (both fail the cell closed; the race continues).
 */
export async function withArenaPlacement<T>(
  placement: ArenaPlacement,
  ctx: ArenaPlacementContext,
  fn: (node: string | null) => Promise<T>,
): Promise<T> {
  if (placement.kind === 'local') return fn(null)
  const href = new URL('./warm-farm-placement.mjs', import.meta.url).href
  const lib = (await import(href)) as WarmFarmPlacementLib
  const where = placement.kind === 'home' ? { node: placement.node } : { anyNode: true }
  const spec = { topology: ctx.topology, app: ctx.target, env: ctx.env, waitMs: ctx.waitMs }
  const r = await lib.withFarmPeakRssLease({ ...spec, ...where, ...ctx.lease }, async slot => {
    if (placement.kind === 'home') return fn(placement.node)
    const host = slot?.host ?? slot?.node ?? ''
    if (!SSH_HOST_RE.test(host))
      throw new Error(`warm_farm_placement_host_invalid: ${slot?.node ?? 'no_slot'}`)
    return fn(host)
  })
  if (!r.placed) throw new Error(`warm_farm_slot_unavailable: ${r.reason}`)
  return r.value
}
