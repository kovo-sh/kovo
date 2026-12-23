/**
 * pool-lease-cpu-floor: a live pool lease keeps its recorded (billed) cores charged against its node until the probe
 * can see them.
 *
 * pool-headroom `leaseInflight` decays a lease's CPU launch reservation to 0 over LAUNCH_CPU_DECAY_MS, assuming load1
 * and the heavy census carry the job by then. An API-bound worker (coding / codex worker) is idle at launch and runs
 * its CPU-heavy children (tsc, test suites, self-checks) minutes later, so 45 s after placement it charged nothing:
 * an idle-looking node kept admitting workers wave after wave until their bursts overlapped (20 workers onto one
 * node at 25-55% reported headroom).
 *
 * The floor keeps every live lease's recorded `cores` (pool-leases `cores`, billed through pool-headroom
 * `billedProfile`: the same cost the fit check used) charged for the lease's life, combined with the probe by `max`,
 * never by sum:
 *
 *   demand = max(measured + launch, untrackedHeavy + leased)
 *
 *  - `measured` = max(dual-horizon CPU load, untracked heavy reserve), `launch` = the decayed launch fold: the probe
 *    cannot see a just-placed job yet, so its launch cost stacks on top of live load (unchanged behaviour).
 *  - `untrackedHeavy + leased`: the ledger's expectation for the node. `untrackedHeavy` (pool-headroom
 *    `untrackedHeavyCores`) already drops one probed heavy group per tracked lease, so a lease and its own group are
 *    never both counted here.
 *  - Once the probe sees a lease's job using at least its billed cores, `measured` wins the `max`: nothing is deducted
 *    twice. A hand-built inflight without `leasedCores` leaves the floor at the heavy reserve (no change).
 */

/** The cores one node's headroom deducts, and the share of them only the lease floor accounts for. */
export type LeaseCpuDemand = {
  /** Cores deducted from the node's usable cores. */
  readonly demandCores: number
  /** `demandCores` minus `measured + launch`: the leased cores the probe cannot see yet (>= 0). */
  readonly leaseFloorCores: number
}

const nonNegative = (v: number): number => (Number.isFinite(v) && v > 0 ? v : 0)

/** Combine measured load, the launch fold and the live leases' recorded cores into one node's CPU demand. */
export function leaseCpuDemand(o: {
  readonly measuredCores: number
  readonly launchCores: number
  readonly untrackedHeavyCores: number
  readonly leasedCores: number
}): LeaseCpuDemand {
  const load = nonNegative(o.measuredCores) + nonNegative(o.launchCores)
  const floor = nonNegative(o.untrackedHeavyCores) + nonNegative(o.leasedCores)
  const demandCores = Math.max(load, floor)
  return { demandCores, leaseFloorCores: demandCores - load }
}
