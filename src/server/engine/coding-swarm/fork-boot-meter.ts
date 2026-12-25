/**
 * How long the run's latest fork checkout waited (`layer: engine`): the host-measured fork boot latency the stop gate
 * sizes its settle grace by (`runSettleGraceMs`). A checkout served by a warm standby waits next to nothing, so a run
 * whose standbys keep up keeps the fixed grace.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { ProveForkUniversePort } from '../../verify/coding-prove/prove-host-ports.ts'

export class ForkBootMeter {
  readonly #runtime: Pick<HostRuntime, 'monotonicNow'>
  #latestMs: number | null = null

  constructor(runtime: Pick<HostRuntime, 'monotonicNow'>) {
    this.#runtime = runtime
  }

  /** The latest delivered checkout's wait (`null`: no fork was delivered yet). */
  latestMs(): number | null {
    return this.#latestMs
  }

  /** `universe` with every delivered checkout timed; a refused or thrown one measures no boot. */
  metered(universe: ProveForkUniversePort): ProveForkUniversePort {
    if (universe.kind !== 'bound') return universe
    const { port } = universe
    return {
      kind: 'bound',
      port: {
        forkability: signal => port.forkability(signal),
        fork: async signal => {
          const startedAt = this.#runtime.monotonicNow()
          const out = await port.fork(signal)
          if (out.kind === 'forked') this.#latestMs = this.#runtime.monotonicNow() - startedAt
          return out
        },
      },
    }
  }
}
