/**
 * The host's one clock over the run's fork checkouts (`layer: engine`). Every checkout attempt is reported once as it
 * settles ({@link ForkCheckoutSettled}), and the latest delivered one's wait is the fork boot latency the stop gate sizes
 * its settle grace by (`runSettleGraceMs`). A checkout served by a warm standby waits next to nothing, so a run whose
 * standbys keep up keeps the fixed grace.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type {
  ForkCheckoutPurpose,
  ProveForkRefusal,
  ProveForkUniverse,
  ProveForkUniversePort,
} from '../../verify/coding-prove/prove-host-ports.ts'

/** How one checkout attempt ended: ids, enums and numbers only (a thrown one's text is `fork_checkout.unavailable`'s). */
export type ForkCheckoutSettled = {
  readonly purpose: ForkCheckoutPurpose
  readonly waitMs: number
} & (
  | ({ readonly outcome: 'delivered' } & Pick<ProveForkUniverse, 'forkId' | 'servedFrom'>)
  | { readonly outcome: 'refused'; readonly reason: ProveForkRefusal }
  /** It threw; `aborted` when its round or run ended first. */
  | { readonly outcome: 'failed' | 'aborted' }
)

export class ForkBootMeter {
  readonly #runtime: Pick<HostRuntime, 'monotonicNow'>
  readonly #onSettled: (checkout: ForkCheckoutSettled) => void
  #latestMs: number | null = null

  /** `onSettled` must not throw: it runs before the checkout's caller is answered. */
  constructor(
    runtime: Pick<HostRuntime, 'monotonicNow'>,
    onSettled: (checkout: ForkCheckoutSettled) => void,
  ) {
    this.#runtime = runtime
    this.#onSettled = onSettled
  }

  /** The latest delivered checkout's wait (`null`: no fork was delivered yet). */
  latestMs(): number | null {
    return this.#latestMs
  }

  /** `universe` with every checkout timed and reported; a refused or thrown one measures no boot. */
  metered(universe: ProveForkUniversePort): ProveForkUniversePort {
    if (universe.kind !== 'bound') return universe
    const { port } = universe
    return {
      kind: 'bound',
      port: {
        forkability: signal => port.forkability(signal),
        fork: async (signal, purpose) => {
          const startedAt = this.#runtime.monotonicNow()
          const waited = () => ({ purpose, waitMs: this.#runtime.monotonicNow() - startedAt })
          let out: Awaited<ReturnType<typeof port.fork>>
          try {
            out = await port.fork(signal, purpose)
          } catch (error) {
            this.#onSettled({ ...waited(), outcome: signal.aborted ? 'aborted' : 'failed' })
            throw error
          }
          const wait = waited()
          if (out.kind === 'forked') {
            this.#latestMs = wait.waitMs
            const { forkId, servedFrom } = out.fork
            this.#onSettled({ ...wait, outcome: 'delivered', forkId, servedFrom })
          } else this.#onSettled({ ...wait, outcome: 'refused', reason: out.reason })
          return out
        },
      },
    }
  }
}
