/**
 * The host's one clock over the run's fork checkouts (`layer: engine`). Every checkout attempt is reported once as it
 * settles ({@link ForkCheckoutSettled}), and the latest delivered one's wait is the fork boot latency the stop gate sizes
 * its settle grace by (`runSettleGraceMs`). Waits are kept per entropy grade: a clone resumed in a fraction of a second
 * says nothing of the full boot Round 2 still has to wait for. A checkout served by a warm standby waits next to nothing,
 * so a run whose standbys keep up keeps the fixed grace.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { subscribe } from 'node:diagnostics_channel'
import type { CheckedOutForkEntropy, ForkNeed } from '../../core/ports/fork-entropy.ts'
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
  /**
   * Summed over the topology surveys that settled in this checkout's async context (absent: none did): the wait for each
   * to start, and its run. Surveys may overlap, so the sums are no partition of `waitMs`.
   * The lab hands a queued checkout its fork from the context of the boot that freed one: that survey is not counted here,
   * while one of a stock boot this checkout started is, if it settles first.
   */
  readonly surveyWaitMs?: number
  readonly surveyRunMs?: number
} & (
  | ({ readonly outcome: 'delivered' } & Pick<ProveForkUniverse, 'forkId' | 'servedFrom'>)
  | { readonly outcome: 'refused'; readonly reason: ProveForkRefusal }
  /** It threw; `aborted` when its round or run ended first. */
  | { readonly outcome: 'failed' | 'aborted' }
)

type SurveySplit = Required<Pick<ForkCheckoutSettled, 'surveyWaitMs' | 'surveyRunMs'>>

/** The checkout whose async context a survey settles in, with its split so far. */
const checkoutSurveys = new AsyncLocalStorage<{ split: SurveySplit | null }>()

// One subscriber for the process: the async context, not the meter, says whose survey it was.
subscribe('lab.fork.survey_settled', message => {
  const checkout = checkoutSurveys.getStore()
  if (checkout === undefined) return
  const { surveyWaitMs, surveyRunMs } = message as SurveySplit // the channel's one publisher
  checkout.split = {
    surveyWaitMs: (checkout.split?.surveyWaitMs ?? 0) + surveyWaitMs,
    surveyRunMs: (checkout.split?.surveyRunMs ?? 0) + surveyRunMs,
  }
})

export class ForkBootMeter {
  readonly #runtime: Pick<HostRuntime, 'monotonicNow'>
  readonly #onSettled: (checkout: ForkCheckoutSettled) => void
  readonly #latestMs = new Map<CheckedOutForkEntropy['kind'], number>()

  /** `onSettled` must not throw: it runs before the checkout's caller is answered. */
  constructor(
    runtime: Pick<HostRuntime, 'monotonicNow'>,
    onSettled: (checkout: ForkCheckoutSettled) => void,
  ) {
    this.#runtime = runtime
    this.#onSettled = onSettled
  }

  /** The slowest grade's latest delivered checkout's wait (`null`: no fork was delivered yet). */
  latestMs(): number | null {
    return this.#latestMs.size === 0 ? null : Math.max(...this.#latestMs.values())
  }

  /** `universe` with every checkout timed and reported; a refused or thrown one measures no boot. */
  metered(universe: ProveForkUniversePort): ProveForkUniversePort {
    if (universe.kind !== 'bound') return universe
    const { port } = universe
    return {
      kind: 'bound',
      port: {
        forkability: signal => port.forkability(signal),
        fork: async <N extends ForkNeed>(
          signal: AbortSignal,
          purpose: ForkCheckoutPurpose,
          need: N,
        ) => {
          const startedAt = this.#runtime.monotonicNow()
          const surveys: { split: SurveySplit | null } = { split: null }
          const waited = () => ({
            purpose,
            waitMs: this.#runtime.monotonicNow() - startedAt,
            ...surveys.split,
          })
          let out: Awaited<ReturnType<typeof port.fork<N>>>
          try {
            out = await checkoutSurveys.run(surveys, () => port.fork(signal, purpose, need))
          } catch (error) {
            this.#onSettled({ ...waited(), outcome: signal.aborted ? 'aborted' : 'failed' })
            throw error
          }
          const wait = waited()
          if (out.kind === 'forked') {
            const { forkId, servedFrom, entropy } = out.fork
            this.#latestMs.set(entropy.kind, wait.waitMs)
            this.#onSettled({ ...wait, outcome: 'delivered', forkId, servedFrom })
          } else this.#onSettled({ ...wait, outcome: 'refused', reason: out.reason })
          return out
        },
      },
    }
  }
}
