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
import type { ForkServedFrom } from '../../core/ports/target-forkability.ts'
import type { ForkSurveySettled } from '../../runtime/lab/lab-fork-pg-route.ts'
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
   * How much of `waitMs` this checkout's own topology surveys took (absent: none settled): waiting for one to start, and
   * one running. Overlaps count once, so the two never exceed `waitMs`. {@link surveySplitOf} says which are its own.
   */
  readonly surveyWaitMs?: number
  readonly surveyRunMs?: number
} & (
  | ({
      readonly outcome: 'delivered'
      readonly forkGrade: CheckedOutForkEntropy['kind']
      /** How long the VM clone took to restore (absent: no VM clone was served under this `forkId`). */
      readonly restoreMs?: number
    } & Pick<ProveForkUniverse, 'forkId' | 'servedFrom' | 'vitalityMs' | 'readmitMs'>)
  | { readonly outcome: 'refused'; readonly reason: ProveForkRefusal }
  /** It threw; `aborted` when its round or run ended first. */
  | { readonly outcome: 'failed' | 'aborted' }
)

type SurveySplit = Required<Pick<ForkCheckoutSettled, 'surveyWaitMs' | 'surveyRunMs'>>

/** The surveys settled so far in one checkout's async context; `null` once the checkout settled. */
type CheckoutSurveys = { settled: ForkSurveySettled[] | null }
const checkoutSurveys = new AsyncLocalStorage<CheckoutSurveys>()

// One subscriber for the process: the async context, not the meter, says in which checkout a survey settled.
subscribe('lab.fork.survey_settled', message => {
  checkoutSurveys.getStore()?.settled?.push(message as ForkSurveySettled) // the channel's one publisher
})

type VmCloneRestore = { readonly runId: string; readonly restoreMs: number }

/** Restores of served VM clones no checkout took yet, by `forkId`; a clone nobody takes goes with its run. */
const cloneRestores = new Map<string, VmCloneRestore>()

// A clone may be restored as a standby, long before and outside the context of the checkout it serves.
subscribe('lab.fork.vm_clone_served', message => {
  const { forkId, runId, restoreMs } = message as VmCloneRestore & { readonly forkId: string } // its one publisher
  cloneRestores.set(forkId, { runId, restoreMs })
})

/** Drop the restores `runId` leaves behind (registered as a run disposer by the composition root). */
export function disposeRunCloneRestores(runId: string): void {
  for (const [forkId, restore] of cloneRestores)
    if (restore.runId === runId) cloneRestores.delete(forkId)
}

/** The restore time of `forkId`'s clone, handed out once. */
function takeRestoreMs(forkId: string): Pick<VmCloneRestore, 'restoreMs'> | null {
  const restore = cloneRestores.get(forkId)
  if (restore === undefined) return null
  cloneRestores.delete(forkId)
  return { restoreMs: restore.restoreMs }
}

/**
 * The split of the checkout's own surveys. Its context also holds those of every launch it set off, and only a
 * `cold_launch` checkout waited for one: the first, as the queue boots for a checkout before it boots stock. Any other
 * launch is a replacement and counts nothing, nor does any launch of a checkout that got no fork. The lab hands a queued
 * checkout its fork from the context of the boot that freed one: that re-admission counts there, not here.
 */
function surveySplitOf(
  settled: readonly ForkSurveySettled[],
  servedFrom: ForkServedFrom | null,
): SurveySplit | null {
  const asked = settled.toSorted((a, b) => a.askedAt - b.askedAt)
  const launches = new Set(asked.flatMap(s => (s.ask === 'launch' ? [s.asker] : [])))
  if (servedFrom === 'cold_launch') {
    const [own] = launches
    if (own !== undefined) launches.delete(own)
  }
  const own = asked.filter(s => !launches.has(s.asker))
  if (own.length === 0) return null
  let [surveyWaitMs, surveyRunMs, countedTo] = [0, 0, -Infinity]
  for (const { askedAt, startedAt, endedAt } of own) {
    surveyWaitMs += Math.max(0, startedAt - Math.max(askedAt, countedTo))
    surveyRunMs += Math.max(0, endedAt - Math.max(startedAt, countedTo))
    countedTo = Math.max(countedTo, endedAt)
  }
  return { surveyWaitMs, surveyRunMs }
}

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
      ...universe,
      port: {
        forkability: signal => port.forkability(signal),
        fork: async <N extends ForkNeed>(
          signal: AbortSignal,
          purpose: ForkCheckoutPurpose,
          need: N,
        ) => {
          const startedAt = this.#runtime.monotonicNow()
          const surveys: CheckoutSurveys = { settled: [] }
          const waited = (servedFrom: ForkServedFrom | null) => {
            const waitMs = this.#runtime.monotonicNow() - startedAt
            const split = surveySplitOf(surveys.settled ?? [], servedFrom)
            surveys.settled = null // the launches it set off may outlive it
            return { purpose, waitMs, ...split }
          }
          let out: Awaited<ReturnType<typeof port.fork<N>>>
          try {
            out = await checkoutSurveys.run(surveys, () => port.fork(signal, purpose, need))
          } catch (error) {
            this.#onSettled({ ...waited(null), outcome: signal.aborted ? 'aborted' : 'failed' })
            throw error
          }
          const wait = waited(out.kind === 'forked' ? out.fork.servedFrom : null)
          if (out.kind === 'forked') {
            const { forkId, servedFrom, entropy, vitalityMs, readmitMs } = out.fork
            this.#latestMs.set(entropy.kind, wait.waitMs)
            const checks = { vitalityMs, readmitMs }
            const grade = { forkGrade: entropy.kind, ...takeRestoreMs(forkId) }
            const served = { forkId, servedFrom, ...checks, ...grade }
            this.#onSettled({ ...wait, outcome: 'delivered', ...served })
          } else this.#onSettled({ ...wait, outcome: 'refused', reason: out.reason })
          return out
        },
      },
    }
  }
}
