/**
 * How many review conversations one pass (`attorney-runner.ts`) keeps open at once, driven by the provider's live health.
 *
 * The burst opens at `affordable`, the width the caller's budget pays for (every case while money is left), so a healthy
 * provider never waits on a warm-up. A provider fault episode halves the target from what is really in flight, never below
 * one; every review that ends healthy raises it by one, back up to `affordable`. Shrinking revokes no open conversation:
 * the next ones wait until enough of them ended.
 *
 * Waiting cases open in queue order. A case that waits on another review's verdict asks for its slot only afterwards, so
 * it holds none meanwhile. The state is a pure function of the order of calls: no clock, no randomness.
 */

/** A provider fault that says the provider is strained (a `429` is paced per turn by `llm-concurrency-governor.ts`). */
export type ProviderStrain = 'stream_drop' | 'stall_timeout'

/** Subscribe to the provider's fault episodes; returns the unsubscribe. */
export type ProviderStrainFeed = (listener: (strain: ProviderStrain) => void) => () => void

/** How a slot's review ended: only a `healthy` one is evidence that the provider keeps up. */
export type SlotEnd = 'healthy' | 'neutral'

export interface BurstTelemetry {
  /** The most conversations open at once. */
  readonly peakInFlight: number
  /** Times the target grew after a healthy review. */
  readonly ramps: number
  /** Fault episodes that backed the pass off, per kind. */
  readonly backoffs: Readonly<Record<ProviderStrain, number>>
  /** The narrowest target the pass ran at. */
  readonly lowestTarget: number
}

export interface AttorneyBurstPacer {
  /** Resolves `true` once the case at `position` of the queue may open, `false` when `signal` aborted first. */
  readonly admit: (position: number) => Promise<boolean>
  /** Give an admitted slot back. */
  readonly release: (end: SlotEnd) => void
  readonly target: () => number
  readonly telemetry: () => BurstTelemetry
  readonly dispose: () => void
}

export function createAttorneyBurstPacer(input: {
  readonly affordable: number
  readonly onProviderStrain: ProviderStrainFeed
  readonly signal: AbortSignal
}): AttorneyBurstPacer {
  const { signal } = input
  const affordable = Math.max(1, Math.floor(input.affordable))
  let target = affordable
  let lowestTarget = target
  let inFlight = 0
  let peakInFlight = 0
  let ramps = 0
  const backoffs: Record<ProviderStrain, number> = { stream_drop: 0, stall_timeout: 0 }
  const waiting: { readonly position: number; readonly settle: (admitted: boolean) => void }[] = []

  const grant = (): void => {
    while (inFlight < target) {
      const next = waiting.shift()
      if (next === undefined) return
      inFlight += 1
      peakInFlight = Math.max(peakInFlight, inFlight)
      next.settle(true)
    }
  }
  const onAbort = (): void => {
    for (const { settle } of waiting.splice(0)) settle(false)
  }
  signal.addEventListener('abort', onAbort, { once: true })
  const unsubscribe = input.onProviderStrain(strain => {
    backoffs[strain] += 1
    // From the real load: halving a target the pass never filled would relieve nothing.
    target = Math.max(1, Math.floor(Math.min(target, inFlight) / 2))
    lowestTarget = Math.min(lowestTarget, target)
  })

  return {
    admit: position =>
      new Promise(settle => {
        if (signal.aborted) return settle(false)
        const later = waiting.findIndex(w => w.position > position)
        waiting.splice(later < 0 ? waiting.length : later, 0, { position, settle })
        grant()
      }),
    release: end => {
      inFlight -= 1
      if (end === 'healthy' && target < affordable) {
        target += 1
        ramps += 1
      }
      grant()
    },
    target: () => target,
    telemetry: () => ({ peakInFlight, ramps, backoffs: { ...backoffs }, lowestTarget }),
    dispose: () => {
      unsubscribe()
      signal.removeEventListener('abort', onAbort)
    },
  }
}
