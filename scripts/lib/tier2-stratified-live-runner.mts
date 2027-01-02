import { runBoundedParallel } from '../../src/server/core/budgets/run-safety-budgets-parallel.ts'
import { isRunRefusal } from '../../src/server/core/budgets/turn-gate.ts'
import { RunLimitError } from '../../src/server/engine/run-limit-error.ts'
import type { TrialOutcome } from './tier2-stratified-report.mts'

/** Fisher–Yates with Mulberry32 draws. The input order and seed determine the permutation. */
export function shuffleWithSeed<T>(items: readonly T[], seed: number): T[] {
  const shuffled = [...items]
  let state = seed ^ Math.floor(seed / 2 ** 32)
  for (let i = shuffled.length - 1; i > 0; i--) {
    state = (state + 0x6d2b79f5) | 0
    let draw = Math.imul(state ^ (state >>> 15), state | 1)
    draw ^= draw + Math.imul(draw ^ (draw >>> 7), draw | 61)
    const j = Math.floor((((draw ^ (draw >>> 14)) >>> 0) / 2 ** 32) * (i + 1))
    const item = shuffled[i]!
    shuffled[i] = shuffled[j]!
    shuffled[j] = item
  }
  return shuffled
}

interface TrialRunOptions<J, T> {
  readonly concurrency: number
  readonly maxDecoyFp?: number
  readonly wallSignal: AbortSignal
  readonly onTrialError?: (job: J, error: unknown) => T
  readonly onSettled?: (job: J, trial: T) => void | Promise<void>
}

function isAbortFailure(error: unknown, reason: Error): boolean {
  const cause: unknown = error instanceof Error && isRunRefusal(error) ? error.cause : error
  return (
    cause === reason ||
    (cause instanceof Error &&
      cause.name === 'AbortError' &&
      (cause.cause === undefined || cause.cause === reason)) ||
    (cause instanceof RunLimitError && cause.code === 'run_aborted')
  )
}

/** Count each completed trial before its lane can start another, and drain active lanes before returning. */
export async function runStratifiedTrials<
  J extends { readonly isDecoy: boolean },
  T extends { readonly outcome: TrialOutcome },
>(
  jobs: readonly J[],
  runTrial: (job: J, signal: AbortSignal) => Promise<T>,
  { concurrency, maxDecoyFp, wallSignal, onTrialError, onSettled }: TrialRunOptions<J, T>,
) {
  const earlyAbort = new AbortController()
  const signal = AbortSignal.any([wallSignal, earlyAbort.signal])
  const trials: T[] = []
  let settledDecoyConvictions = 0
  const settled = await runBoundedParallel(
    jobs,
    concurrency,
    async job => {
      let trial: T
      try {
        trial = await runTrial(job, signal)
      } catch (error) {
        const reason: unknown = earlyAbort.signal.reason
        if (reason instanceof Error && signal.reason === reason && isAbortFailure(error, reason))
          throw reason
        if (onTrialError === undefined) throw error
        trial = onTrialError(job, error)
      }
      trials.push(trial)
      if (job.isDecoy && trial.outcome === 'convicted') {
        settledDecoyConvictions++
        if (
          !earlyAbort.signal.aborted &&
          maxDecoyFp !== undefined &&
          settledDecoyConvictions > maxDecoyFp
        )
          earlyAbort.abort(
            new Error(`Open-decoy convictions exceeded --max-decoy-fp ${maxDecoyFp}`),
          )
      }
      await onSettled?.(job, trial)
    },
    { signal: earlyAbort.signal },
  )
  const reason: unknown = earlyAbort.signal.reason
  for (const entry of settled)
    if (!entry.ok && (!earlyAbort.signal.aborted || entry.error !== reason)) throw entry.error
  return {
    trials,
    abortedEarly: earlyAbort.signal.aborted,
    abortReason: reason instanceof Error ? reason.message : null,
    settledTrialCount: trials.length,
    totalTrialCount: jobs.length,
    settledDecoyConvictions,
  }
}
