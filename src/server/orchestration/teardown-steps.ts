/**
 * One run-timeline event when a teardown step starts and one when it ends, so a teardown that stalls names the step it
 * is in: the last `started` without an end.
 */
import { performance } from 'node:perf_hooks'
import { redact } from '../redact.ts'

export const TEARDOWN_STEP_EVENT = 'run.teardown.step'

type TeardownStep = 'engine_stop' | 'browser_close' | 'lab_seed_close'

type TeardownStepEnd =
  | { readonly state: 'done' }
  | { readonly state: 'failed'; readonly error: string }
  /** Chromium outlived its close, which had ended as `close` says, and was killed. */
  | {
      readonly state: 'force_killed'
      readonly close: 'settled' | 'failed' | 'timed_out'
      readonly deadlineMs: number
      readonly killedPids: readonly number[]
    }
  /** Not over by its deadline, with no browser process left to kill. */
  | { readonly state: 'abandoned'; readonly deadlineMs: number }

/** Must not throw: a lost event never stops a teardown (`Execution.safeEvent`). */
export type TeardownEmit = (kind: string, message: string, detail: Record<string, unknown>) => void

/** Records the start of `step`; the result records its end. */
export function startTeardownStep(
  emit: TeardownEmit,
  step: TeardownStep,
): (end: TeardownStepEnd) => void {
  const startedAt = performance.now()
  emit(TEARDOWN_STEP_EVENT, `Teardown ${step}: started`, { step, state: 'started' })
  return end =>
    emit(TEARDOWN_STEP_EVENT, `Teardown ${step}: ${end.state}`, {
      step,
      ...end,
      durationMs: Math.round(performance.now() - startedAt),
    })
}

/** Runs `run` as `step`; its result or its error is the caller's. */
export async function runTeardownStep<T>(
  emit: TeardownEmit,
  step: TeardownStep,
  run: () => Promise<T>,
): Promise<T> {
  const end = startTeardownStep(emit, step)
  try {
    const value = await run()
    end({ state: 'done' })
    return value
  } catch (error) {
    end({ state: 'failed', error: redact(error instanceof Error ? error.message : String(error)) })
    throw error
  }
}
