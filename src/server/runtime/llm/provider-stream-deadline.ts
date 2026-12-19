/**
 * Per-attempt total deadline of one provider request (`provider.ts` `makeFetch`).
 *
 * Before substantive output the attempt may run for `totalTimeoutMs` from request send. The first substantive frame
 * (`noteActiveStream`) extends the deadline once to `resolveActiveStreamTotalTimeoutMs(totalTimeoutMs)`, still measured
 * from request send, so a healthy stream is never cut mid-body. Liveness stays with the first-event / idle watchdogs.
 * On expiry the signal aborts with the same DOM `TimeoutError` `AbortSignal.timeout` raises, so the shared stall
 * classifier still reports `llm.stall.deadline`.
 */
import { resolveActiveStreamTotalTimeoutMs } from '../../core/budgets/run-safety-budgets-llm.ts'

export interface ProviderStreamDeadline {
  readonly signal: AbortSignal
  /** First substantive frame: extend the deadline to the active-stream total (idempotent). */
  readonly noteActiveStream: () => void
  /** Clear the pending timer (the attempt settled). */
  readonly dispose: () => void
}

export function createProviderStreamDeadline(
  totalTimeoutMs: number,
  startedAtMs: number,
  now: () => number,
): ProviderStreamDeadline {
  const controller = new AbortController()
  let deadlineMs = totalTimeoutMs
  let extended = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const arm = (): void => {
    if (timer) clearTimeout(timer)
    timer = undefined
    if (controller.signal.aborted || !Number.isFinite(deadlineMs)) return
    timer = setTimeout(
      () => {
        timer = undefined
        controller.abort(
          new DOMException('The operation was aborted due to timeout', 'TimeoutError'),
        )
      },
      Math.max(0, startedAtMs + deadlineMs - now()),
    )
    timer.unref?.()
  }
  arm()
  return {
    signal: controller.signal,
    noteActiveStream: () => {
      if (extended || controller.signal.aborted) return
      extended = true
      const next = resolveActiveStreamTotalTimeoutMs(totalTimeoutMs)
      if (next === deadlineMs) return
      deadlineMs = next
      arm()
    },
    dispose: () => {
      if (timer) clearTimeout(timer)
      timer = undefined
    },
  }
}
