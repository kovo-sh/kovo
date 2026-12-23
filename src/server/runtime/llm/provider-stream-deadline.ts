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
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'

export interface ProviderStreamDeadline {
  readonly signal: AbortSignal
  /** First substantive frame: extend the deadline to the active-stream total (idempotent). */
  readonly noteActiveStream: () => void
  /** Clear the pending timer (the attempt settled). */
  readonly dispose: () => void
}

export function createProviderStreamDeadline(
  totalTimeoutMs: number,
  /** Request send on `runtime.monotonicNow()`. */
  startedAtMs: number,
  runtime: HostRuntime,
): ProviderStreamDeadline {
  const controller = new AbortController()
  let deadlineMs = totalTimeoutMs
  let extended = false
  let timer: HostTimer | undefined
  const arm = (): void => {
    timer?.dispose()
    timer = undefined
    if (controller.signal.aborted || !Number.isFinite(deadlineMs)) return
    timer = runtime.schedule(
      Math.max(0, startedAtMs + deadlineMs - runtime.monotonicNow()),
      () => {
        timer = undefined
        controller.abort(
          new DOMException('The operation was aborted due to timeout', 'TimeoutError'),
        )
      },
      'unref',
    )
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
      timer?.dispose()
      timer = undefined
    },
  }
}
