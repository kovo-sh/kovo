import type { pollGithubDeviceFlowAction } from '../../actions.ts'
import { assertNever } from '../../shared/run-status.ts'

export type DeviceFlowPollResult = Awaited<ReturnType<typeof pollGithubDeviceFlowAction>>

/**
 * What the Device Flow poll loop does next. Only GitHub's terminal outcomes (`expired`, `denied`)
 * end the flow; `error` covers transient upstream failures (GitHub 5xx/429, network) and is retried
 * with backoff — a flow the server already dropped comes back as `expired` on the next poll.
 */
export type DeviceFlowPollStep =
  | { kind: 'wait'; intervalSec: number; slowDown: boolean }
  | { kind: 'retry'; message: string }
  | { kind: 'terminal'; message: string }
  | { kind: 'authorized'; result: Extract<DeviceFlowPollResult, { status: 'authorized' }> }

export function classifyDeviceFlowPoll(res: DeviceFlowPollResult): DeviceFlowPollStep {
  switch (res.status) {
    case 'pending':
      return { kind: 'wait', intervalSec: res.intervalSec, slowDown: false }
    case 'slow_down':
      return { kind: 'wait', intervalSec: res.intervalSec, slowDown: true }
    case 'authorized':
      return { kind: 'authorized', result: res }
    case 'expired':
    case 'denied':
      return { kind: 'terminal', message: res.error || 'GitHub sign-in did not complete.' }
    case 'error':
      return { kind: 'retry', message: res.error || 'GitHub sign-in polling failed.' }
    default:
      return assertNever(res, 'Unexpected GitHub Device Flow poll status')
  }
}

/** A thrown poll (network drop, 502/503 from a restarting server, 429) is always transient. */
export function classifyDeviceFlowPollFailure(err: unknown): DeviceFlowPollStep {
  return {
    kind: 'retry',
    message: err instanceof Error ? err.message : 'GitHub sign-in polling failed.',
  }
}

export function retryingCopy(message: string): string {
  return `${message} Retrying…`
}
