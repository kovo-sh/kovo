import {
  childVerdict,
  closeExit,
  gateVerdict,
  type InfraVerdict,
  type VerdictExits,
} from './merge-infra-verdict.mts'

/**
 * Adapt a synchronous gate process without losing spawn errors or the timeout behind a kill. Only an exit `exits`
 * lists is a verdict (gateVerdict); every other end is inconclusive.
 */
export function syncGateVerdict<T>(
  result: { status: number | null; signal?: string | null; error?: Error },
  label: string,
  exits: VerdictExits<T>,
): InfraVerdict<T> {
  const { status, signal, error } = result
  const exit = error
    ? (error as NodeJS.ErrnoException).code === 'ETIMEDOUT'
      ? { kind: 'timed_out' as const, detail: error.message }
      : { kind: 'spawn_error' as const, message: error.message }
    : closeExit(status, signal ?? null, '')
  return exit.kind === 'exited'
    ? gateVerdict(exit.code, label, exits)
    : childVerdict<T>(exit, label, () => null)
}
