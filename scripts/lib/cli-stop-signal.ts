/** The signals that stop a `kovo scan`, for as long as its run can be stopped. */

const STOP_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const
type StopSignal = (typeof STOP_SIGNALS)[number]

export interface CliStopSignal {
  /** The signal that stopped the scan, `null` while none came. */
  readonly received: () => StopSignal | null
  readonly dispose: () => void
}

/**
 * Calls `stop` on the first signal. The sandbox exit hooks (`sandbox-exit-hooks.ts`) put themselves first and remove the
 * containers; `stop` runs in the same turn, so it must stop the run before it returns: no failed shell command is seen
 * before that. With the first signal every listener here is gone, so a second one of any kind ends the process at once.
 */
export function onCliStopSignal(stop: (signal: StopSignal) => void): CliStopSignal {
  let received: StopSignal | null = null
  const dispose = (): void => {
    for (const signal of STOP_SIGNALS) process.off(signal, onSignal)
  }
  const onSignal = (signal: StopSignal): void => {
    received = signal
    dispose()
    stop(signal)
  }
  // Behind the exit hooks, and not removed before its turn: they end the process when nobody else listens.
  for (const signal of STOP_SIGNALS) process.on(signal, onSignal)
  return { received: () => received, dispose }
}
