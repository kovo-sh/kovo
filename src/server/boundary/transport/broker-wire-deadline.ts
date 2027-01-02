/**
 * The ONE wire deadline of a brokered H1/H2 exchange. It is armed at session binding and re-armed for each hop when its turn
 * at the origin has come and after its slot admission (queue and `Retry-After` waits never consume the network timeout);
 * every re-arm and the exchange's end (`ExchangeHooks.onSettled`) release the previous timer.
 */
import type { HostDeadline, HostRuntime } from '../../core/fx/host-runtime.ts'

/** Run `work` under a `timeoutMs` deadline; its timer is released as soon as `work` settles. */
export async function underDeadline<T>(
  runtime: HostRuntime,
  timeoutMs: number,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const deadline = runtime.deadline(timeoutMs)
  try {
    return await work(deadline.signal)
  } finally {
    deadline.dispose()
  }
}

export class ExchangeWireDeadline {
  readonly #runtime: HostRuntime
  #armed: HostDeadline | null = null
  #armedAt = 0

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
  }

  /** Restart the deadline `timeoutMs` from now; the returned signal also aborts with `caller`. */
  arm(caller: AbortSignal, timeoutMs: number): AbortSignal {
    this.dispose()
    this.#armed = this.#runtime.deadline(timeoutMs)
    this.#armedAt = this.#runtime.monotonicNow()
    return AbortSignal.any([caller, this.#armed.signal])
  }

  /** Time since the last restart. */
  elapsedMs(): number {
    return this.#runtime.monotonicNow() - this.#armedAt
  }

  dispose(): void {
    this.#armed?.dispose()
    this.#armed = null
  }
}
