/**
 * Round lifecycle for one isolated CodingProveHost verification-script round: timeout race, abort of
 * in-flight brokered sends, bounded drain, then host settlement (anonymous controls, settlement replays)
 * BEFORE `kovo.defer` cleanups run (so a cleanup can never delete the object a host control observes),
 * and cleanups + final drain BEFORE the caller releases its route-family write lease.
 *
 * Every grace wait is bounded by the round's own `timeoutMs` (a structural bound, no extra magic
 * constant): a round can therefore hold its lease for at most a small multiple of its own timeout, and
 * every bound that is hit emits a `coding_prove.*` counter instead of failing silently. Each phase arms the
 * round's ONE {@link ProveRoundClock}, which also bounds every drain of the realm's own microtask queue (a
 * post-`await` script loop is terminated at the deadline, never freezing the host) and is paused while the
 * round queues behind a foreign origin quiesce hold.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { type Context, Script } from 'node:vm'
import { callInRealm, type ProveRoundClock, settleFromRealm } from './prove-realm-microtasks.ts'
import {
  runSettlePoll,
  type SettlePollResult,
  type SettlePollTimer,
  type SettleSample,
  settleBudgetMs,
} from './prove-settle-poll.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import type { VmRejectionScope } from './vm-rejection-scope.ts'

/**
 * Signal of the host phase currently executing (async-context scoped): host settlement or a `kovo.defer`
 * cleanup. Only work started from inside that host-invoked phase sees it; a halted script continuation
 * never does, so it can never borrow a host phase's live signal to issue new brokered writes.
 */
const cleanupSignalStore = new AsyncLocalStorage<AbortSignal>()

/** The signal governing a host call: the running host phase's own signal, else the script's round signal. */
export function effectiveRoundSignal(scriptSignal: AbortSignal): AbortSignal {
  return cleanupSignalStore.getStore() ?? scriptSignal
}

const noop = (): void => {}
const nextMacrotask = (): Promise<void> => new Promise<void>(resolve => setImmediate(resolve))

export class ProveSandboxTimeoutError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProveSandboxTimeoutError'
  }
}

/**
 * The SANDBOX's own timeout (round deadline / VM sync timeout). A brokered-send failure is classified first: a target
 * that timed out (`ProveHttpTransportError` "... timed out") is an `http_error`, never a `sandbox_timeout`.
 */
export function isProveTimeoutError(err: unknown): boolean {
  if (err instanceof ProveHttpTransportError) return false
  if (err instanceof ProveSandboxTimeoutError) return true
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; message?: unknown }
    if (rec.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return true
    if (typeof rec.message === 'string' && /timed out/i.test(rec.message)) return true
  }
  return false
}

/** The run's upstream cancellation (run abort / horizon signal) ended the round's script phase before it finished. */
export class ProveRoundCancelledError extends Error {
  constructor(round: 1 | 2) {
    super(`Verification script round ${round} cancelled: the run was aborted`)
    this.name = 'ProveRoundCancelledError'
  }
}

type Counter = ((name: string, delta?: number) => void) | undefined

/** Resolves `true` when `p` settles (fulfilled or rejected) within `ms`, else `false`. */
async function settlesWithin(p: Promise<unknown>, ms: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const settled = p.then(
    () => true,
    () => true,
  )
  const expired = new Promise<false>(resolve => {
    timer = setTimeout(() => resolve(false), ms)
  })
  try {
    return await Promise.race([settled, expired])
  } finally {
    clearTimeout(timer)
  }
}

/** The realm a round's script runs in and the round clock bounding it. */
export interface DrivenRealm {
  readonly realm: Context
  readonly clock: ProveRoundClock
}

/**
 * Run the round's script (`start` may throw synchronously, e.g. the VM's own sync timeout) and wait for
 * every adopted host operation, under the round clock (`driven`) armed with `timeoutMs`. On any timeout the round's
 * `abort` signal fires, and in-flight host operations are drained (bounded by `timeoutMs`) before the timeout
 * error propagates — so no brokered write is still on the wire when deferred cleanups run or the write lease
 * is released.
 */
export async function runRoundScriptWithTimeout(opts: {
  readonly round: 1 | 2
  readonly timeoutMs: number
  readonly start: () => unknown
  readonly scope: Pick<VmRejectionScope, 'drain'>
  readonly abort: AbortController
  readonly driven: DrivenRealm
  /** Upstream cancellation ending the script phase like a timeout (`null`: the round has none, e.g. explore). */
  readonly cancel: AbortSignal | null
  readonly onCounter: Counter
}): Promise<void> {
  const { realm, clock } = opts.driven
  let onCancel = noop
  // Armed BEFORE the script starts: a hop the script's synchronous part issues may already queue for a lease.
  const timeout = new Promise<never>((_resolve, reject) => {
    clock.arm(opts.timeoutMs, cause => {
      if (cause === 'realm_microtasks') opts.onCounter?.('coding_prove.realm_microtasks_timeout')
      reject(
        new ProveSandboxTimeoutError(
          `Verification script round ${opts.round} exceeded ${opts.timeoutMs}ms timeout`,
        ),
      )
    })
    onCancel = () => reject(new ProveRoundCancelledError(opts.round))
    opts.cancel?.addEventListener('abort', onCancel, { once: true })
  })
  // Observed by the race below; a synchronous `start` throw ends the clock before it can ever reject.
  timeout.catch(noop)
  try {
    if (opts.cancel?.aborted) throw new ProveRoundCancelledError(opts.round)
    const run = settleFromRealm(realm, opts.start()).then(() => opts.scope.drain())
    await Promise.race([run, timeout])
  } catch (err) {
    clock.end()
    const cancelled = err instanceof ProveRoundCancelledError
    if (cancelled || isProveTimeoutError(err)) {
      opts.abort.abort(err)
      const kind = cancelled ? 'cancel' : 'timeout'
      opts.onCounter?.(`coding_prove.${kind}_aborted_inflight`)
      if (!(await settlesWithin(opts.scope.drain(), opts.timeoutMs))) {
        opts.onCounter?.(`coding_prove.${kind}_drain_grace_exceeded`)
      }
    }
    throw err
  } finally {
    clock.end()
    opts.cancel?.removeEventListener('abort', onCancel)
  }
}

/**
 * Gate for every async `kovo.*` host capability of one round.
 *
 * - Halted caller (script signal aborted, or a cleanup whose own signal expired): the call parks on a
 *   never-settling VM-realm promise that is NOT adopted by the scope, so it can neither reach the wire
 *   nor feed a synchronous `catch`-and-retry microtask loop, and it never holds up {@link VmRejectionScope.drain}.
 * - Live caller: the op runs through the scope with the caller's effective signal, and its settlement is
 *   delivered only after a macrotask turn, so no `kovo.*` loop can starve the host's timeout timer.
 */
export function createRoundCallGate(opts: {
  readonly vmContext: Context
  readonly scope: Pick<VmRejectionScope, 'run'>
  readonly scriptSignal: AbortSignal
  readonly onCounter: Counter
}): <T>(op: (signal: AbortSignal) => Promise<T> | T) => Promise<T> {
  const VmPromise = new Script('Promise').runInContext(opts.vmContext) as PromiseConstructor
  return <T>(op: (signal: AbortSignal) => Promise<T> | T): Promise<T> => {
    const signal = effectiveRoundSignal(opts.scriptSignal)
    if (signal.aborted) {
      opts.onCounter?.('coding_prove.halted_call_parked')
      return new VmPromise<T>(noop)
    }
    return opts.scope.run(async () => {
      try {
        return await op(signal)
      } finally {
        await nextMacrotask()
      }
    })
  }
}

/**
 * Run host settlement after the script phase has been halted (script signal aborted, so straggling script
 * continuations park) and BEFORE `kovo.defer` cleanups. Settlement sends run under their OWN phase
 * signal, aborted once settlement ends so nothing it started can outlive the phase.
 */
export async function runHostSettlementPhase<T>(settle: () => Promise<T>): Promise<T> {
  const settleAbort = new AbortController()
  try {
    return await cleanupSignalStore.run(settleAbort.signal, settle)
  } finally {
    settleAbort.abort(new Error('host settlement phase ended'))
  }
}

/**
 * Run `kovo.defer` cleanups (LIFO), bounded as a whole by `graceMs`; errors never mask the verdict.
 * Cleanups run under their OWN signal (never a re-armed script signal), which is aborted once the
 * cleanup phase ends so straggling cleanup work cannot send after the round's lease is released.
 * A script cleanup runs as a job of its realm's queue, inside a drain bounded by the re-armed round clock.
 */
export async function runDeferredCleanups(
  deferred: readonly (() => unknown)[],
  graceMs: number,
  onCounter: Counter,
  driven: DrivenRealm,
): Promise<void> {
  if (deferred.length === 0) return
  const cleanupAbort = new AbortController()
  driven.clock.arm(graceMs, cause => {
    if (cause === 'realm_microtasks') onCounter?.('coding_prove.deferred_cleanup_realm_timeout')
  })
  const all = (async () => {
    for (const cleanup of [...deferred].reverse()) {
      try {
        await cleanupSignalStore.run(cleanupAbort.signal, () =>
          callInRealm(driven.realm, cleanup, []),
        )
      } catch {
        onCounter?.('coding_prove.deferred_cleanup_error')
      }
    }
  })()
  try {
    if (!(await settlesWithin(all, graceMs))) {
      onCounter?.('coding_prove.deferred_cleanup_grace_exceeded')
    }
  } finally {
    driven.clock.end()
    cleanupAbort.abort(new Error('deferred cleanup phase ended'))
  }
}

/** Stop accepting host calls and wait (bounded by `graceMs`) for in-flight ones before lease release. */
export async function closeAndDrainScope(
  scope: Pick<VmRejectionScope, 'drain' | 'close'>,
  graceMs: number,
  onCounter: Counter,
): Promise<void> {
  scope.close()
  if (!(await settlesWithin(scope.drain(), graceMs))) {
    onCounter?.('coding_prove.close_drain_grace_exceeded')
  }
}

/** Wall-clock settle timer: an abortable `setTimeout` that resolves (never rejects) on abort. */
const HOST_SETTLE_TIMER: SettlePollTimer = {
  now: () => Date.now(),
  wait: (ms, signal) =>
    new Promise<void>(resolve => {
      if (signal.aborted) return resolve()
      const done = (): void => {
        clearTimeout(timer)
        signal.removeEventListener('abort', done)
        resolve()
      }
      const timer = setTimeout(done, ms)
      signal.addEventListener('abort', done, { once: true })
    }),
}

/**
 * One `kovo.settle` poll of a live round: {@link runSettlePoll} under the caller's effective round signal (a halted
 * script's poll stops at its next read), with its budget clamped to the round clock's remaining time
 * ({@link settleBudgetMs}). A quiesce-window round (`readsOriginQuiesceWindow`) holds its exclusive origin lease
 * through every wait; any other round yields it via `releaseLease`.
 */
export function runRoundSettlePoll<T>(opts: {
  readonly clock: ProveRoundClock
  readonly scriptSignal: AbortSignal
  readonly windowMs: number | undefined
  readonly readsOriginQuiesceWindow: boolean
  readonly releaseLease: () => void
  readonly read: (signal: AbortSignal) => Promise<T>
  readonly project: (value: T) => SettleSample
  readonly onCounter: Counter
}): Promise<SettlePollResult<T>> {
  return runSettlePoll({
    read: opts.read,
    project: opts.project,
    budgetMs: settleBudgetMs(opts.windowMs, opts.clock.drainTimeoutMs()),
    signal: effectiveRoundSignal(opts.scriptSignal),
    timer: HOST_SETTLE_TIMER,
    readsOriginQuiesceWindow: opts.readsOriginQuiesceWindow,
    releaseLease: opts.releaseLease,
    onCounter: opts.onCounter,
  })
}
