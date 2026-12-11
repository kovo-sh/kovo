/**
 * Round lifecycle for one isolated CodingProveHost verification-script round: timeout race, abort of
 * in-flight brokered sends, bounded drain, then host settlement (anonymous controls, settlement replays)
 * BEFORE `kovo.defer` cleanups run (so a cleanup can never delete the object a host control observes),
 * and cleanups + final drain BEFORE the caller releases its route-family write lease.
 *
 * Every grace wait is bounded by the round's own `timeoutMs` (a structural bound, no extra magic
 * constant): a round can therefore hold its lease for at most a small multiple of its own timeout, and
 * every bound that is hit emits a `coding_prove.*` counter instead of failing silently.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { type Context, Script } from 'node:vm'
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

/**
 * Run the round's script (`start` may throw synchronously, e.g. the VM's own sync timeout) and wait for
 * every adopted host operation. On any timeout the round's `abort` signal fires, and in-flight host
 * operations are drained (bounded by `timeoutMs`) before the timeout error propagates — so no brokered
 * write is still on the wire when deferred cleanups run or the write lease is released.
 */
export async function runRoundScriptWithTimeout(opts: {
  readonly round: 1 | 2
  readonly timeoutMs: number
  readonly start: () => unknown
  readonly scope: Pick<VmRejectionScope, 'drain'>
  readonly abort: AbortController
  /** Upstream cancellation ending the script phase like a timeout (`null`: the round has none, e.g. explore). */
  readonly cancel: AbortSignal | null
  readonly onCounter: Counter
}): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined
  let onCancel = noop
  try {
    if (opts.cancel?.aborted) throw new ProveRoundCancelledError(opts.round)
    const run = Promise.resolve(opts.start()).then(() => opts.scope.drain())
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(
          new ProveSandboxTimeoutError(
            `Verification script round ${opts.round} exceeded ${opts.timeoutMs}ms timeout`,
          ),
        )
      }, opts.timeoutMs)
      onCancel = () => reject(new ProveRoundCancelledError(opts.round))
      opts.cancel?.addEventListener('abort', onCancel, { once: true })
    })
    await Promise.race([run, timeout])
  } catch (err) {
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
    if (timer !== undefined) clearTimeout(timer)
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
 */
export async function runDeferredCleanups(
  deferred: readonly (() => unknown)[],
  graceMs: number,
  onCounter: Counter,
): Promise<void> {
  if (deferred.length === 0) return
  const cleanupAbort = new AbortController()
  const all = (async () => {
    for (const cleanup of [...deferred].reverse()) {
      try {
        await cleanupSignalStore.run(cleanupAbort.signal, () => Promise.resolve().then(cleanup))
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
