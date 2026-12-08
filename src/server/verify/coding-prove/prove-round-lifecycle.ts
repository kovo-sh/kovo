/**
 * Round lifecycle for one isolated CodingProveHost verification-script round: timeout race, abort of
 * in-flight brokered sends, and bounded drain BEFORE deferred cleanups run and BEFORE the caller
 * releases its route-family write lease.
 *
 * Every grace wait is bounded by the round's own `timeoutMs` (a structural bound, no extra magic
 * constant): a round can therefore hold its lease for at most a small multiple of its own timeout, and
 * every bound that is hit emits a `coding_prove.*` counter instead of failing silently.
 */
import type { VmRejectionScope } from './vm-rejection-scope.ts'

export class ProveSandboxTimeoutError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProveSandboxTimeoutError'
  }
}

export function isProveTimeoutError(err: unknown): boolean {
  if (err instanceof ProveSandboxTimeoutError) return true
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; message?: unknown }
    if (rec.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return true
    if (typeof rec.message === 'string' && /timed out/i.test(rec.message)) return true
  }
  return false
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
  readonly onCounter: Counter
}): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const run = Promise.resolve(opts.start()).then(() => opts.scope.drain())
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(
          new ProveSandboxTimeoutError(
            `Verification script round ${opts.round} exceeded ${opts.timeoutMs}ms timeout`,
          ),
        )
      }, opts.timeoutMs)
    })
    await Promise.race([run, timeout])
  } catch (err) {
    if (isProveTimeoutError(err)) {
      opts.abort.abort(err)
      opts.onCounter?.('coding_prove.timeout_aborted_inflight')
      if (!(await settlesWithin(opts.scope.drain(), opts.timeoutMs))) {
        opts.onCounter?.('coding_prove.timeout_drain_grace_exceeded')
      }
    }
    throw err
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

/** Run `kovo.defer` cleanups (LIFO), bounded as a whole by `graceMs`; errors never mask the verdict. */
export async function runDeferredCleanups(
  deferred: readonly (() => unknown)[],
  graceMs: number,
  onCounter: Counter,
): Promise<void> {
  if (deferred.length === 0) return
  const all = (async () => {
    for (const cleanup of [...deferred].reverse()) {
      try {
        await Promise.resolve(cleanup())
      } catch {
        onCounter?.('coding_prove.deferred_cleanup_error')
      }
    }
  })()
  if (!(await settlesWithin(all, graceMs))) {
    onCounter?.('coding_prove.deferred_cleanup_grace_exceeded')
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
