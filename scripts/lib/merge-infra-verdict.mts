/**
 * Merge-infra verdicts: the ONE place where a child-process / probe observation becomes something the merge
 * infrastructure may act on (scripts/merge-batch.mjs, merge-batch-*, merge-train-*, kovo-dispatch-repair-claim).
 *
 * A crash, spawn failure, timeout, kill or a run that named no verdict says nothing about the code under test, so
 * it is `inconclusive` (retry / GATE_UNAVAILABLE / keep waiting), never a terminal status (blame, MAIN_RED,
 * BLOCKED_KERNEL_REVIEW, "0 failures", "owner done"). Only a parsed, complete verdict is `conclusive`.
 *
 * Guarded by tests/merge-infra-verdict-guard.test.ts: a merge-infra module that observes a child exit (`close` /
 * `exit` handlers, `.signal`, `.exitCode`, `ETIMEDOUT`) outside a function using this module fails the gate.
 */

/** Why an observation produced no usable verdict. */
export type InfraFault = 'setup' | 'spawn' | 'timeout' | 'crash' | 'no_verdict'

export type InfraVerdict<T> =
  | { readonly kind: 'conclusive'; readonly value: T }
  | { readonly kind: 'inconclusive'; readonly fault: InfraFault; readonly detail: string }

export const conclusive = <T,>(value: T): InfraVerdict<T> => ({ kind: 'conclusive', value })
export const inconclusive = (fault: InfraFault, detail: string): InfraVerdict<never> => ({
  kind: 'inconclusive',
  fault,
  detail,
})

export function assertNever(x: never): never {
  throw new Error(`merge-infra-verdict: unhandled variant ${JSON.stringify(x)}`)
}

/** Exhaustive fold: every caller handles the inconclusive case explicitly. */
export function foldInfraVerdict<T, R>(
  v: InfraVerdict<T>,
  on: {
    readonly conclusive: (value: T) => R
    readonly inconclusive: (fault: InfraFault, detail: string) => R
  },
): R {
  switch (v.kind) {
    case 'conclusive':
      return on.conclusive(v.value)
    case 'inconclusive':
      return on.inconclusive(v.fault, v.detail)
    default:
      return assertNever(v)
  }
}

/** How a child process ended, as observed (local spawn, spawnSync, or a remote shell's `$?`). */
export type ChildExit =
  | { readonly kind: 'spawn_error'; readonly message: string }
  | { readonly kind: 'timed_out'; readonly detail: string }
  | { readonly kind: 'signaled'; readonly signal: string }
  | { readonly kind: 'exited'; readonly code: number }

/** `child_process` close(code, signal) -> ChildExit (`timedOut`: the caller's own wall clock fired the kill). */
export function closeExit(code: number | null, signal: string | null, timedOut: string): ChildExit {
  if (timedOut) return { kind: 'timed_out', detail: timedOut }
  if (signal !== null) return { kind: 'signaled', signal }
  return code === null ? { kind: 'signaled', signal: 'unknown' } : { kind: 'exited', code }
}

/** A shell `$?`: 124 = coreutils `timeout` expiry, > 128 = killed by signal `rc - 128`. */
export function shellExit(rc: number): ChildExit {
  if (rc === 124) return { kind: 'timed_out', detail: 'rc=124' }
  if (rc > 128) return { kind: 'signaled', signal: `SIG#${rc - 128}` }
  return { kind: 'exited', code: rc }
}

/**
 * Child exit -> verdict. Only an exit whose output `parse` turns into a complete verdict is conclusive; `parse`
 * returns null when the run named no verdict (e.g. non-zero exit without per-file results).
 */
export function childVerdict<T>(
  exit: ChildExit,
  label: string,
  parse: (code: number) => T | null,
): InfraVerdict<T> {
  switch (exit.kind) {
    case 'spawn_error':
      return inconclusive('spawn', `${label}: spawn failed: ${exit.message}`)
    case 'timed_out':
      return inconclusive('timeout', `${label}: timed out (${exit.detail})`)
    case 'signaled':
      return inconclusive('crash', `${label}: killed by ${exit.signal}`)
    case 'exited': {
      const value = parse(exit.code)
      return value === null
        ? inconclusive('no_verdict', `${label}: exited ${exit.code} without a verdict`)
        : conclusive(value)
    }
    default:
      return assertNever(exit)
  }
}

/** A failure that names nobody to blame is the check faulting, not a verdict on any member. */
export function blameVerdict<B>(blamed: readonly B[], detail: string): InfraVerdict<readonly B[]> {
  return blamed.length ? conclusive(blamed) : inconclusive('no_verdict', detail)
}
