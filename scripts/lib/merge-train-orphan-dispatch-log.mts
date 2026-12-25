/**
 * Orphan repair dispatch log reader (merge-train-orphan-sweep.mts `reconcileDispatches`): the structured rejection an
 * exited repair `kovo-dispatch` wrote into its own slice of the shared per-stream log, read from the launch's byte
 * offset. A startup rejection carries the dispatcher's own `[kovo-dispatch] error: <message>` line (the DAG plan,
 * lease and usage guards print it before `DISPATCH_REJECTED`), so the ledgered failure names the root cause, never
 * only the bare reason code. A `pool_unavailable` placement rejection happens after `DAG_START` and has no such line.
 * `dispatchEnd` types how the exited dispatch ended; `dispatchFault` names the ends that are infra faults (refunded).
 */
import { closeSync, fstatSync, openSync, readSync, statSync } from 'node:fs'
import { clipBytes, LINE_MAX_BYTES } from './kovo-dispatch-compact-output.mts'
import { assertNever } from './merge-infra-verdict.mts'

/** One exited dispatch's rejection: the dispatcher's reason code and its startup `error:` line (null when none). */
interface DispatchRejection {
  readonly reason: string
  readonly error: string | null
}

/** How one exited dispatch ended, read from its own log slice and the branch head. */
export type DispatchEnd =
  | ({ readonly kind: 'rejected' } & DispatchRejection)
  /** Killed before it wrote a byte (e.g. with the daemon's cgroup), and the branch never moved: it did no work. */
  | { readonly kind: 'died_before_output' }
  | { readonly kind: 'log_unreadable'; readonly detail: string }
  /** It ran: its outcome is whatever head it left. */
  | { readonly kind: 'ran' }

const ERROR_PREFIX = '[kovo-dispatch] error: '
const DISPATCHER_PREFIX = '[kovo-dispatch] '

/** Read only this launch's output, retaining at most a compact-output line across chunks. */
function* dispatchLogLines(logFile: string, logOffset: number): Generator<string> {
  const fd = openSync(logFile, 'r')
  try {
    const end = fstatSync(fd).size
    if (logOffset > end) throw new Error('dispatch log was truncated')
    const bytes = Buffer.alloc(Buffer.poolSize)
    let partial = ''
    for (let offset = logOffset; offset < end;) {
      const n = readSync(fd, bytes, 0, Math.min(bytes.length, end - offset), offset)
      if (n === 0) throw new Error('dispatch log was truncated during read')
      offset += n
      const lines = (partial + bytes.toString('utf8', 0, n)).split('\n')
      partial = lines.pop()!.slice(0, LINE_MAX_BYTES)
      yield* lines
    }
    if (partial) yield partial
  } finally {
    closeSync(fd)
  }
}

/** Read the dispatcher's structured rejection. DAG plan and pool config guards can also exit before DAG_START. */
function dispatchRejection(logFile: string, logOffset: number): DispatchRejection | undefined {
  let started = false
  let error: string | null = null
  let placementRejected = false
  for (const line of dispatchLogLines(logFile, logOffset)) {
    if (line.startsWith('[kovo-dispatch] DAG_START ')) started = true
    if (!started && error === null && line.startsWith(ERROR_PREFIX))
      error = clipBytes(line.slice(DISPATCHER_PREFIX.length).replace(/\r$/, ''))
    const reason = /^\[kovo-dispatch\] DISPATCH_REJECTED stream=\S+ reason=([\w-]+)\r?$/.exec(
      line,
    )?.[1]
    if (reason && reason !== 'preflight-review-failed' && !started) return { reason, error }
    if (reason === 'pool_unavailable') placementRejected = true
    // Placement happens after DAG_START. Require the corresponding final exit to rule out a recovered miss.
    if (placementRejected && line.startsWith('[kovo-dispatch] DAG_DONE exit=69 '))
      return { reason: 'pool_unavailable', error: null }
  }
  if (!started && error !== null) return { reason: 'pre_run', error }
}

/** The end of the exited dispatch whose output starts at `logOffset`; `headUnmoved`: the branch is still at the ticket's sha. */
export function dispatchEnd(
  logFile: string,
  logOffset: number,
  headUnmoved: () => boolean,
): DispatchEnd {
  try {
    const rejection = dispatchRejection(logFile, logOffset)
    if (rejection) return { kind: 'rejected', ...rejection }
    const silent = statSync(logFile).size === logOffset
    return silent && headUnmoved() ? { kind: 'died_before_output' } : { kind: 'ran' }
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return { kind: 'log_unreadable', detail: `dispatch_log_unreadable: ${why}` }
  }
}

/**
 * The infra fault of a dispatch that never did its repair (null: it ran, or its log names no verdict): the ledgered
 * reason (`dispatch_rejected:<reason>[ <error line>]`, `dispatch_died_before_output`) and its printed `key=value` form. A
 * reason carrying the dispatcher's `error:` text is JSON-quoted, a bare code prints as is.
 */
export function dispatchFault(end: DispatchEnd): { reason: string; printed: string } | null {
  switch (end.kind) {
    case 'rejected': {
      const reason = `dispatch_rejected:${end.reason}${end.error === null ? '' : ` ${end.error}`}`
      return { reason, printed: end.error === null ? reason : JSON.stringify(reason) }
    }
    case 'died_before_output':
      return { reason: 'dispatch_died_before_output', printed: 'dispatch_died_before_output' }
    case 'log_unreadable':
    case 'ran':
      return null
    default:
      return assertNever(end)
  }
}
