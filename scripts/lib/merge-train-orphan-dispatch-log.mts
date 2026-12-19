/**
 * Orphan repair dispatch log reader (merge-train-orphan-sweep.mts `reconcileDispatches`): the structured rejection an
 * exited repair `kovo-dispatch` wrote into its own slice of the shared per-stream log, read from the launch's byte
 * offset. A startup rejection carries the dispatcher's own `[kovo-dispatch] error: <message>` line (the DAG plan,
 * lease and usage guards print it before `DISPATCH_REJECTED`), so the ledgered failure names the root cause, never
 * only the bare reason code. A `pool_unavailable` placement rejection happens after `DAG_START` and has no such line.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { clipBytes, LINE_MAX_BYTES } from './kovo-dispatch-compact-output.mts'

/** One exited dispatch's rejection: the dispatcher's reason code and its startup `error:` line (null when none). */
export interface DispatchRejection {
  readonly reason: string
  readonly error: string | null
}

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
export function dispatchRejection(
  logFile: string,
  logOffset: number,
): DispatchRejection | undefined {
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

/**
 * The ledgered failure reason (`dispatch_rejected:<reason>[ <error line>]`) and its printed `key=value` form: a reason
 * carrying the dispatcher's `error:` text is JSON-quoted, a bare code prints as is.
 */
export function rejectionFailure(r: DispatchRejection): { reason: string; printed: string } {
  const reason = `dispatch_rejected:${r.reason}${r.error === null ? '' : ` ${r.error}`}`
  return { reason, printed: r.error === null ? reason : JSON.stringify(reason) }
}
