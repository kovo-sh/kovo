/**
 * Orphan repair dispatch log reader (merge-train-orphan-sweep.mts `reconcileDispatches`): the structured rejection an
 * exited repair `kovo-dispatch` wrote into its own slice of the shared per-stream log, read from the launch's byte
 * offset. A startup rejection carries the dispatcher's own `[kovo-dispatch] error: <message>` line (the DAG plan,
 * lease and usage guards print it before `DISPATCH_REJECTED`), so the ledgered failure names the root cause, never
 * only the bare reason code. A `pool_unavailable` placement rejection happens after `DAG_START` and has no such line.
 * The dispatcher announces itself with a `[kovo-dispatch]` line before any work, so a slice without one never started,
 * whatever its launcher wrote there (a `systemd-run` refused after its probe passed, a node startup crash).
 * `dispatchEnd` types how the exited dispatch ended; `launchRefusal` names the ends that are the dispatcher's verdict on
 * the job itself (escalated, never retried); `dispatchFault` names the other ends that did no work (refunded).
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { clipBytes, LINE_MAX_BYTES } from './kovo-dispatch-compact-output.mts'
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'
import { assertNever } from './merge-infra-verdict.mts'

/** How one exited dispatch ended, read from its own log slice and the branch head. */
export type DispatchEnd =
  /** The dispatcher's reason code and its startup `error:` line (null when none). */
  | { readonly kind: 'rejected'; readonly reason: string; readonly error: string | null }
  /** No dispatcher line and the branch never moved: it did no work. `output`: the launcher's first line, null if silent. */
  | { readonly kind: 'never_started'; readonly output: string | null }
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

/** Read the dispatcher's own verdict. DAG plan and pool config guards can also exit before DAG_START. */
function readDispatchLog(logFile: string, logOffset: number): DispatchEnd {
  let announced = false
  let output: string | null = null
  let started = false
  let error: string | null = null
  let placementRejected = false
  for (const line of dispatchLogLines(logFile, logOffset)) {
    if (line.startsWith(DISPATCHER_PREFIX)) announced = true
    else if (output === null && line.trim()) output = clipBytes(line.trim())
    if (line.startsWith('[kovo-dispatch] DAG_START ')) started = true
    if (!started && error === null && line.startsWith(ERROR_PREFIX))
      error = clipBytes(line.slice(DISPATCHER_PREFIX.length).replace(/\r$/, ''))
    const reason = /^\[kovo-dispatch\] DISPATCH_REJECTED stream=\S+ reason=([\w-]+)\r?$/.exec(
      line,
    )?.[1]
    if (reason && reason !== 'preflight-review-failed' && !started)
      return { kind: 'rejected', reason, error }
    if (reason === 'pool_unavailable') placementRejected = true
    // Placement happens after DAG_START. Require the corresponding final exit to rule out a recovered miss.
    if (placementRejected && line.startsWith('[kovo-dispatch] DAG_DONE exit=69 '))
      return { kind: 'rejected', reason: 'pool_unavailable', error: null }
  }
  if (!started && error !== null) return { kind: 'rejected', reason: 'pre_run', error }
  return announced ? { kind: 'ran' } : { kind: 'never_started', output }
}

/** The end of the exited dispatch whose output starts at `logOffset`; `headUnmoved`: the branch is still at the ticket's sha. */
export function dispatchEnd(
  logFile: string,
  logOffset: number,
  headUnmoved: () => boolean,
): DispatchEnd {
  try {
    const end = readDispatchLog(logFile, logOffset)
    return end.kind === 'never_started' && !headUnmoved() ? { kind: 'ran' } : end
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return { kind: 'log_unreadable', detail: `dispatch_log_unreadable: ${why}` }
  }
}

/** Startup reasons that judge the job (its manifest or brief): the same repair is refused the same way every time. */
const JOB_REFUSALS: ReadonlySet<string> = new Set(['usage', 'brief_lint'])

/**
 * A launch check that could not read git or the kernel manifest judged nothing (repeat-patch-tripwire.mts,
 * kovo-dispatch-kernel-launch.mts).
 */
const HOST_READ_FAULT_RE = /^error: [A-Z_]+: cannot read the /

/** The escalation of a repair the dispatcher refused at launch (null: it ran, or a later try may pass). */
export function launchRefusal(end: DispatchEnd): EscalateDecision | null {
  if (end.kind !== 'rejected' || !JOB_REFUSALS.has(end.reason)) return null
  if (end.error !== null && HOST_READ_FAULT_RE.test(end.error)) return null
  const why = end.error === null ? '' : ` ${end.error}`
  const detail = `dispatch_rejected:${end.reason}${why}`
  return { kind: 'escalate', reason: 'repair_refused', detail }
}

/**
 * The infra fault of a dispatch that never did its repair (null: it ran, or its log names no verdict): the ledgered
 * reason (`dispatch_rejected:<reason>[ <error line>]`, `dispatch_died_before_output`,
 * `dispatch_never_started <launcher line>`) and its printed `key=value` form. A reason carrying log text is
 * JSON-quoted, a bare code prints as is.
 */
export function dispatchFault(end: DispatchEnd): { reason: string; printed: string } | null {
  switch (end.kind) {
    case 'rejected': {
      const reason = `dispatch_rejected:${end.reason}${end.error === null ? '' : ` ${end.error}`}`
      return { reason, printed: end.error === null ? reason : JSON.stringify(reason) }
    }
    case 'never_started': {
      if (end.output === null)
        return { reason: 'dispatch_died_before_output', printed: 'dispatch_died_before_output' }
      const reason = `dispatch_never_started ${end.output}`
      return { reason, printed: JSON.stringify(reason) }
    }
    case 'log_unreadable':
    case 'ran':
      return null
    default:
      return assertNever(end)
  }
}
