/**
 * Fail-closed seams of the `--dag` live append inbox (kovo-dispatch-dag-inbox.mts), kept beside the monolith:
 *
 * - `settleWrittenAppend` (appender): after the inbox record is written, re-check it against the run's actual state
 *   AND the append deadline using the record's real `appendedTs` (the runner rejects `appendedTs > deadline`). A
 *   record that is late or lands in a closed run is withdrawn by atomic rename; when the runner already claimed a
 *   late record it will reject it, so the appender still fails non-zero instead of reporting APPENDED.
 * - `recordDagAppendRejection` (runner): every runner-side rejection also lands in the dispatch-rejection ledger
 *   (`<state>/dispatch-rejections.jsonl`) that `merge-queue-daemon.mjs --status` reports: no stderr-only drop.
 */
import { renameSync } from 'node:fs'
import { recordDispatchRejection } from './dispatch-rejections.mts'

type Env = Record<string, string | undefined>

const DAG_APPEND_REJECTED_REASON = 'dag_append_rejected'

export interface WrittenAppend {
  readonly file: string
  readonly meta: { readonly runId: string; readonly appendDeadlineTs: number | null }
  readonly appendedTs: number
  /** The run's meta after the write: unreadable or closed both count as closed. */
  readonly closed: boolean
}

const iso = (ts: number) => new Date(ts).toISOString()

/** null = the append stands; otherwise the failure reason (the record was withdrawn or will be rejected). */
export function settleWrittenAppend(w: WrittenAppend): string | null {
  const { runId, appendDeadlineTs: deadlineTs } = w.meta
  const late = deadlineTs === null || w.appendedTs > deadlineTs
  if (!late && !w.closed) return null
  const window =
    deadlineTs === null
      ? `append window disabled`
      : `appended_at=${iso(w.appendedTs)} is past append_until=${iso(deadlineTs)}`
  try {
    renameSync(w.file, `${w.file}.withdrawn`)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
    if (!late) return null // the runner claimed it before closing: the append stands
    return `run ${runId} ${window}; the runner claimed and rejects it (see dispatch-rejections ledger)`
  }
  if (late) return `run ${runId} ${window} (record withdrawn)`
  return `run ${runId} closed while appending (record withdrawn)`
}

export interface DagAppendRejection {
  readonly runId: string
  readonly file: string
  readonly reason: string
  /** The parsed record's entries when it parsed (their streams fill the ledger's `stream` column). */
  readonly entries: unknown
}

/** Ledger one runner-side rejection (the DISPATCH_REJECTED stderr line goes through `say`). */
export function recordDagAppendRejection(
  r: DagAppendRejection,
  deps: { env: Env; say: (line: string) => void; now: () => number },
): void {
  recordDispatchRejection(
    {
      reason: DAG_APPEND_REJECTED_REASON,
      streams: recordStreams(r.entries),
      promptFiles: [],
      ruleIds: [],
      message: `run_id=${r.runId} file=${r.file} reason=${r.reason}`,
      argv: [],
      preflight: null,
    },
    {
      env: deps.env as NodeJS.ProcessEnv,
      cwd: process.cwd(),
      stderr: { write: (s: string) => deps.say(s.trimEnd()) },
      now: () => new Date(deps.now()),
    },
  )
}

function recordStreams(entries: unknown): string[] {
  if (!Array.isArray(entries)) return []
  return entries.flatMap(e => {
    const n = e as { stream?: unknown; id?: unknown } | null
    const s = n?.stream ?? n?.id
    return typeof s === 'string' ? [s] : []
  })
}
