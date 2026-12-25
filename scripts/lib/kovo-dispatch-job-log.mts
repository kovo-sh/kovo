/**
 * Worker-exec job-log reading (split from kovo-dispatch-results.mjs, which re-exports the public symbols; never
 * imports it back): the RESULT / RESCUE / DONE / gate-override markers a job leaves in its run-batch log, and the
 * final result text of a claude stream-json log.
 */
import { readFileSync } from 'node:fs'
import { GATE_OVERRIDE_MARKER } from './gate-override.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'

export const RESULT_MARKER = '[kovo-dispatch] RESULT b64='
export const RESCUE_MARKER = '[kovo-dispatch] RESCUE '
export const DONE_PREFIX = '[kovo-dispatch] DONE'
/** Row detail of a transport exit 0 whose job log names no worker exit (unreadable, or cut before its DONE line). */
export const JOB_LOG_INFRA_FAULT = 'job-log-infra-fault'

interface JobLogMarkers {
  resultText: string | null
  rescue: {
    exitCode: number
    committed: boolean
    /** The worker's handoff JSON, unvalidated (`parseHandoffRecord` is its reader). */
    handoff: Record<string, unknown> | null
  } | null
  /** worker-exec's last line: the worker's own exit. */
  done: { exitCode: number } | null
  gateOverrideRaw: string | null
}
type JobResult =
  | { readonly kind: 'result'; readonly text: string }
  | { readonly kind: 'missing'; readonly reason: string }

type JobLogRead =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unreadable'; readonly reason: string }

/** How a job ended: the exit its transport or worker named, or an infra fault (no exit was named: never landed). */
type JobExit =
  | { readonly kind: 'named'; readonly exit: number; readonly detail: null }
  | {
      readonly kind: 'infra_fault'
      readonly exit: typeof INFRA_FAULT_EXIT
      readonly detail: typeof JOB_LOG_INFRA_FAULT
      readonly reason: string
    }

/** Final `result` text of a claude stream-json log (last `type:"result"` frame with a string result). */
export function extractFinalResult(text: unknown): string | null {
  let result: string | null = null
  for (const line of String(text ?? '').split('\n')) {
    const t = line.trim()
    if (!t.startsWith('{')) continue
    try {
      const frame = JSON.parse(t)
      if (frame && frame.type === 'result' && typeof frame.result === 'string')
        result = frame.result
    } catch {
      // not a JSON frame (interleaved stderr / progress note)
    }
  }
  return result
}

const decodeB64 = (s: string | undefined): string | null =>
  s && s !== '-' ? Buffer.from(s, 'base64').toString('utf8') : null

/** The space-separated `key=value` fields of a marker line. */
const markerFields = (s: string): Record<string, string | undefined> =>
  Object.fromEntries(
    s
      .trim()
      .split(/\s+/)
      .map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]),
  )

/** A marker's `exit=` value; null when absent, empty (a cut line) or not an integer. */
const exitField = (v: string | undefined): number | null => {
  const n = v ? Number(v) : Number.NaN
  return Number.isInteger(n) ? n : null
}

/** Parse the kovo-dispatch markers a worker-exec job leaves in its run-batch log. */
export function parseJobLog(text: unknown): JobLogMarkers {
  const out: JobLogMarkers = { resultText: null, rescue: null, done: null, gateOverrideRaw: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER))
      out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
    else if (line.startsWith(GATE_OVERRIDE_MARKER))
      out.gateOverrideRaw = decodeB64(line.slice(GATE_OVERRIDE_MARKER.length).trim())
    else if (line.startsWith(RESCUE_MARKER)) {
      const kv = markerFields(line.slice(RESCUE_MARKER.length))
      const exitCode = exitField(kv.exit)
      if (exitCode !== null) {
        let handoff: Record<string, unknown> | null = null
        try {
          handoff = kv.handoff_b64 ? JSON.parse(decodeB64(kv.handoff_b64) ?? 'null') : null
        } catch {
          handoff = null
        }
        out.rescue = { exitCode, committed: kv.committed === '1', handoff }
      }
    } else if (line.startsWith(DONE_PREFIX)) {
      const exitCode = exitField(markerFields(line.slice(DONE_PREFIX.length)).exit)
      out.done = exitCode === null ? null : { exitCode }
    }
  }
  return out
}

/** A job's run-batch log, or why it cannot be read (never an empty-string stand-in). */
export function readJobLog(jobLog: string | null | undefined): JobLogRead {
  if (!jobLog) return { kind: 'unreadable', reason: 'no job log path' }
  try {
    return { kind: 'text', text: readFileSync(jobLog, 'utf8') }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code ?? err
    return { kind: 'unreadable', reason: `job log ${jobLog} unreadable: ${code}` }
  }
}

/**
 * True exit of a job. A non-zero transport exit stands. Transport exit 0 is only the transport's: a remote implement
 * failure returns it too, so the worker's exit is the log's RESCUE marker, else its DONE line; with neither, no exit
 * was named and the job is an infra fault.
 */
export function resolveJobExit(transportExit: number, log: JobLogRead): JobExit {
  if (transportExit !== 0) return { kind: 'named', exit: transportExit, detail: null }
  const fault = (reason: string): JobExit => ({
    kind: 'infra_fault',
    exit: INFRA_FAULT_EXIT,
    detail: JOB_LOG_INFRA_FAULT,
    reason,
  })
  if (log.kind === 'unreadable') return fault(log.reason)
  const { rescue, done } = parseJobLog(log.text)
  const named = rescue ?? done
  return named
    ? { kind: 'named', exit: named.exitCode, detail: null }
    : fault('job log names no worker exit (no RESCUE or DONE marker)')
}

/**
 * A job's untruncated final result: the RESULT marker worker-exec relays into its run-batch log (local and remote
 * nodes alike). `{ kind: 'result', text }` or `{ kind: 'missing', reason }`, never a silent null.
 */
export function readJobResult(jobLog: string): JobResult {
  const log = readJobLog(jobLog)
  if (log.kind === 'unreadable') return { kind: 'missing', reason: log.reason }
  const result = parseJobLog(log.text).resultText
  return result === null
    ? { kind: 'missing', reason: `job log ${jobLog} has no RESULT marker` }
    : { kind: 'result', text: result }
}
