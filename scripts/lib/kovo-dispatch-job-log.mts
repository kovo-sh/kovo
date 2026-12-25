/**
 * Worker-exec job-log reading (split from kovo-dispatch-results.mjs, which re-exports the public symbols; never
 * imports it back): the RESULT / RESCUE / DONE / gate-override markers a job leaves in its run-batch log, and the
 * final result text of a claude stream-json log.
 */
import { readFileSync } from 'node:fs'
import { GATE_OVERRIDE_MARKER } from './gate-override.mts'

export const RESULT_MARKER = '[kovo-dispatch] RESULT b64='
export const RESCUE_MARKER = '[kovo-dispatch] RESCUE '
export const DONE_PREFIX = '[kovo-dispatch] DONE'

interface JobLogMarkers {
  resultText: string | null
  rescue: {
    exitCode: number
    committed: boolean
    /** The worker's handoff JSON, unvalidated (`parseHandoffRecord` is its reader). */
    handoff: Record<string, unknown> | null
  } | null
  done: string | null
  gateOverrideRaw: string | null
}
type JobResult =
  | { readonly kind: 'result'; readonly text: string }
  | { readonly kind: 'missing'; readonly reason: string }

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

/** Parse the kovo-dispatch markers a worker-exec job leaves in its run-batch log. */
export function parseJobLog(text: unknown): JobLogMarkers {
  const out: JobLogMarkers = { resultText: null, rescue: null, done: null, gateOverrideRaw: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER))
      out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
    else if (line.startsWith(GATE_OVERRIDE_MARKER))
      out.gateOverrideRaw = decodeB64(line.slice(GATE_OVERRIDE_MARKER.length).trim())
    else if (line.startsWith(RESCUE_MARKER)) {
      const kv: Record<string, string | undefined> = Object.fromEntries(
        line
          .slice(RESCUE_MARKER.length)
          .trim()
          .split(/\s+/)
          .map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]),
      )
      const exitCode = Number(kv.exit)
      if (Number.isInteger(exitCode)) {
        let handoff: Record<string, unknown> | null = null
        try {
          handoff = kv.handoff_b64 ? JSON.parse(decodeB64(kv.handoff_b64) ?? 'null') : null
        } catch {
          handoff = null
        }
        out.rescue = { exitCode, committed: kv.committed === '1', handoff }
      }
    } else if (line.startsWith(DONE_PREFIX)) out.done = line
  }
  return out
}

/**
 * A job's untruncated final result: the RESULT marker worker-exec relays into its run-batch log (local and remote
 * nodes alike). `{ kind: 'result', text }` or `{ kind: 'missing', reason }`, never a silent null.
 */
export function readJobResult(jobLog: string): JobResult {
  let text: string
  try {
    text = readFileSync(jobLog, 'utf8')
  } catch (err) {
    return {
      kind: 'missing',
      reason: `job log ${jobLog} unreadable: ${(err as NodeJS.ErrnoException | null)?.code ?? err}`,
    }
  }
  const result = parseJobLog(text).resultText
  return result === null
    ? { kind: 'missing', reason: `job log ${jobLog} has no RESULT marker` }
    : { kind: 'result', text: result }
}
