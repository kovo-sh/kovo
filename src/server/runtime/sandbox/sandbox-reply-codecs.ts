/**
 * Strict decoders for the two untrusted reply channels the host reads (Audit 16 D1–D3): the session container's NDJSON
 * stdout (plus its `/kovo-ipc` spill bodies) and the untrusted-compute pool's worker messages. Every frame decodes to a
 * typed value or a typed `malformed` / `forged` reject; the caller ends the channel on a bad frame instead of waiting
 * for its timeout. No frame is ever coerced to success.
 */
import type { ComputeWorkerTaskError } from '../../core/ports/runtime-discovery.ts'

export const SESSION_OP_FAILED = 'Worker session operation failed.'

/** One decoded NDJSON reply line from the session container, keyed by the request id it settles. */
export type SessionReply =
  | { readonly kind: 'result'; readonly id: string; readonly payload: Record<string, unknown> }
  /** Oversized body spilled to `/kovo-ipc`; the pointer is schema-validated by the IPC reader. */
  | { readonly kind: 'spill'; readonly id: string; readonly resultRef: unknown }
  | { readonly kind: 'failure'; readonly id: string; readonly error: string }

/** One stdout line: blank padding, a reply, or a malformed frame (the session ends at once). */
export type SessionLine =
  | { readonly kind: 'blank' }
  | { readonly kind: 'reply'; readonly reply: SessionReply }
  | { readonly kind: 'malformed'; readonly reason: SessionFrameReject }

export type SessionFrameReject =
  | 'invalid_json'
  | 'not_an_object'
  | 'missing_request_id'
  | 'missing_ok_flag'

/** A hydrated spill body checked against the pointer line that named it. */
export type SpilledReply =
  | { readonly kind: 'result'; readonly payload: Record<string, unknown> }
  | { readonly kind: 'failure'; readonly error: string }
  | { readonly kind: 'forged'; readonly reason: 'spill_id_mismatch' | 'spill_missing_ok_flag' }

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const BLANK: SessionLine = Object.freeze({ kind: 'blank' })
const malformedLine = (reason: SessionFrameReject): SessionLine => ({ kind: 'malformed', reason })

/**
 * Decode one stdout line (untrusted container output). The bridge answers every command with a string `id` and a
 * boolean `ok`; anything else is a malformed frame, never "noise" to skip. A spill pointer wins over inline fields.
 */
export function decodeSessionReplyLine(line: string): SessionLine {
  const trimmed = line.trim()
  if (!trimmed) return BLANK
  let raw: unknown
  try {
    raw = JSON.parse(trimmed)
  } catch {
    return malformedLine('invalid_json')
  }
  if (!isPlainRecord(raw)) return malformedLine('not_an_object')
  const id = raw.id
  if (typeof id !== 'string' || id === '') return malformedLine('missing_request_id')
  if (raw.resultRef !== undefined)
    return { kind: 'reply', reply: { kind: 'spill', id, resultRef: raw.resultRef } }
  if (raw.ok === true) return { kind: 'reply', reply: { kind: 'result', id, payload: raw } }
  if (raw.ok !== false) return malformedLine('missing_ok_flag')
  const error = typeof raw.error === 'string' ? raw.error : SESSION_OP_FAILED
  return { kind: 'reply', reply: { kind: 'failure', id, error } }
}

/**
 * Check a hydrated `/kovo-ipc` spill against the pointer line's request `id`: the body must name the same request and
 * carry an explicit boolean `ok` (the pointer's checksum is the writer's own, so it proves integrity, never origin).
 */
export function decodeSpilledReply(hydrated: Record<string, unknown>, id: string): SpilledReply {
  if (hydrated.id !== id) return { kind: 'forged', reason: 'spill_id_mismatch' }
  if (hydrated.ok === true) return { kind: 'result', payload: hydrated }
  if (hydrated.ok !== false) return { kind: 'forged', reason: 'spill_missing_ok_flag' }
  return {
    kind: 'failure',
    error: typeof hydrated.error === 'string' ? hydrated.error : SESSION_OP_FAILED,
  }
}

/** One compute-pool worker message decoded against the in-flight task it must answer. */
export type ComputeTaskReply =
  | { readonly kind: 'ok'; readonly result: unknown }
  | { readonly kind: 'error'; readonly error: ComputeWorkerTaskError }
  | { readonly kind: 'malformed'; readonly reason: ComputeFrameReject }

export type ComputeFrameReject =
  | 'not_an_object'
  | 'foreign_task_id'
  | 'missing_ok_flag'
  | 'malformed_error'

/** The worker's serialized error (`serializeComputeWorkerError`): string `name` + `message`, optional line / code. */
function decodeComputeError(raw: unknown): ComputeWorkerTaskError | null {
  if (!isPlainRecord(raw)) return null
  const { name, message, lineNumber, code } = raw
  if (typeof name !== 'string' || typeof message !== 'string') return null
  if (lineNumber !== undefined && !Number.isSafeInteger(lineNumber)) return null
  if (code !== undefined && typeof code !== 'string') return null
  return {
    name,
    message,
    ...(typeof lineNumber === 'number' ? { lineNumber } : {}),
    ...(typeof code === 'string' ? { code } : {}),
  }
}

/**
 * Decode one worker message for the task its slot is running. A slot runs one task at a time, so a message for any
 * other id, or one that is not a well-formed `{ id, ok, result | error }` response, is a protocol violation.
 */
export function decodeComputeTaskReply(raw: unknown, taskId: string): ComputeTaskReply {
  if (!isPlainRecord(raw)) return { kind: 'malformed', reason: 'not_an_object' }
  if (raw.id !== taskId) return { kind: 'malformed', reason: 'foreign_task_id' }
  if (raw.ok === true) return { kind: 'ok', result: raw.result }
  if (raw.ok !== false) return { kind: 'malformed', reason: 'missing_ok_flag' }
  const error = decodeComputeError(raw.error)
  return error === null
    ? { kind: 'malformed', reason: 'malformed_error' }
    : { kind: 'error', error }
}
