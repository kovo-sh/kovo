// Data-boundary quarantine for the run data layer (see data.tsx): SSE frame parsing,
// event/row validation, and quarantine counters. Pure — no React, no I/O.

import type { Detail, RunEvent } from './model.ts'

// ---------------------------------------------------------------- data-boundary quarantine
//
// Every SSE frame and every snapshot row crosses one boundary before it reaches the
// run model. Frames that are not JSON, events without a numeric id / kind, and rows
// that are not objects or carry no string id are *quarantined*: counted, sampled for
// diagnostics (structure only — never the raw payload), and kept out of the model so
// one bad record can never throw inside a view and take the run page down.

export type QuarantineKind =
  | 'sse-frame'
  | 'event'
  | 'worker'
  | 'finding'
  | 'exchange'
  | 'approval'
  | 'evidence'
  | 'fact'
  | 'step'

export interface QuarantineSample {
  kind: QuarantineKind
  reason: string
  /** SSE event id when the frame carried one. */
  eventId?: number
  /** Row index inside its snapshot list. */
  index?: number
  /** Size of the offending payload in characters (the payload itself is never kept). */
  size?: number
  at: number
}

export interface QuarantineCounts {
  total: number
  byKind: Partial<Record<QuarantineKind, number>>
  /** Most recent diagnostic samples, newest last (bounded). */
  samples: QuarantineSample[]
}

export interface QuarantineState extends QuarantineCounts {
  /** Accumulated malformed stream frames / events (deduplicated by event id). */
  stream: QuarantineCounts
  /** Malformed rows in the latest snapshot (replaced on every refresh, never double counted). */
  rows: QuarantineCounts
}

export const MAX_QUARANTINE_SAMPLES = 20
const MAX_QUARANTINE_SEEN = 2000
const EMPTY_COUNTS: QuarantineCounts = { total: 0, byKind: {}, samples: [] }
export const EMPTY_QUARANTINE: QuarantineState = {
  ...EMPTY_COUNTS,
  stream: EMPTY_COUNTS,
  rows: EMPTY_COUNTS,
}

function countSamples(samples: readonly QuarantineSample[], keep: number): QuarantineCounts {
  const byKind: Partial<Record<QuarantineKind, number>> = {}
  for (const s of samples) byKind[s.kind] = (byKind[s.kind] ?? 0) + 1
  return { total: samples.length, byKind, samples: samples.slice(-keep) }
}

function addCounts(base: QuarantineCounts, extra: QuarantineCounts): QuarantineCounts {
  const byKind = { ...base.byKind }
  for (const [k, n] of Object.entries(extra.byKind) as [QuarantineKind, number][])
    byKind[k] = (byKind[k] ?? 0) + n
  return {
    total: base.total + extra.total,
    byKind,
    samples: [...base.samples, ...extra.samples].slice(-MAX_QUARANTINE_SAMPLES),
  }
}

function combine(stream: QuarantineCounts, rows: QuarantineCounts): QuarantineState {
  return { ...addCounts(stream, rows), stream, rows }
}

const streamKeys = new WeakMap<QuarantineCounts, Set<string>>()
const sampleKey = (s: QuarantineSample) =>
  s.eventId !== undefined ? `${s.eventId}` : `${s.kind}:${s.reason}:${s.at}:${s.size ?? ''}`

/** Accumulate malformed stream frames, deduplicating by event id (live stream + history backfill + reconnects). */
export function recordStreamQuarantine(
  state: QuarantineState,
  samples: readonly QuarantineSample[],
): QuarantineState {
  if (!samples.length) return state
  const seen = new Set(streamKeys.get(state.stream))
  const fresh: QuarantineSample[] = []
  for (const s of samples) {
    const key = sampleKey(s)
    if (seen.has(key)) continue
    seen.add(key)
    fresh.push(s)
  }
  if (!fresh.length) return state
  if (seen.size > MAX_QUARANTINE_SEEN)
    for (const key of [...seen].slice(0, seen.size - MAX_QUARANTINE_SEEN)) seen.delete(key)
  const stream = addCounts(state.stream, countSamples(fresh, MAX_QUARANTINE_SAMPLES))
  streamKeys.set(stream, seen)
  return combine(stream, state.rows)
}

/** Replace the snapshot-row quarantine with the latest snapshot's malformed rows. */
export function recordRowQuarantine(
  state: QuarantineState,
  samples: readonly QuarantineSample[],
): QuarantineState {
  if (!samples.length && state.rows.total === 0) return state
  const rows = countSamples(samples, MAX_QUARANTINE_SAMPLES)
  return combine(state.stream, rows)
}

type Loose = Record<string, unknown>
const isObject = (v: unknown): v is Loose =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Strict structural guard for one run event; lenient on optional fields (coerced, never thrown). */
export function validateRunEvent(
  raw: unknown,
): { ok: true; event: RunEvent } | { ok: false; reason: string } {
  if (!isObject(raw)) return { ok: false, reason: 'event is not an object' }
  if (typeof raw.id !== 'number' || !Number.isSafeInteger(raw.id) || raw.id <= 0)
    return { ok: false, reason: 'event id is missing or not a positive integer' }
  if (typeof raw.kind !== 'string' || !raw.kind)
    return { ok: false, reason: 'event kind is missing' }
  const message =
    typeof raw.message === 'string' ? raw.message : raw.message == null ? '' : String(raw.message)
  const detail = isObject(raw.detail) ? raw.detail : {}
  const createdAt =
    typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : 0
  const runId = typeof raw.runId === 'string' ? raw.runId : null
  const clean =
    message === raw.message &&
    detail === raw.detail &&
    createdAt === raw.createdAt &&
    runId === raw.runId
  return {
    ok: true,
    event: clean
      ? (raw as unknown as RunEvent)
      : { ...(raw as unknown as RunEvent), message, detail, createdAt, runId },
  }
}

/** Parse one SSE `data:` payload through the boundary: an event, or a quarantine sample. */
export function parseRunEventFrame(
  data: string,
  eventId?: number,
  at = Date.now(),
): { event: RunEvent } | { quarantined: QuarantineSample } {
  let parsed: unknown
  try {
    parsed = JSON.parse(data)
  } catch {
    return {
      quarantined: {
        kind: 'sse-frame',
        reason: 'frame is not valid JSON',
        ...(eventId !== undefined ? { eventId } : {}),
        size: data.length,
        at,
      },
    }
  }
  const checked = validateRunEvent(parsed)
  if (checked.ok) return { event: checked.event }
  return {
    quarantined: {
      kind: 'event',
      reason: checked.reason,
      ...(eventId !== undefined ? { eventId } : {}),
      size: data.length,
      at,
    },
  }
}

/** Validate a page of events (history / older pages), splitting good events from quarantined ones. */
export function quarantineRunEvents(
  raw: readonly unknown[],
  at = Date.now(),
): { events: RunEvent[]; quarantined: QuarantineSample[] } {
  const events: RunEvent[] = []
  const quarantined: QuarantineSample[] = []
  raw.forEach((item, index) => {
    const checked = validateRunEvent(item)
    if (checked.ok) events.push(checked.event)
    else {
      const id =
        isObject(item) && typeof item.id === 'number' && Number.isSafeInteger(item.id)
          ? item.id
          : undefined
      quarantined.push({
        kind: 'event',
        reason: checked.reason,
        index,
        ...(id !== undefined ? { eventId: id } : {}),
        at,
      })
    }
  })
  return { events, quarantined }
}

const ROW_LISTS: ReadonlyArray<[keyof Detail & string, QuarantineKind]> = [
  ['assignments', 'worker'],
  ['findings', 'finding'],
  ['exchangesSummary', 'exchange'],
  ['approvals', 'approval'],
  ['evidence', 'evidence'],
  ['facts', 'fact'],
  ['chainSteps', 'step'],
]

/** Row verdicts memoised by row identity: re-renders and unchanged refresh slices never re-validate. */
const rowVerdicts = new WeakMap<object, string | null>()

function rowProblem(row: unknown): string | null {
  if (!isObject(row)) return 'row is not an object'
  const hit = rowVerdicts.get(row)
  if (hit !== undefined) return hit
  const problem =
    typeof row.id !== 'string' || !row.id.trim() ? 'row id is missing or not a string' : null
  rowVerdicts.set(row, problem)
  return problem
}

/**
 * Quarantine malformed rows from a run snapshot before `normalizeRunDetail`/`buildRunModel`
 * see them. Pure: returns the same detail object when every row is valid.
 */
export function quarantineRunDetail(
  detail: Detail,
  at = Date.now(),
): { detail: Detail; quarantined: QuarantineSample[] } {
  const d = detail as unknown as Loose
  const quarantined: QuarantineSample[] = []
  let out: Loose | null = null
  for (const [key, kind] of ROW_LISTS) {
    const list = d[key]
    if (list == null) continue
    if (!Array.isArray(list)) {
      quarantined.push({ kind, reason: `${key} is not a list`, at })
      ;(out ??= { ...d })[key] = []
      continue
    }
    let kept: unknown[] | null = null
    list.forEach((row, index) => {
      const problem = rowProblem(row)
      if (problem) {
        quarantined.push({ kind, reason: problem, index, at })
        kept ??= list.slice(0, index)
      } else if (kept) kept.push(row)
    })
    if (kept) (out ??= { ...d })[key] = kept
  }
  return { detail: (out ?? d) as unknown as Detail, quarantined }
}

const QUARANTINE_NOUN: Record<QuarantineKind, string> = {
  'sse-frame': 'stream event',
  event: 'stream event',
  worker: 'worker',
  finding: 'finding',
  exchange: 'exchange',
  approval: 'approval',
  evidence: 'evidence',
  fact: 'fact',
  step: 'workflow step',
}

const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`

/** Banner headline: "2 malformed stream events quarantined" / "1 worker row could not be displayed". */
export function quarantineHeadline(q: QuarantineState): string {
  if (q.total === 0) return ''
  if (q.rows.total === 0) return `${plural(q.stream.total, 'malformed stream event')} quarantined`
  const kinds = Object.keys(q.rows.byKind) as QuarantineKind[]
  if (q.stream.total === 0 && kinds.length === 1) {
    const n = q.rows.total
    return `${n} ${QUARANTINE_NOUN[kinds[0]!]} ${n === 1 ? 'row' : 'rows'} could not be displayed`
  }
  return `${plural(q.total, 'malformed record')} quarantined`
}

/** Copyable diagnostics (structure only: kinds, reasons, ids, sizes — never raw payloads). */
export function quarantineDiagnostics(q: QuarantineState, runId: string): string {
  const lines = [
    `run: ${runId}`,
    `quarantined: ${q.total} (stream ${q.stream.total}, rows ${q.rows.total})`,
    ...Object.entries(q.byKind).map(([kind, n]) => `  ${kind}: ${n}`),
    'recent:',
    ...q.samples.map(s =>
      [
        `  - ${s.kind}: ${s.reason}`,
        s.eventId !== undefined ? `event #${s.eventId}` : null,
        s.index !== undefined ? `row ${s.index}` : null,
        s.size !== undefined ? `${s.size} chars` : null,
      ]
        .filter(Boolean)
        .join(' · '),
    ),
  ]
  return lines.join('\n')
}

/**
 * Parse complete SSE frames from a text buffer, returning boundary-validated `RunEvent`s,
 * quarantined malformed frames, and the leftover partial text.
 */
export function parseSseEventsChunk(
  carry: string,
  chunk: string,
): { events: RunEvent[]; quarantined: QuarantineSample[]; carry: string } {
  const combined = carry + chunk
  const parts = combined.split(/\r?\n\r?\n/)
  const nextCarry = parts.pop() ?? ''
  const events: RunEvent[] = []
  const quarantined: QuarantineSample[] = []
  for (const frame of parts) {
    if (!frame.trim()) continue
    const dataLines: string[] = []
    let frameId: number | undefined
    for (const line of frame.split(/\r?\n/)) {
      if (!line || line.startsWith(':')) continue
      if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''))
      else if (line.startsWith('id:')) {
        const n = Number(line.slice(3).trim())
        if (Number.isSafeInteger(n) && n > 0) frameId = n
      }
    }
    if (!dataLines.length) continue
    const result = parseRunEventFrame(dataLines.join('\n'), frameId)
    if ('event' in result) events.push(result.event)
    else quarantined.push(result.quarantined)
  }
  return { events, quarantined, carry: nextCarry }
}
