/**
 * React Flight wire framing behind the Next.js Server Action classifier (`./next-flight.ts`, its only product importer):
 * the NF-01/NF-02 row framer (length-prefixed rows consume exact UTF-8 bytes) and the NF-03 bounded `$@<id>` / `$<id>`
 * reference resolver. Pure, synchronous, zero I/O, zero dependencies (kernel-reachable).
 */

// kovo-cap: physical:FLIGHT_BODY_DOS_GUARD (per-response framing + ref-expansion ceiling; over-cap reads fail closed)
/** Body chars framed per Flight response; also the expanded-size ceiling of ref resolution. Over-cap -> `truncated` / `bad`. */
const MAX_FLIGHT_BODY_CHARS = 65_536
const MAX_FLIGHT_REF_DEPTH = 64

const FLIGHT_ROW_HEAD_RE = /^([0-9a-f]{1,8}):/i
/** Length-prefixed rows: `T` text plus React's binary typed-array / byte-stream tags (`<id>:<tag><hexlen>,<bytes>`). */
const FLIGHT_LEN_ROW_RE = /^([0-9a-fA-F]{1,8}):([TAOoUSsLlGgMmVb])([0-9a-fA-F]{1,8}),/
const FLIGHT_REF_RE = /^\$@?([0-9a-f]{1,8})$/i
const FLIGHT_TYPED_REF_RE = /^\$[QWKFhLi]([0-9a-f]{1,8})$/
/** Data scalars (`$D` date, `$n` bigint, `$NaN`, `$-0`, `$Infinity`) and the bare `$` element tag. */
const FLIGHT_SCALAR_RE = /^\$(?:[Dn].+|-?Infinity|NaN|-0)?$/

export interface FlightRow {
  readonly id: string
  readonly payload: string
  readonly text?: string
}
/** `truncated`: cut mid-chunk or over the body cap; `unframed`: non-blank lines that are neither `<id>:` nor `:` rows. */
export interface FlightRowRead {
  readonly rows: FlightRow[]
  readonly truncated: boolean
  readonly unframed: number
}

/**
 * One framed Flight line, in stream order: `chunk` is a length-prefixed `<id>:<tag><hexlen>,` row (`text` only for
 * `T`), `row` an `<id>:<payload>` line (trailing `\r` dropped), `hint` an id-less `:` line, `unframed` any other
 * non-blank line. Blank lines never frame.
 */
export type FlightFrame =
  | {
      readonly kind: 'chunk'
      readonly id: string
      readonly tag: string
      readonly text: string | null
    }
  | { readonly kind: 'row'; readonly id: string; readonly payload: string }
  | { readonly kind: 'hint' }
  | { readonly kind: 'unframed' }
/** `truncated`: a length-prefixed chunk ran past the end of the body; framing stops there. */
export interface FlightFrameRead {
  readonly frames: readonly FlightFrame[]
  readonly truncated: boolean
}

/** Char index after exactly `bytes` UTF-8 bytes of `s[start..]` (lone surrogates = 3 bytes); `-1` if short. */
function utf8CharEnd(s: string, start: number, bytes: number): number {
  let i = start,
    b = 0
  while (b < bytes && i < s.length) {
    const cp = s.codePointAt(i)!
    b += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp <= 0xffff ? 3 : 4
    i += cp > 0xffff ? 2 : 1
  }
  return b === bytes ? i : -1
}

/**
 * The one NF-01/NF-02 Flight line framer (no body ceiling; callers bound their own reads): `<id>:<tag><hexlen>,` rows
 * consume exact UTF-8 bytes; every other row ends at `\n` only.
 */
export function frameFlightLines(body: string): FlightFrameRead {
  const frames: FlightFrame[] = []
  let p = 0
  while (p < body.length) {
    const nl = body.indexOf('\n', p)
    const line = body.slice(p, nl < 0 ? body.length : nl)
    const lenRow = FLIGHT_LEN_ROW_RE.exec(line)
    if (lenRow) {
      const start = p + lenRow[0].length
      const end = utf8CharEnd(body, start, Number.parseInt(lenRow[3]!, 16))
      if (end < 0) return { frames, truncated: true }
      const tag = lenRow[2]!
      frames.push({
        kind: 'chunk',
        id: lenRow[1]!.toLowerCase(),
        tag,
        text: tag === 'T' ? body.slice(start, end) : null,
      })
      p = end
      continue
    }
    p = nl < 0 ? body.length : nl + 1
    const head = FLIGHT_ROW_HEAD_RE.exec(line)
    if (head)
      frames.push({
        kind: 'row',
        id: head[1]!.toLowerCase(),
        payload: (line.endsWith('\r') ? line.slice(0, -1) : line).slice(head[0].length),
      })
    else if (line.startsWith(':')) frames.push({ kind: 'hint' })
    else if (line.trim()) frames.push({ kind: 'unframed' })
  }
  return { frames, truncated: false }
}

/**
 * Why the host has no whole reading of a Flight stream: `host_ceiling` is our own body ceiling; every other reason is a
 * defect of the recorded stream itself.
 */
export type FlightCeilingReason =
  | 'host_ceiling'
  | 'cut_mid_chunk'
  | 'ref_overflow_or_cycle'
  | 'dangling_ref'
  | 'ambiguous_row_id'

/** One bounded row read: a stream past the host ceiling yields no rows at all, never a clipped prefix. */
export type FlightStreamRead =
  | {
      readonly kind: 'whole' | Extract<FlightCeilingReason, 'cut_mid_chunk'>
      readonly rows: FlightRow[]
      readonly unframed: number
    }
  | { readonly kind: Extract<FlightCeilingReason, 'host_ceiling'> }

/** Shared NF-01/NF-02 row read over {@link frameFlightLines}, bounded by the body ceiling. */
export function readFlightStream(body: string): FlightStreamRead {
  if (body.length > MAX_FLIGHT_BODY_CHARS) return { kind: 'host_ceiling' }
  const rows: FlightRow[] = []
  const framed = frameFlightLines(body)
  let unframed = 0
  for (const f of framed.frames) {
    if (f.kind === 'chunk')
      rows.push({ id: f.id, payload: f.tag, ...(f.text !== null ? { text: f.text } : {}) })
    else if (f.kind === 'row') rows.push({ id: f.id, payload: f.payload })
    else if (f.kind === 'unframed') unframed += 1
  }
  return { kind: framed.truncated ? 'cut_mid_chunk' : 'whole', rows, unframed }
}

/** {@link readFlightStream} for readers that refuse every incomplete stream alike (`truncated`: cut or over the ceiling). */
export function readFlightRows(body: string): FlightRowRead {
  const read = readFlightStream(body)
  if (read.kind === 'host_ceiling') return { rows: [], truncated: true, unframed: 0 }
  return { rows: read.rows, truncated: read.kind === 'cut_mid_chunk', unframed: read.unframed }
}

interface FlightRefState {
  bad: boolean
  dangling: boolean
  readonly strict: boolean
  n: number
  readonly active: Set<string>
  readonly memo: Map<string, [unknown, number]>
}

/**
 * NF-03: memoized, cycle-safe, depth-bounded `$@<id>`/`$<id>` resolution; `__proto__`-safe. `strict` (codec): typed refs
 * resolve, missing-row refs drop the wire body, other sentinels are no data; else unresolved tokens stay raw (stub reads).
 * Expanded size (memo hits add subtree size) is capped at the body ceiling, so shared-ref DAGs never amplify.
 */
function resolveFlightValue(
  v: unknown,
  rows: ReadonlyMap<string, unknown>,
  st: FlightRefState,
  depth: number,
): unknown {
  if (depth > MAX_FLIGHT_REF_DEPTH || ++st.n > MAX_FLIGHT_BODY_CHARS) return void (st.bad = true)
  if (typeof v === 'string') {
    if (!v.startsWith('$')) return v
    if (v.startsWith('$$')) return v.slice(1)
    const m = FLIGHT_REF_RE.exec(v),
      t = st.strict ? FLIGHT_TYPED_REF_RE.exec(v) : null
    const id = [m?.[1], t?.[1]].map(x => x?.toLowerCase()).find(x => x !== undefined && rows.has(x))
    if (id === undefined) {
      if (!st.strict || FLIGHT_SCALAR_RE.test(v)) return v === '$undefined' ? undefined : v
      return m || t ? void (st.dangling = true) : undefined
    }
    const hit = st.memo.get(id)
    if (hit) return (st.n += hit[1]) > MAX_FLIGHT_BODY_CHARS ? void (st.bad = true) : hit[0]
    if (st.active.has(id)) return void (st.bad = true)
    st.active.add(id)
    const n0 = st.n,
      out = resolveFlightValue(rows.get(id), rows, st, depth + 1)
    st.active.delete(id)
    st.memo.set(id, [out, st.n - n0])
    return out
  }
  if (Array.isArray(v)) return v.map(x => resolveFlightValue(x, rows, st, depth + 1))
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    const value = resolveFlightValue(x, rows, st, depth + 1)
    if (value !== undefined)
      Object.defineProperty(out, k, { value, enumerable: true, writable: true, configurable: true })
  }
  return out
}

/** Resolved Flight value plus its fail-closed flags: `bad` (cycle / depth / expansion overflow), `dangling` (strict missing row). */
export interface FlightRefResolution {
  readonly value: unknown
  readonly bad: boolean
  readonly dangling: boolean
}

/** Resolve `value`'s Flight references against the stream's value rows (see {@link resolveFlightValue}). */
export function resolveFlightRefs(
  value: unknown,
  rows: ReadonlyMap<string, unknown>,
  strict: boolean,
): FlightRefResolution {
  const st: FlightRefState = {
    bad: false,
    dangling: false,
    strict,
    n: 0,
    active: new Set(),
    memo: new Map(),
  }
  const resolved = resolveFlightValue(value, rows, st, 0)
  return { value: resolved, bad: st.bad, dangling: st.dangling }
}
