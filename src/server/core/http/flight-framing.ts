/**
 * React Flight wire framing shared by the Next.js Server Action classifier (`./next-flight.ts`) and the Flight
 * projection / trace readers: the NF-01/NF-02 row framer (length-prefixed rows consume exact UTF-8 bytes) and the NF-03
 * bounded `$@<id>` / `$<id>` reference resolver. Pure, synchronous, zero I/O, zero dependencies (kernel-reachable).
 */

// kovo-cap: physical:FLIGHT_BODY_DOS_GUARD (per-response framing + ref-expansion ceiling; over-cap reads fail closed)
/** Body chars framed per Flight response; also the expanded-size ceiling of ref resolution. Over-cap -> `truncated` / `bad`. */
export const MAX_FLIGHT_BODY_CHARS = 65_536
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

/** Char index after exactly `bytes` UTF-8 bytes from `s[start..]`; `-1` if the text ends first or mid-character. */
function utf8CharEnd(s: string, start: number, bytes: number): number {
  let i = start,
    b = 0
  while (b < bytes) {
    if (i >= s.length) return -1
    const c = s.charCodeAt(i)
    const pair = c >= 0xd800 && c <= 0xdbff && i + 1 < s.length
    b += c < 0x80 ? 1 : c < 0x800 ? 2 : pair ? 4 : 3
    i += pair ? 2 : 1
  }
  return b === bytes ? i : -1
}

/** Shared NF-01/NF-02 framer: `<id>:<tag><hexlen>,` rows consume exact bytes; other rows end at `\n` only. */
export function readFlightRows(body: string): FlightRowRead {
  const rows: FlightRow[] = []
  if (body.length > MAX_FLIGHT_BODY_CHARS) return { rows, truncated: true, unframed: 0 }
  let p = 0,
    unframed = 0
  while (p < body.length) {
    const nl = body.indexOf('\n', p)
    const line = body.slice(p, nl < 0 ? body.length : nl)
    const lenRow = FLIGHT_LEN_ROW_RE.exec(line)
    if (lenRow) {
      const start = p + lenRow[0].length
      const end = utf8CharEnd(body, start, Number.parseInt(lenRow[3]!, 16))
      if (end < 0) return { rows, truncated: true, unframed }
      const tag = lenRow[2]!
      rows.push({
        id: lenRow[1]!.toLowerCase(),
        payload: tag,
        ...(tag === 'T' ? { text: body.slice(start, end) } : {}),
      })
      p = end
      continue
    }
    p = nl < 0 ? body.length : nl + 1
    const head = FLIGHT_ROW_HEAD_RE.exec(line)
    if (head)
      rows.push({
        id: head[1]!.toLowerCase(),
        payload: (line.endsWith('\r') ? line.slice(0, -1) : line).slice(head[0].length),
      })
    else if (line.trim() && !line.startsWith(':')) unframed += 1
  }
  return { rows, truncated: false, unframed }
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
 * resolve, missing-row refs drop the payload, other sentinels are no data; else unresolved tokens stay raw (stub reads).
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
