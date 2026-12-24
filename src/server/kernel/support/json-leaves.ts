/**
 * C32-W1-K2 JSON leaf collection for the capability lattice, plus the re-exported raw-text repeated-key scan (C-BIND-1)
 * used wherever a `JSON.parse` fold would erase a key the wire carried twice, and the protocol-state canonical JSON
 * twin form (`asJson` / `canonicalJson`) and the key-sorted `stableCanonicalJson`, all below the EvidenceView seal (pure
 * kernel support).
 *
 * The premise-free causal tiers that once used path-aware leaves here are retired (see `CausalEscalationPremise`).
 * Never truncates silently: a value nested past the depth ceiling reports `budget_exhausted` (same verdict vocabulary
 * as `walkJsonBounded`), so callers fail closed instead of treating the unseen remainder as proven absent.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
const MAX_VALUE_DEPTH = 16

export type LeafWalk = 'complete' | 'budget_exhausted'

const isRec = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Case-folded string / number leaves of `node` added to `out`; `budget_exhausted` iff the walk hit the ceiling. */
export function collectLeaves(node: unknown, out: Set<string>, depth = 0): LeafWalk {
  if (typeof node === 'string' || typeof node === 'number')
    out.add(String(node).trim().toLowerCase())
  const kids = Array.isArray(node) ? node : isRec(node) ? Object.values(node) : []
  if (kids.length === 0) return 'complete'
  if (depth >= MAX_VALUE_DEPTH) return 'budget_exhausted'
  let walk: LeafWalk = 'complete'
  for (const x of kids)
    if (collectLeaves(x, out, depth + 1) === 'budget_exhausted') walk = 'budget_exhausted'
  return walk
}

import { repeatsJsonKey } from '../wire-body-dispatch.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'

/** C-BIND-1 raw-text repeated-key scan: lives below the k1 body codec (`wire-body-dispatch.ts`), re-exported here. */
export { repeatsJsonKey }

/**
 * Protocol-state canonical-JSON depth (same ceiling as `protocol-state-helpers.ts` `MAX_JSON_DEPTH`): deeper nodes are
 * serialized as-is, never dropped.
 */
const CANONICAL_JSON_DEPTH = 12

/** RFC 8259 `ws` (SP, HT, LF, CR) only: the host decoder never skips NBSP, U+2028 or a BOM as insignificant space. */
const isJsonWs = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r'

/** `text` with its RFC 8259 leading and trailing `ws` removed (c60-9115017b76: `String#trim` folds far more). */
function trimJsonWs(text: string): string {
  let a = 0,
    b = text.length
  while (a < b && isJsonWs(text[a])) a += 1
  while (b > a && isJsonWs(text[b - 1])) b -= 1
  return text.slice(a, b)
}

/** Parses a JSON value from an object or a JSON string; returns `undefined` when absent or unparseable. */
export function asJson(v: unknown): unknown {
  if (typeof v !== 'string') return v ?? undefined
  const t = trimJsonWs(v)
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined
  try {
    return JSON.parse(t) as unknown
  } catch {
    return undefined
  }
}

/** Canonical JSON (sorted keys) for twin comparisons; `undefined` serializes as an empty marker. */
export function canonicalJson(v: unknown): string {
  const walk = (node: unknown, depth: number): unknown => {
    if (depth > CANONICAL_JSON_DEPTH || node === null || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(x => walk(x, depth + 1))
    // Null-prototype accumulator: an own `__proto__` key stays an own data key (a plain `{}` re-parents and drops it).
    const o = Object.create(null) as Record<string, unknown>
    for (const k of Object.keys(node).sort())
      o[k] = walk((node as Record<string, unknown>)[k], depth + 1)
    return o
  }
  const j = asJson(v)
  return j === undefined ? '\u0000' : JSON.stringify(walk(j, 0))
}

/** Key-sorted canonical JSON; `null` (fail closed) past the depth ceiling instead of collapsing deep subtrees. */
export function stableCanonicalJson(value: unknown, depth = 0): string | null {
  // kovo-cap: physical:JSON_WALK_DEPTH — overflow fails closed (null), never collapses to an equal key.
  if (depth > 8) return null
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  const parts: string[] = []
  if (Array.isArray(value)) {
    for (const v of value) {
      const c = stableCanonicalJson(v, depth + 1)
      if (c === null) return null
      parts.push(c)
    }
    return `[${parts.join(',')}]`
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  for (const [k, v] of entries) {
    const c = stableCanonicalJson(v, depth + 1)
    if (c === null) return null
    parts.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${parts.join(',')}}`
}

/**
 * QA c60-6de1f3a4fb: the host decoder's JSON reading of a step's response, three states and never `undefined`:
 * `parsed` (the one sealed reading), `absent` (no JSON-shaped body) or `unread` (a JSON-shaped body, including an
 * XSSI / JSONP guard prefix, that the decoder refused: a repeated key, malformed or cut). Every caller picks its own
 * fail-closed polarity for `unread`; re-parsing the body last-wins would resurrect one reading.
 */
export type StepJsonReading =
  | { readonly kind: 'parsed'; readonly value: unknown }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unread' }

const ABSENT_READING: StepJsonReading = Object.freeze({ kind: 'absent' })
const UNREAD_READING: StepJsonReading = Object.freeze({ kind: 'unread' })

/*
 * c60-c194efc9eb: the JSON-shaped lead grammar. A body is JSON-shaped when, past lead whitespace (any Unicode space, a
 * BOM, a zero-width space: a lenient reader skips them, so the scan does too) and `/* ... *\/` comments, it opens with a
 * JSON document (`{` / `[`), an anti-hijacking guard (`)]}` with or without its `'`, `while (1);`, `for (;;);`), an
 * Express-style `typeof cb === 'function' && cb(...)` guard, or a JSONP call: a dotted JS identifier path applied to a
 * JSON value (`cb({...})`, `jQuery_1.cb([...])`, `cb("...")`). A wrapper of any of them carries a JSON document the host
 * decoder never read, so it is `unread`, never `absent` (never plain text). Character grammar only: no wordlist.
 */
// @syntactic-regex: wire-grammar RFC 8259 — the JSON literal names a JSONP callback argument may open with
const JSON_LITERAL_NAMES: readonly string[] = ['true', 'false', 'null']
// @syntactic-regex: wire-grammar ECMA-262 — the loop keywords of the `while(1);` / `for(;;);` anti-hijacking guards
const GUARD_LOOP_KEYWORDS: readonly string[] = ['while', 'for']
const isLeadSpace = (c: string): boolean => c === '\u200b' || c === '\ufeff' || c.trim() === ''
const isIdentStart = (c: string | undefined): boolean =>
  c !== undefined &&
  (c === '_' || c === '$' || (c.toLowerCase() !== c.toUpperCase() && c.length === 1))
const isIdentPart = (c: string | undefined): boolean =>
  isIdentStart(c) || (c !== undefined && c >= '0' && c <= '9')

function skipLead(body: string, from: number): number {
  let i = from
  for (;;) {
    while (i < body.length && isLeadSpace(body[i]!)) i += 1
    if (!body.startsWith('/*', i)) return i
    const end = body.indexOf('*/', i + 2)
    if (end < 0) return body.length // an unterminated comment: nothing past it is read
    i = end + 2
  }
}

/** The end of the identifier starting at `i` (`i` itself when none starts there). */
function identEnd(body: string, i: number): number {
  if (!isIdentStart(body[i])) return i
  let j = i + 1
  while (isIdentPart(body[j])) j += 1
  return j
}

/** A JSON value opener: a container, string, number, or a `true` / `false` / `null` literal. */
function opensJsonValue(body: string, i: number): boolean {
  const c = body[i]
  if (c === undefined) return false
  if (c === '{' || c === '[' || c === '"' || c === '-' || (c >= '0' && c <= '9')) return true
  return JSON_LITERAL_NAMES.some(lit => body.startsWith(lit, i))
}

/** Past `from`, only whitespace, `/* *\/` or `//` comments and `;` remain up to EOF: the call is the whole program. */
function endsProgram(body: string, from: number): boolean {
  let i = from
  for (;;) {
    i = skipLead(body, i)
    if (i >= body.length) return true
    if (body[i] === ';') i += 1
    else if (body.startsWith('//', i)) {
      const nl = body.indexOf('\n', i + 2)
      if (nl < 0) return true
      i = nl + 1
    } else return false
  }
}

/**
 * Whether the call whose `(` sits at `open` is a standalone top-level invocation: its matching `)` (string literals and
 * nested brackets skipped) ends the program. A cut body (no matching `)`) or mismatched brackets cannot be read
 * either way, so it fails closed as standalone (`unread`); a chained access (`$("#r").html(...)`) or a following
 * statement is not a JSONP wrapper.
 */
function callEndsProgram(body: string, open: number): boolean {
  const closers: string[] = []
  for (let i = open; i < body.length; i += 1) {
    const c = body[i]!
    if (c === '"' || c === "'") {
      i += 1
      while (i < body.length && body[i] !== c) i += body[i] === '\\' ? 2 : 1
      if (i >= body.length) return true
    } else if (c === '(') closers.push(')')
    else if (c === '[') closers.push(']')
    else if (c === '{') closers.push('}')
    else if (c === ')' || c === ']' || c === '}') {
      if (closers.pop() !== c) return true
      if (closers.length === 0) return endsProgram(body, i + 1)
    }
  }
  return true
}

/**
 * A JSONP call at `i`: a dotted identifier path, then `(` and a JSON value (spaces and comments allowed between), as
 * the whole program: a chained method call on the result (a UJS `$("#r").html(...)` response) is script, not JSONP.
 */
function opensJsonpCall(body: string, i: number): boolean {
  let j = identEnd(body, i)
  if (j === i) return false
  for (;;) {
    const k = skipLead(body, j)
    if (body[k] !== '.') {
      j = k
      break
    }
    const next = identEnd(body, skipLead(body, k + 1))
    if (next === skipLead(body, k + 1)) return false
    j = next
  }
  return body[j] === '(' && opensJsonValue(body, skipLead(body, j + 1)) && callEndsProgram(body, j)
}

/** The keyword at `i` as a whole word (not the prefix of a longer identifier). */
const keywordAt = (body: string, i: number, word: string): boolean =>
  body.startsWith(word, i) && !isIdentPart(body[i + word.length])

/** The body opens with a JSON document, an anti-hijacking guard or a JSONP wrapper (see the lead grammar above). */
function isJsonShapedText(body: string): boolean {
  const i = skipLead(body, 0)
  const c = body[i]
  if (c === '{' || c === '[' || body.startsWith(')]}', i)) return true
  for (const loop of GUARD_LOOP_KEYWORDS)
    if (keywordAt(body, i, loop)) return body[skipLead(body, i + loop.length)] === '('
  // Express `typeof cb === 'function' && cb(...)`: the guard names the callback the JSONP call below it applies.
  if (keywordAt(body, i, 'typeof')) {
    const at = skipLead(body, i + 'typeof'.length)
    return identEnd(body, at) > at
  }
  return opensJsonpCall(body, i)
}

/**
 * A body whose raw text repeats a key is `unread` even beside a `step.json`: that value is one last-wins fold.
 * c60-967d3f645a: a response carrying the broker cut mark (a framing-only declared-length cut, a null status, a budget
 * truncation) is `unread` too, even when its prefix (or a recorded `json`) reads as a complete JSON document.
 */
export function readStepJson(step: {
  readonly json?: unknown
  readonly body?: unknown
  readonly responseHeaders?: Readonly<Record<string, unknown>> | null
}): StepJsonReading {
  if (carriesBrokerCutMark(step.responseHeaders)) return UNREAD_READING
  const text = typeof step.body === 'string' ? step.body : null
  if (text !== null && repeatsJsonKey(text)) return UNREAD_READING
  if (step.json !== undefined) return { kind: 'parsed', value: step.json }
  return text !== null && isJsonShapedText(text) ? UNREAD_READING : ABSENT_READING
}

/**
 * `readStepJson` for a step that may hold no recorded `json`: the sealed wire codec (`parseWireJsonText`, the host
 * decoder: RFC 8259 whitespace, the body ceiling, repeated keys) decodes the body once; a body it refuses stays
 * `unread` when JSON-shaped. Never a last-wins `JSON.parse` re-read.
 */
export function readBodyJson(step: {
  readonly json?: unknown
  readonly body?: unknown
  readonly responseHeaders?: Readonly<Record<string, unknown>> | null
}): StepJsonReading {
  if (step.json !== undefined || typeof step.body !== 'string') return readStepJson(step)
  return readStepJson({ ...step, json: creditReading(parseWireJsonText(step.body))?.value })
}
