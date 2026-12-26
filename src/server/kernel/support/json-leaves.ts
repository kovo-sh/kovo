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
import { isVolatileStateKey } from './volatile-state-keys.ts'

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

/** Past `from`, lead whitespace and `/* *\/` or `//` comments (recall-ae3e5c1feb: a `//` line comment too). */
function skipLead(body: string, from: number): number {
  let i = from
  for (;;) {
    while (i < body.length && isLeadSpace(body[i]!)) i += 1
    const line = body.startsWith('//', i)
    if (!line && !body.startsWith('/*', i)) return i
    const end = body.indexOf(line ? '\n' : '*/', i + 2)
    if (end < 0) return body.length // an unterminated comment: nothing past it is read
    i = end + (line ? 1 : 2)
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
    if (body[i] !== ';') return false
    i += 1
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

/** Past a string literal opening at `i` (`"` or `'`): the index after its closing quote, `-1` when it is cut. */
function stringEnd(body: string, i: number): number {
  const q = body[i]
  for (let j = i + 1; j < body.length; j += body[j] === '\\' ? 2 : 1)
    if (body[j] === q) return j + 1
  return -1
}

/**
 * The JS callee path at `i`: an identifier, then `.name` or `["name"]` / `['name']` members, with lead space and
 * comments allowed around a `.` and before the call (`spaced`); `end === i` when none starts there.
 */
function calleePath(body: string, i: number): { readonly end: number; readonly spaced: boolean } {
  let j = identEnd(body, i),
    spaced = false
  if (j === i) return { end: i, spaced }
  for (;;) {
    const k = skipLead(body, j)
    if (body[k] === '.' && identEnd(body, skipLead(body, k + 1)) > skipLead(body, k + 1)) {
      spaced ||= k > j || skipLead(body, k + 1) > k + 1
      j = identEnd(body, skipLead(body, k + 1))
    } else if (body[j] === '[' && (body[j + 1] === '"' || body[j + 1] === "'")) {
      const close = stringEnd(body, j + 1)
      if (close < 0 || body[close] !== ']') return { end: j, spaced }
      j = close + 1
    } else return { end: k, spaced: spaced || k > j }
  }
}

/** A JSON container or string opener: the arguments a spaced JSONP call may take. */
const opensJsonDocument = (c: string | undefined): boolean => c === '{' || c === '[' || c === '"'

/**
 * A JSONP call at `i`: a callee path (`cb`, `jQuery_1.cb`, `window["cb"]`) applied to a JSON value, as the whole
 * program (`whole`): a chained method call on the result (a UJS `$("#r").html(...)` response) is script, not JSONP.
 * `cb&&cb(...)` names the callback it guards; a `try{cb(...)}catch{}` wrapper is not `whole`. c60-3f241c4e0b: a call
 * spaced off its callee (`app_1 . cb ({...})`) must apply a JSON container or string: prose such as `Forbidden (403)`
 * or `OK (1 row)` puts a word before a parenthesized scalar, which is no JSONP wrapper.
 */
function opensJsonpCall(body: string, i: number, whole: boolean): boolean {
  const { end: j, spaced } = calleePath(body, i)
  if (j === i) return false
  if (body.startsWith('&&', j)) return opensJsonpCall(body, skipLead(body, j + 2), whole)
  const arg = skipLead(body, j + 1)
  return (
    body[j] === '(' &&
    (spaced ? opensJsonDocument(body[arg]) : opensJsonValue(body, arg)) &&
    (!whole || callEndsProgram(body, j))
  )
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
  if (keywordAt(body, i, 'try')) {
    const at = skipLead(body, i + 'try'.length)
    return body[at] === '{' && opensJsonpCall(body, skipLead(body, at + 1), false)
  }
  return opensJsonpCall(body, i, true)
}

/** `body` at `i` opens with `tokens` in order, whitespace and comments allowed between them; the end index, else -1. */
function tokensAt(body: string, i: number, tokens: readonly string[]): number {
  let j = i
  for (const t of tokens) {
    j = skipLead(body, j)
    if (!body.startsWith(t, j)) return -1
    j += t.length
  }
  return j
}
// @syntactic-regex: wire-grammar XSSI anti-hijacking guards (`while(1);`, `for(;;);`) as token sequences
const XSSI_LOOP_GUARDS: readonly (readonly string[])[] = [
  ['while', '(', '1', ')', ';'],
  ['for', '(', ';', ';', ')', ';'],
]

/**
 * recall-ae3e5c1feb: the JSON document behind a standard XSSI guard prefix (`)]}'` with or without its `'` and a
 * trailing `,`, `while(1);`, `for(;;);`), else `null`. Only the guard is stripped: the document after it still goes
 * through the sealed wire codec, so a repeated key or a malformed document behind the guard stays `unread`.
 */
function xssiGuardedDocument(body: string): string | null {
  const i = skipLead(body, 0)
  if (body.startsWith(')]}', i)) {
    let j = i + 3
    if (body[j] === "'") j += 1
    if (body[j] === ',') j += 1
    return body.slice(j)
  }
  for (const guard of XSSI_LOOP_GUARDS) {
    const j = keywordAt(body, i, guard[0]!) ? tokensAt(body, i, guard) : -1
    if (j >= 0) return body.slice(j)
  }
  return null
}

/** The response plane a step JSON reading reads: the recorded `json`, the raw body and the response headers. */
export interface StepJsonSource {
  readonly json?: unknown
  readonly body?: unknown
  readonly responseHeaders?: Readonly<Record<string, unknown>> | null
}

/**
 * A body whose raw text repeats a key is `unread` even beside a `step.json`: that value is one last-wins fold.
 * c60-967d3f645a: a response carrying the broker cut mark (a framing-only declared-length cut, a null status, a budget
 * truncation) is `unread` too, even when its prefix (or a recorded `json`) reads as a complete JSON document.
 */
export function readStepJson(step: StepJsonSource): StepJsonReading {
  if (carriesBrokerCutMark(step.responseHeaders)) return UNREAD_READING
  const text = typeof step.body === 'string' ? step.body : null
  if (text !== null && repeatsJsonKey(text)) return UNREAD_READING
  if (step.json !== undefined) return { kind: 'parsed', value: step.json }
  return text !== null && isJsonShapedText(text) ? UNREAD_READING : ABSENT_READING
}

/**
 * `readStepJson` for a step that may hold no recorded `json`: the sealed wire codec (`parseWireJsonText`, the host
 * decoder: RFC 8259 whitespace, the body ceiling, repeated keys) decodes the body once, past a standard XSSI guard
 * prefix; a body it refuses stays `unread` when JSON-shaped. Never a last-wins `JSON.parse` re-read.
 */
export function readBodyJson(step: StepJsonSource): StepJsonReading {
  if (step.json !== undefined || typeof step.body !== 'string') return readStepJson(step)
  const doc = xssiGuardedDocument(step.body) ?? step.body
  return readStepJson({ ...step, json: creditReading(parseWireJsonText(doc))?.value })
}

/**
 * c60-7ffe3e1256: an `unread` body that is still whole, lossless wire text: no broker cut mark and a sequence of two or
 * more newline-delimited JSON frames (NDJSON, multi-frame WS / SSE `data` payload texts) that each decode as one
 * complete, repeat-free document through the sealed codec. A cut last frame, a repeated key or a malformed frame fails.
 */
export function isWholeJsonFrameSequence(step: StepJsonSource): boolean {
  if (carriesBrokerCutMark(step.responseHeaders) || typeof step.body !== 'string') return false
  const frames = step.body.split('\n').filter(f => trimJsonWs(f) !== '')
  return frames.length > 1 && frames.every(f => parseWireJsonText(f).kind === 'unique')
}

// @syntactic-regex: wire-grammar RFC 8259 / ECMA-262 structural characters and whitespace around bare scalars
const BARE_SCALAR_SEPARATORS = /[\s{}[\]:,();=&|!+*<>?]+/

/**
 * recall-ae3e5c1feb: every scalar spelling of an `unread` response whose raw body is whole literal text, else `null`.
 * Literal means no broker cut mark, a string body and no escape (`\\`) or non-JSON quote (`'`, a backtick): each string
 * value then sits verbatim between a `"` pair and each bare scalar between structural characters, so a scan of these
 * spellings sees every value a decoder could read. Any other unread body (a cut, an escape) may hide one: `null`.
 */
export function literalWireValues(step: StepJsonSource): readonly string[] | null {
  const body = step.body
  if (carriesBrokerCutMark(step.responseHeaders) || typeof body !== 'string') return null
  if (body.includes('\\') || body.includes("'") || body.includes('`')) return null
  const out: string[] = []
  body.split('"').forEach((seg, i) => {
    if (i % 2 === 1) out.push(seg)
    else for (const bare of seg.split(BARE_SCALAR_SEPARATORS)) if (bare) out.push(bare)
  })
  return out
}

// @syntactic-regex: wire-grammar ECMA-262 prototype-reserved own keys a state fingerprint never reads as data keys
const PROTO_STATE_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])

/** Volatile keys dropped, object keys sorted (code-unit order); nodes past the depth ceiling are named, never dropped. */
function canonicalReadbackState(node: unknown, d = 0): unknown {
  if (node === null || typeof node !== 'object') return node
  if (d >= 32) return '[max_depth]'
  if (Array.isArray(node)) return node.map(x => canonicalReadbackState(x, d + 1))
  const es = Object.entries(node)
    .filter(([k]) => !PROTO_STATE_KEYS.has(k) && !isVolatileStateKey(k))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return Object.fromEntries(es.map(([k, v]) => [k, canonicalReadbackState(v, d + 1)]))
}

/** The response declares one non-JSON `content-type` (not `application/json`, not a `+json` structured suffix). */
function declaresNonJsonMediaType(responseHeaders: StepJsonSource['responseHeaders']): boolean {
  const mimes = Object.entries(responseHeaders ?? {})
    .filter(([k]) => k.trim().toLowerCase() === 'content-type')
    .map(([, v]) => (typeof v === 'string' ? (v.split(';', 1)[0] ?? '').trim().toLowerCase() : ''))
  if (mimes.length !== 1 || mimes[0] === '') return false
  return mimes[0] !== 'application/json' && !mimes[0]!.endsWith('+json')
}

/**
 * recall-02f9b5d927: an `unread` body that is whole plain text which merely opens with `[` or `{` (an INI / TOML
 * section, a Markdown checklist, a bracketed log line): no broker cut mark, a declared non-JSON `content-type` (the
 * media-type rule state-witness `wireResponse` honors) and a sealed-codec refusal that is `malformed`, never a cut
 * (`truncated`) or an over-ceiling document. A repeated JSON key is already refused by `readStepJson` upstream; an
 * absent or JSON media type, a JSONP / XSSI-guarded lead and a cut JSON-shaped text stay `unread` (fail closed), as
 * does a text holding any cut newline-delimited JSON frame (a cut NDJSON / JSON Lines stream, c60-da985b9c76).
 */
function isDeclaredTextBody(step: StepJsonSource): boolean {
  const body = step.body
  if (carriesBrokerCutMark(step.responseHeaders) || typeof body !== 'string') return false
  if (!declaresNonJsonMediaType(step.responseHeaders) || repeatsJsonKey(body)) return false
  const doc = trimJsonWs(body)
  if (doc[0] !== '[' && doc[0] !== '{') return false
  const wj = parseWireJsonText(doc)
  if (wj.kind !== 'invalid_or_truncated' || wj.reason !== 'malformed') return false
  return !body.split('\n').some(f => isCutJsonFrame(f))
}

/**
 * c60-da985b9c76: a newline-delimited frame the sealed codec reads as a cut JSON prefix (`truncated`). A whole first
 * NDJSON / JSON Lines frame followed by a cut last frame refuses as `malformed` (trailing bytes) as a whole document,
 * so each frame is read on its own: any cut frame (or the cut opening line of a multi-line value) is never text.
 */
function isCutJsonFrame(frame: string): boolean {
  if (trimJsonWs(frame) === '') return false
  const wj = parseWireJsonText(frame)
  return wj.kind === 'invalid_or_truncated' && wj.reason === 'truncated'
}

/**
 * QA c60-7ffe3e1256: the persisted-state fingerprint of a readback (family-3 structural deltas, state-witness,
 * crypto-forgery, owner-planted objects, composite receipts) over the sealed reading of its whole response plane (`json`,
 * `body` and `responseHeaders`, so the broker cut mark is seen). `json:` for a decoded document, `text:` for a non-JSON
 * body, a whole repeat-free JSON frame sequence or a declared-text body opening with a bracket, `null` when empty or `unread` (a cut, a repeated key, a refused
 * JSON-shaped body: no one state, never its last-wins fold or its cut text, so it never credits a persisted change).
 */
export function readbackStateFingerprint(step: StepJsonSource): string | null {
  const reading = readBodyJson(step)
  if (reading.kind === 'unread' && !isWholeJsonFrameSequence(step) && !isDeclaredTextBody(step))
    return null
  if (reading.kind === 'parsed') {
    try {
      return `json:${JSON.stringify(canonicalReadbackState(reading.value))}`
    } catch {
      return null
    }
  }
  const text = typeof step.body === 'string' ? step.body.trim() : ''
  return text ? `text:${text}` : null
}
