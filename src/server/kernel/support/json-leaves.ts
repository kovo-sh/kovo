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

/** C-BIND-1 raw-text repeated-key scan: lives below the k1 body codec (`wire-body-dispatch.ts`), re-exported here. */
export { repeatsJsonKey }

/**
 * Protocol-state canonical-JSON depth (same ceiling as `protocol-state-helpers.ts` `MAX_JSON_DEPTH`): deeper nodes are
 * serialized as-is, never dropped.
 */
const CANONICAL_JSON_DEPTH = 12

/** Parses a JSON value from an object or a JSON string; returns `undefined` when absent or unparseable. */
export function asJson(v: unknown): unknown {
  if (typeof v !== 'string') return v ?? undefined
  const t = v.trim()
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
/** JSON document leads plus the anti-hijacking guards servers prepend to JSON (`)]}'`, `while(1);`, `for(;;);`). */
// @syntactic-regex: wire-grammar RFC 8259 — JSON text openers and the XSSI / JSONP guard prefixes, not a semantic wordlist
const JSON_SHAPED_LEADS: readonly string[] = ['{', '[', ")]}'", 'while(1);', 'for(;;);']

/** The body opens (past whitespace, BOM and zero-width space) with a JSON document or a JSON anti-hijacking guard. */
function isJsonShapedText(body: string): boolean {
  let i = 0
  while (i < body.length && (body[i] === '\u200b' || body[i]!.trim() === '')) i += 1
  return JSON_SHAPED_LEADS.some(lead => body.startsWith(lead, i))
}

/** A body whose raw text repeats a key is `unread` even beside a `step.json`: that value is one last-wins fold. */
export function readStepJson(step: {
  readonly json?: unknown
  readonly body?: unknown
}): StepJsonReading {
  const text = typeof step.body === 'string' ? step.body : null
  if (text !== null && repeatsJsonKey(text)) return UNREAD_READING
  if (step.json !== undefined) return { kind: 'parsed', value: step.json }
  return text !== null && isJsonShapedText(text) ? UNREAD_READING : ABSENT_READING
}
