/**
 * C32-W1-K2 JSON leaf collection for the capability lattice, plus the shared raw-text repeated-key scan (C-BIND-1)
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

/**
 * True when a raw JSON body text repeats a decoded key inside one object. The codec's `JSON.parse` folds it last-wins,
 * while a first-wins server or gateway may route on the shadowed value (an operation selector such as `method`,
 * `operationName`, or `query`), so the body names no single observed operation. Keys are JSON-decoded, so an escaped
 * spelling of the same key also counts; an undecodable key literal fails closed as a repeat.
 */
export function repeatsJsonKey(body: unknown): boolean {
  if (typeof body !== 'string') return false
  const s = body.trim()
  if (!s.startsWith('{') && !s.startsWith('[')) return false
  const stack: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (ch === '{') stack.push(new Set<string>())
    else if (ch === '[') stack.push(null)
    else if (ch === '}' || ch === ']') stack.pop()
    else if (ch === '"') {
      let j = i + 1
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
      let k = j + 1
      while (s[k] === ' ' || s[k] === '\t' || s[k] === '\n' || s[k] === '\r') k += 1
      const keys = stack[stack.length - 1]
      if (s[k] === ':' && keys) {
        let key: unknown
        try {
          key = JSON.parse(s.slice(i, j + 1))
        } catch {
          return true
        }
        if (typeof key !== 'string' || keys.has(key)) return true
        keys.add(key)
      }
      i = j
    }
  }
  return false
}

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
    const o: Record<string, unknown> = {}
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
