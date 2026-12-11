/**
 * C32-W1-K2 JSON leaf collection for the capability lattice, plus the shared raw-text repeated-key scan (C-BIND-1)
 * used wherever a `JSON.parse` fold would erase a key the wire carried twice (pure kernel support).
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
