/**
 * OB-W2A prep3: pure response-leaf / object-id primitives shared by the tenancy oracles.
 * k2: imports no `kernel/oracles/**` file. Pure, deterministic, zero I/O.
 */
import { isErrorMember } from '../../protocol/operation-ir.ts'
import { boundedContains } from './bounded-contains.ts'

type Rec = Record<string, unknown>
const isSc = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'

const OWN = { enumerable: true, writable: true, configurable: true } as const
/**
 * Data view of a response with every `error` / `errors` subtree (any case) removed at any depth. Exact and total (iterative, linear,
 * shared / cyclic nodes memoized): error subtrees never earn positive data credit, and nothing but an error member drops out.
 * A veto that asks what a response did or did not serve must read the served record itself, never this view alone.
 */
export function stripErrorSubtrees(node: unknown): unknown {
  const memo = new Map<object, Rec>(),
    work: [Rec, Rec][] = []
  const copy = (v: unknown): unknown => {
    if (!v || typeof v !== 'object') return v
    let out = memo.get(v)
    if (!out) (memo.set(v, (out = (Array.isArray(v) ? [] : {}) as Rec)), work.push([v as Rec, out]))
    return out
  }
  const root = copy(node)
  for (let w = work.pop(); w; w = work.pop()) {
    const arr = Array.isArray(w[0])
    // Define, never assign: an own `__proto__` key stays an own data key (assignment re-parents the copy, hiding it).
    for (const [k, v] of Object.entries(w[0]))
      if (arr || !isErrorMember(k)) Object.defineProperty(w[1], k, { ...OWN, value: copy(v) })
  }
  return root
}
/** `id` as a scalar leaf of `node` (exact, or a bounded whole-token mention), depth-bounded at 6 (deeper: no match). */
export function valueMatchesId(node: unknown, id: string, d = 0): boolean {
  if (d > 6) return false
  if (isSc(node)) return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node : Object.values(node as Rec)).some(x =>
    valueMatchesId(x, id, d + 1),
  )
}
