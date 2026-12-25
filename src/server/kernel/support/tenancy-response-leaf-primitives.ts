/**
 * OB-W2A prep3: pure response-leaf / object-id primitives shared by the tenancy oracles, moved verbatim out of
 * `oracles/tenancy-secondary-fk.ts` and `oracles/tenancy-created-id.ts` (which re-export them for zero caller churn).
 * k2: imports no `kernel/oracles/**` file. Pure, deterministic, zero I/O.
 */
import { walkJsonLeaves } from '../wire-leaves.ts'
import { objectScopeAdmits, type ObjectTouch } from './object-address.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { normStr } from './tenant-identity.ts'

type Rec = Record<string, unknown>
const isSc = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'

/** Any case (`Error`, `ERRORS`): a PascalCase serializer's error subtree is no more data than a camelCase one. */
const isErrorKey = (k: string): boolean => ['error', 'errors'].includes(k.toLowerCase())
const OWN = { enumerable: true, writable: true, configurable: true } as const
/**
 * Data view of a response with every `error` / `errors` subtree removed at any depth. Exact and total (iterative, linear,
 * shared / cyclic nodes memoized): error subtrees never earn positive data credit, and no data ever drops out of a veto view
 * (an `undefined` / truncated view would fail one of those two callers open).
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
      if (arr || !isErrorKey(k)) Object.defineProperty(w[1], k, { ...OWN, value: copy(v) })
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
/**
 * C84-W2 (M4): the k2 refutation of an object-target credit. The request's sealed address surface proves it never carries
 * `id` in any decoded plane (`!objectScopeAdmits(touch, 'veto')` = `does_not_address`), or a plane repeats a name
 * (`duplicate_key`: a first-wins and a last-wins reader address different objects). Two slots carrying the same id
 * (`value_collision`, `/orgs/2/groups/2`) refute nothing here: the callers' positional bindings already decide which slot is
 * the target, and both slots name the same value.
 */
export function touchRefutesTargetCredit(touch: ObjectTouch): boolean {
  return (
    !objectScopeAdmits(touch, 'veto') ||
    (touch.kind === 'undecidable' && touch.gap === 'duplicate_key')
  )
}
/**
 * Veto walk, fail-closed: the principal_b anchor's data view names principal_a's host-attested tenant as one exact scalar
 * leaf (any key: the value, never a tenant-marker key name, attributes the record), or overflows the walk bounds.
 */
export function namesTenantValue(node: unknown, tenant: string): boolean {
  const w = walkJsonLeaves(node, { onOverflow: 'fail' })
  return !w.ok || w.leaves.some(l => normStr(l.value) === tenant)
}
/** A plain (non-array) JSON object record. */
export const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
/** An id scalar: any string, or a safe-integer number. */
export const isIdScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isSafeInteger(v))
