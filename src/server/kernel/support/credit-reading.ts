/**
 * The credit a request names and a response echoes, for the `balance_minting` authorized total (`hydrate-4.ts`).
 * Pure: no I/O, clock, randomness or env.
 */
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
} from './bounded-json-walk.ts'

/** Lower-case credit keys, owned by the caller (`CREDIT_KEY_SET` in `hydrate-4.ts`). */
type CreditKeys = ReadonlySet<string>
const isCreditKey = (keys: CreditKeys, k: string): boolean => keys.has(k.toLowerCase())
/**
 * `amt`: the one distinct credit value (`NaN`: unread or conflicting; `undefined`: none named). `total`: `amt` times the
 * rows that carry it (c60-719a2f2c14), so `[{amount: 50}, {amount: 50}]` is 50 and 100. `total` is a ceiling: it may
 * only withhold a confirmation, never license one.
 */
export type CreditReading = { readonly amt: number | undefined; readonly total: number | undefined }
const NO_CREDIT: CreditReading = { amt: undefined, total: undefined }
const UNREAD: CreditReading = { amt: NaN, total: NaN }

/**
 * Rows that carry a credit, over a tree the caller already walked within the ceilings. List elements add up. An object's
 * own amount describes what it encloses (`{amount: 50, items: [{amount: 50}]}` is one credit), and two credit keys on one
 * object are aliases. Sibling objects add up in a request (a batch keyed by id); in a response they are usually two views
 * of one credit (`{payment: {amount}, transaction: {amount}}`), so the larger one counts.
 */
function creditRows(
  node: unknown,
  keys: CreditKeys,
  siblings: 'add' | 'alias',
  maxDepth: number,
): number {
  if (node === null || typeof node !== 'object') return 0
  const list = Array.isArray(node)
  let own = 0,
    sum = 0,
    most = 0
  for (const [k, v] of Object.entries(node)) {
    if (!list && isCreditKey(keys, k)) {
      if (typeof v === 'number' || (v !== null && typeof v === 'object')) own = 1
    } else if (maxDepth > 0) {
      const n = creditRows(v, keys, siblings, maxDepth - 1)
      sum += n
      most = Math.max(most, n)
    }
  }
  return Math.max(own, list || siblings === 'add' ? sum : most)
}

export function requestCredit(req: unknown, keys: CreditKeys): CreditReading {
  if (req != null && typeof req !== 'object') return UNREAD
  const seen = new Set<number>()
  // QA-4C9322568-FLUSH2: a credit past the walk ceiling is unread, never "no credit" (an under-count confirms)
  const walk = walkJsonBounded(
    req,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (!isCreditKey(keys, k)) return 'descend'
        seen.add(typeof v === 'number' && Number.isFinite(v) ? v : NaN)
        return 'skip'
      },
    }),
  )
  if (walk.kind === 'budget_exhausted') return UNREAD
  if (seen.size === 0) return NO_CREDIT
  const [amt] = seen
  if (amt === undefined || seen.size > 1) return UNREAD // BH35: unread / ambiguous: NaN
  return { amt, total: amt * creditRows(req, keys, 'add', KERNEL_JSON_WALK_MAX_DEPTH) }
}
/**
 * QA-B5CBADA71 n13: the credit a response echoes at the shallowest depth naming a credit key. A credit-keyed number
 * binds; a credit-keyed container binds its own unique credit-keyed value (`requestCredit`), so `{deposit: {amount}}`
 * is read in its own scope and a sibling's (or a nested sub-object's) `fee.amount` never stands in. A flag
 * (`deposited: true`, a word) names no amount. Several distinct values at that depth, a numeric string, a list or an
 * unread container is NaN. c60-81b2cc5c18: a walk stopped by the node or depth ceiling is NaN too (a partial level may
 * hide a conflicting credit); `undefined` only when the whole tree was walked and names no credit key.
 * `deep` marks a credit first named below depth 4, where an unrelated amount is likelier: see `authorizedCreditTotal`.
 */
export type EchoedCredit = CreditReading & { readonly deep: boolean }
export function echoedCredit(json: unknown, keys: CreditKeys): EchoedCredit {
  if (json == null || typeof json !== 'object') return { ...NO_CREDIT, deep: false }
  let level: unknown[] = [json],
    nodes = 1
  for (let depth = 0; depth < KERNEL_JSON_WALK_MAX_DEPTH && level.length > 0; depth++) {
    const hits = new Set<number>(),
      next: unknown[] = []
    for (const node of level) {
      if (!node || typeof node !== 'object') continue
      for (const [k, v] of Array.isArray(node)
        ? node.map(x => ['', x] as const)
        : Object.entries(node)) {
        if (nodes >= KERNEL_JSON_WALK_MAX_NODES) return { ...UNREAD, deep: false }
        nodes += 1
        if (!isCreditKey(keys, k)) {
          if (v !== null && typeof v === 'object') next.push(v)
        } else if (typeof v === 'number') hits.add(Number.isFinite(v) ? v : NaN)
        else if (v && typeof v === 'object') {
          // R3-05 review: the container's OWN credit-keyed leaf binds, never a nested scope's (`deposit: {fee: {amount}}`)
          const r = Array.isArray(v) ? NaN : (requestCredit(v, keys).amt ?? NaN)
          hits.add(
            Object.entries(v).some(([ck, cv]) => isCreditKey(keys, ck) && cv === r) ? r : NaN,
          )
        } else if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)))
          hits.add(NaN)
      }
    }
    if (hits.size > 0) {
      const deep = depth > 4,
        [amt] = hits
      if (amt === undefined || hits.size > 1) return { ...UNREAD, deep }
      return { amt, total: amt * creditRows(json, keys, 'alias', depth), deep }
    }
    level = next
  }
  return { ...(level.length > 0 ? UNREAD : NO_CREDIT), deep: false }
}
