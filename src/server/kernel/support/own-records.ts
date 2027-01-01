/**
 * Whose records does a response serve? The disclosure invariant asks this before it reads a foreign tenant name the
 * request supplied as a mere echo. Strictly pure.
 */
import { boundedContains } from './bounded-contains.ts'

/** The caller's key tables, passed in so that this module stays below the oracles that own them. */
export interface RecordKeyRules {
  readonly isOwn: (tenant: string) => boolean
  readonly isTenantKey: (key: string) => boolean
  /** Every name the host knows for the tenant (its aliases), the given one included. */
  readonly spellings: (tenant: string) => readonly string[]
}

/** One place in a JSON document, linked to the place that holds it (`null`: the document itself). */
export interface JsonPlace {
  readonly parent: JsonPlace | null
  readonly key: string
}

/** A scalar of the response, at its place. */
export interface PlacedScalar {
  readonly at: JsonPlace | null
  readonly value: unknown
}

/** One object of a response body, linked to the object that holds it. */
interface RecordNode {
  readonly obj: Record<string, unknown>
  readonly at: JsonPlace | null
  readonly parent: RecordNode | null
  /** The values of its own beside tenant names (an id, a flag); a nested object's values are that object's. */
  readonly scalars: PlacedScalar[]
  /** An item of a list: one record among others, never the page that holds them. */
  readonly listed: boolean
  /** Carries the own-tenant marker itself. */
  own: boolean
  /** Names another tenant, itself or in any object it holds. */
  foreign: boolean
  /** Holds a value, itself or in any object it holds. */
  content: boolean
  /** Holds an object that is the caller's own record. */
  above: boolean
}

/**
 * `own_only`: every value served is the caller's. `open`: beside the caller's own records, `scalars` lie in objects whose
 * tenant the response does not settle (an envelope, an unmarked row), under the other tenants it names (`echoed`).
 * `foreign`: a record of another tenant may be served, or none of the caller's is.
 */
export type OwnRecordsReading =
  | { readonly kind: 'own_only' }
  | {
      readonly kind: 'open'
      readonly echoed: ReadonlySet<string>
      readonly scalars: readonly PlacedScalar[]
    }
  | { readonly kind: 'foreign' }

const FOREIGN: OwnRecordsReading = Object.freeze({ kind: 'foreign' })

/** The names a tenant key gives: its scalar, or the scalars directly inside its object or list. */
const tenantNamesIn = (v: unknown): string[] =>
  (v && typeof v === 'object' ? Object.values(v) : [v])
    .filter(x => typeof x === 'string' || typeof x === 'number')
    .map(x => String(x).trim().toLowerCase())
    .filter(Boolean)

/**
 * recall-081eb64c5c / recall-8171ef8ca5: a record is the caller's when it, or an object that holds it, carries the
 * own-tenant marker and names no other tenant at any depth. A name counts in any place a record puts it: under a tenant
 * key, in a nested `tenant: { id }`, as a map key, or inside a text (a CSV export the caller owns may hold another tenant's
 * rows). An object that names another tenant (at any depth) and holds a value but no own record is that tenant's record, and
 * so is a list item that names one beside a value of its own, whatever it holds (a row "last viewed by" the caller). Every
 * other value (an unmarked row, a total, a link) is open: the response alone cannot tell whose it is. It visits every
 * object once (no ceiling, no recursion).
 */
export function readOwnRecords(json: unknown, rules: RecordKeyRules): OwnRecordsReading {
  const nodes: RecordNode[] = []
  /** Every other tenant a tenant key names, in all its spellings when the key holds the name itself. */
  const echoed = new Set<string>()
  const foreignNames = new Set<string>()
  /** Every other key served, and every scalar the caller's own records hold. */
  const texts = new Set<string>()
  /** Queue every object of `value` (through nested arrays); its scalars (null and '' are none) go to `scalars`. */
  const hold = (
    parent: RecordNode | null,
    scalars: PlacedScalar[],
    value: unknown,
    at: JsonPlace | null,
  ): void => {
    const queue: (PlacedScalar & { readonly listed: boolean })[] = [{ value, at, listed: false }]
    for (const placed of queue) {
      const v = placed.value
      if (Array.isArray(v))
        v.forEach((x, i) =>
          queue.push({ value: x, at: { parent: placed.at, key: String(i) }, listed: true }),
        )
      else if (v && typeof v === 'object') {
        const obj = v as Record<string, unknown>
        const flags = { own: false, foreign: false, content: false, above: false }
        nodes.push({ obj, at: placed.at, parent, scalars: [], listed: placed.listed, ...flags })
      } else if (v != null && v !== '') scalars.push(placed)
    }
  }
  const loose: PlacedScalar[] = []
  hold(null, loose, json, null)
  if (loose.length > 0) return FOREIGN
  for (const n of nodes) {
    for (const [k, v] of Object.entries(n.obj)) {
      const named = rules.isTenantKey(k) ? tenantNamesIn(v) : []
      const own = named.some(rules.isOwn)
      if (named.length > 0 && !own) {
        n.foreign = true
        for (const t of named) echoed.add(t)
      }
      if (named.length > 0 && typeof v !== 'object') {
        if (own) n.own = true
        else for (const s of rules.spellings(named[0]!)) foreignNames.add(s.toLowerCase())
        continue
      }
      texts.add(k.toLowerCase())
      hold(n, n.scalars, v, { parent: n.at, key: k })
    }
  }
  // Reverse queue order: every object is judged after all the objects it holds.
  for (const n of nodes.toReversed()) {
    n.content ||= n.scalars.length > 0
    if (!n.parent) continue
    n.parent.foreign ||= n.foreign
    n.parent.content ||= n.content
  }
  const claimed = new Set<RecordNode>()
  for (const n of nodes)
    if ((n.own && !n.foreign) || (n.parent && claimed.has(n.parent))) claimed.add(n)
  if (claimed.size === 0) return FOREIGN
  for (const n of nodes.toReversed())
    if (n.parent && (n.above || claimed.has(n))) n.parent.above = true
  if (nodes.some(n => n.foreign && n.content && !n.above)) return FOREIGN
  const scalars: PlacedScalar[] = []
  const foreignRows = new Set<RecordNode>()
  for (const n of nodes) {
    if (claimed.has(n)) continue
    if ((n.listed && n.foreign) || (n.parent && foreignRows.has(n.parent))) foreignRows.add(n)
    if (foreignRows.has(n) && n.scalars.length > 0) return FOREIGN
  }
  for (const n of nodes)
    for (const s of n.scalars) {
      if (claimed.has(n)) texts.add(String(s.value).toLowerCase())
      else scalars.push(s)
    }
  for (const text of texts)
    for (const name of foreignNames) if (boundedContains(text, name)) return FOREIGN
  return scalars.length === 0 ? { kind: 'own_only' } : { kind: 'open', echoed, scalars }
}
