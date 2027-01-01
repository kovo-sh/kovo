/**
 * Does a response serve the caller's own records alone? The disclosure invariant asks this before it reads a foreign
 * tenant name the request supplied as a mere echo. Strictly pure.
 */
import { isErrorOrDeniedBatchObj, ownEntries } from './hydrated-entry-primitives.ts'

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** A non-empty string, finite number, or non-empty object/array; boolean flags (`{ private: true }`) carry no content. */
export const isSubstantiveValue = (v: unknown): boolean =>
  (typeof v === 'string' && v.trim() !== '') ||
  (typeof v === 'number' && Number.isFinite(v)) ||
  (Boolean(v) && typeof v === 'object' && Object.keys(v as object).length > 0)

/** The caller's key tables, passed in so that this module stays below the oracles that own them. */
export interface RecordKeyRules {
  readonly isOwn: (tenant: string) => boolean
  readonly isTenantKey: (key: string) => boolean
  readonly isRefusalKey: (key: string) => boolean
  /** Inside a refusal: a data field, not an error, status or reason. */
  readonly isDataField: (key: string, value: unknown) => boolean
}

/** One object of a response body, linked to the object that holds it. */
interface RecordNode {
  readonly obj: Record<string, unknown>
  readonly parent: RecordNode | null
  /** An array element, or a map entry stored under its own `id`, of two or more fields. */
  readonly row: boolean
  /** A refusal, or held by one: only its data fields are content, never its error fields. */
  readonly denied: boolean
  /** Carries the own-tenant marker itself / an enclosing object does / a nested object does. */
  own: boolean
  claimed: boolean
  ownNested: boolean
  /** Names another tenant itself, or in a nested object that is neither the caller's nor a refused row. */
  foreign: boolean
  /** Has a field of its own beside ids and tenant names; a nested object's fields are that object's content. */
  content: boolean
}

/**
 * recall-081eb64c5c: the response carries an own-tenant marker and no record that is, or may be, another tenant's, so a
 * foreign tenant name the request supplied is only an echo. This only ever withdraws credit, and only on a whole reading:
 * every object is visited once (no ceiling, no recursion), so no row is left unseen on either side.
 *
 *   - any object that names another tenant and has content keeps the credit, wherever it sits and whatever its key, id or
 *     status says: a summary that repeats the name looks exactly like another tenant's settings or record;
 *   - a row (array element, or map entry under its own id) is the caller's when it carries the own marker itself, or nests
 *     one and names no other tenant. Beside own rows, unmarked content (sort options) proves nothing. With no own row (a
 *     `viewer` object only), any content the own marker does not claim keeps the credit.
 */
export function servesOnlyOwnRecords(json: unknown, rules: RecordKeyRules): boolean {
  const nodes: RecordNode[] = []
  /** Queue every object of `value` (through nested arrays); true when it also holds a scalar (a list of zeros is padding). */
  const hold = (parent: RecordNode | null, key: string, value: unknown, refused: boolean) => {
    const queue = [value]
    let scalar = false
    for (const v of queue) {
      if (Array.isArray(v)) for (const x of v) queue.push(x)
      else if (isPlainObject(v)) {
        const listed = v !== value || (key !== '' && v.id === key)
        const row = listed && ownEntries(v).length >= 2
        const denied = refused || isErrorOrDeniedBatchObj(v)
        const claimed = Boolean(parent && (parent.own || parent.claimed))
        const marks = { own: false, claimed, ownNested: false, foreign: false, content: false }
        nodes.push({ obj: v, parent, row, denied, ...marks })
      } else if (isSubstantiveValue(v) && (v === value || v !== 0)) scalar = true
    }
    return scalar
  }
  hold(null, '', json, false)
  for (const n of nodes) {
    const fields = ownEntries(n.obj)
    const isTenant = (k: string, v: unknown): v is string =>
      rules.isTenantKey(k) && typeof v === 'string'
    // Markers first: an object's own marker claims what it holds, whatever the key order.
    for (const [k, v] of fields) {
      if (!isTenant(k, v)) continue
      const t = v.trim().toLowerCase()
      if (rules.isOwn(t)) n.own = true
      else if (t) n.foreign = true
    }
    for (const [k, v] of fields) {
      const lk = k.trim().toLowerCase()
      const isId = (lk === 'id' || lk === '_id') && (typeof v === 'string' || typeof v === 'number')
      if (isId || isTenant(k, v)) continue
      const denied = n.denied || rules.isRefusalKey(lk)
      if (!hold(n, k, v, denied)) continue
      if (!denied || rules.isDataField(k, v)) n.content = true
    }
  }
  let ownSeen = false,
    ownRowSeen = false,
    unclaimedSeen = false
  // Reverse queue order: every object is judged after all the objects it holds.
  for (const n of nodes.reverse()) {
    if (n.own) ownSeen = true
    else if (n.content) {
      if (n.foreign) return false
      if (!n.claimed) unclaimedSeen = true
    }
    if (n.row && (n.own || (n.ownNested && !n.foreign))) ownRowSeen = true
    if (!n.parent) continue
    if (!n.row && (n.own || n.ownNested)) n.parent.ownNested = true
    // A refused row names no one for its list; inside a refusal the whole object is judged by its own data fields.
    if (n.foreign && !n.own && (!n.denied || n.parent.denied)) n.parent.foreign = true
  }
  return ownSeen && (ownRowSeen || !unclaimedSeen)
}
