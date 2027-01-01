/**
 * Does a response serve the caller's own records alone? The disclosure invariant asks this before it reads a foreign
 * tenant name the request supplied as a mere echo. Strictly pure.
 */
import { ownEntries } from './hydrated-entry-primitives.ts'

/** The caller's key tables, passed in so that this module stays below the oracles that own them. */
export interface RecordKeyRules {
  readonly isOwn: (tenant: string) => boolean
  readonly isTenantKey: (key: string) => boolean
}

/** One object of a response body, linked to the object that holds it. */
interface RecordNode {
  readonly obj: Record<string, unknown>
  readonly parent: RecordNode | null
  /** Carries the own-tenant marker itself. */
  own: boolean
  /** Names another tenant, itself or in any object it holds. */
  foreign: boolean
  /** Has a value of its own beside tenant names (an id, a flag); a nested object's values are that object's content. */
  content: boolean
}

/**
 * recall-081eb64c5c: true when every value served lies in an object that carries the own-tenant marker and names no other
 * tenant at any depth, so a foreign tenant name the request supplied is only an echo on a bare envelope. Any other value
 * (an unmarked row, a total, a refusal) may be another tenant's, and the check stays silent. It only ever withdraws
 * credit, and it visits every object once (no ceiling, no recursion).
 */
export function servesOnlyOwnRecords(json: unknown, rules: RecordKeyRules): boolean {
  const nodes: RecordNode[] = []
  /** Queue every object of `value` (through nested arrays); true when it also holds a scalar (a list of zeros is padding). */
  const hold = (parent: RecordNode | null, value: unknown): boolean => {
    const queue = [value]
    let scalar = false
    for (const v of queue) {
      if (Array.isArray(v)) for (const x of v) queue.push(x)
      else if (v && typeof v === 'object') {
        const obj = v as Record<string, unknown>
        nodes.push({ obj, parent, own: false, foreign: false, content: false })
      } else if (v != null && v !== '' && (v === value || v !== 0)) scalar = true
    }
    return scalar
  }
  if (hold(null, json)) return false
  for (const n of nodes) {
    for (const [k, v] of ownEntries(n.obj)) {
      if (rules.isTenantKey(k) && (typeof v === 'string' || typeof v === 'number')) {
        const t = String(v).trim().toLowerCase()
        if (t && rules.isOwn(t)) n.own = true
        else if (t) n.foreign = true
      } else if (hold(n, v)) n.content = true
    }
  }
  // Reverse queue order: every object is judged after all the objects it holds.
  for (const n of nodes.toReversed()) if (n.foreign && n.parent) n.parent.foreign = true
  const claimed = new Set<RecordNode>()
  for (const n of nodes) {
    if ((n.own && !n.foreign) || (n.parent && claimed.has(n.parent))) claimed.add(n)
    else if (n.content) return false
  }
  return claimed.size > 0
}
