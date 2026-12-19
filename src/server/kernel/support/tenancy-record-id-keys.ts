/**
 * DJ-K2 G1a: the tenancy oracles' shared record-id key vocabulary, moved verbatim out of `tenancy-secondary-fk.ts`
 * once the secondary-FK oracle stopped reading it (it binds through the host's `fkLeafPath` and the object-binding
 * graph instead). The remaining readers (canary, context swap, derived copy, sanitized subset, created id, the host
 * baseline-id helper) keep their verdicts unchanged; each retires its read in its own cutover. The former tenant-marker
 * key regex is retired everywhere: tenant attribution compares host-attested tenant handles as values.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

type Rec = Record<string, unknown>
const isSc = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'

export const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i

/** `k` (case-folded, `_` / `-` dropped) is a record's own-id key ({@link ID_KEY_RE}). */
export const isRecordIdKey = (k: string): boolean =>
  ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
export const hasOwnId = (rec: Rec, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => isRecordIdKey(k) && isSc(v) && String(v).trim() === id)
export const hasAnyRecordId = (rec: Rec): boolean =>
  Object.entries(rec).some(([k, v]) => isRecordIdKey(k) && isSc(v) && String(v).trim().length > 0)

export function findObjectById(node: unknown, id: string, d = 0): Rec | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const x of node) {
      const h = findObjectById(x, id, d + 1)
      if (h) return h
    }
    return null
  }
  const rec = node as Rec
  for (const v of Object.values(rec))
    if (v && typeof v === 'object') {
      const h = findObjectById(v, id, d + 1)
      if (h) return h
    }
  return hasOwnId(rec, id) ? rec : null
}
