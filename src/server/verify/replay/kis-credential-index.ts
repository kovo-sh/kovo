/**
 * Which of a capsule's credentials one text can spell, in one pass over the text instead of one search per credential (a
 * run-long capsule holds thousands of both). Every credential is filed under its leading characters; a text position
 * whose leading characters file nothing starts no credential. The answer only ever over-reports, never misses a spelled
 * one, so the exact search over it finds exactly what a search over the whole list does. Pure, zero I/O.
 */

/** Leading characters a credential is filed under, when every credential is that long. */
const LEAD_CHARS = 8
/** Slots of the rolling-hash table (a power of two, so a hash masks onto it). */
const SLOTS = 1 << 16
const HASH_BASE = 31

/** The credentials `text` may spell, in list order: a superset of the ones it does. */
export type SpelledCandidates = (text: string) => readonly string[]

export function spelledCandidatesOf(credentials: readonly string[]): SpelledCandidates {
  const lead = Math.min(LEAD_CHARS, ...credentials.map(c => c.length))
  if (credentials.length === 0) return () => []
  // An empty credential starts everywhere: nothing to file it under.
  if (lead === 0) return () => credentials
  const filed = new Uint8Array(SLOTS)
  const byLead = new Map<string, number[]>()
  // The weight of the character that leaves the window, in the hash's own 32-bit arithmetic.
  let leaving = 1
  for (let i = 1; i < lead; i++) leaving = Math.imul(leaving, HASH_BASE)
  const roll = (hash: number, c: number): number => (Math.imul(hash, HASH_BASE) + c) | 0
  const slotOf = (hash: number): number => (hash ^ (hash >>> 16)) & (SLOTS - 1)
  credentials.forEach((credential, at) => {
    const head = credential.slice(0, lead)
    let hash = 0
    for (let i = 0; i < lead; i++) hash = roll(hash, head.charCodeAt(i))
    filed[slotOf(hash)] = 1
    const same = byLead.get(head)
    if (same === undefined) byLead.set(head, [at])
    else same.push(at)
  })
  return text => {
    const hits = new Set<number>()
    let hash = 0
    for (let end = 0; end < text.length; end++) {
      if (end >= lead) hash = (hash - Math.imul(text.charCodeAt(end - lead), leaving)) | 0
      hash = roll(hash, text.charCodeAt(end))
      if (end < lead - 1 || filed[slotOf(hash)] === 0) continue
      const start = end - lead + 1
      for (const at of byLead.get(text.slice(start, end + 1)) ?? []) hits.add(at)
    }
    return [...hits].sort((a, b) => a - b).map(at => credentials[at]!)
  }
}
