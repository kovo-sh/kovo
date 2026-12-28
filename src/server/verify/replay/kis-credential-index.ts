/**
 * Which of a capsule's credentials one text spells. A short list is searched one credential at a time; a long one (a
 * run-long capsule holds thousands of both) in one pass over the text: every credential is filed under its leading
 * characters, and only a text position whose leading characters file one is compared. Both give the same exact answer.
 * Pure, zero I/O.
 */

/** Leading characters a credential is filed under, when every credential is that long. */
const LEAD_CHARS = 8
/** Slots of the rolling-hash table (a power of two, so a hash masks onto it). */
const SLOTS = 1 << 16
const HASH_BASE = 31
/** Up to this many credentials, one native search each beats the pass over the text (measured on 5 KB and 100 KB texts,
 * percent-encoded and plain: the two cross between 40 and 64). It picks the faster search and never changes the answer. */
const NATIVE_SEARCH_CREDENTIALS = 40

/** The credentials `text` spells, in list order. */
export type SpelledCandidates = (text: string) => readonly string[]

export function spelledCandidatesOf(credentials: readonly string[]): SpelledCandidates {
  const lead = credentials.reduce((least, c) => Math.min(least, c.length), LEAD_CHARS)
  // An empty credential starts everywhere: nothing to file it under.
  if (credentials.length <= NATIVE_SEARCH_CREDENTIALS || lead === 0)
    return text => credentials.filter(c => text.includes(c))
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
      for (const at of byLead.get(text.slice(start, end + 1)) ?? [])
        if (text.startsWith(credentials[at]!, start)) hits.add(at)
    }
    return [...hits].sort((a, b) => a - b).map(at => credentials[at]!)
  }
}
