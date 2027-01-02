/**
 * Text shared with a private report, found as runs of consecutive words (public-push-guard.mts).
 *
 * A word is a run of letters and digits in any case; everything between two words (spaces, line breaks, quotes, comment
 * marks, `\n` of a string literal) is skipped, so a paragraph pasted into a comment, a fixture string or re-wrapped
 * prose still reads as the same words. Only 32-bit word hashes are kept, in memory. A run matches when all its word
 * hashes are equal in order.
 */

export interface Words {
  /** One hash per word. */
  readonly hash: Uint32Array
  /** Byte offset of each word. */
  readonly at: Uint32Array
  readonly count: number
}

const BASE = 0x01000193
const BACKSLASH = 92

/** Per byte: what a word byte adds to the hash (upper and lower case alike); 0: between words. */
const WORD_BYTE = new Uint8Array(256)
for (let c = 0; c < 256; c++) {
  const upper = c >= 65 && c <= 90
  if (upper || (c >= 48 && c <= 57) || (c >= 97 && c <= 122) || c >= 128)
    WORD_BYTE[c] = upper ? c + 32 : c
}

/** Bytes of the non-ASCII punctuation at `i` (curly quotes, dashes, no-break space, U+FFFD); 0: none there. */
function punctuationLength(b: Uint8Array, i: number): number {
  const [c, next] = [b[i]!, b[i + 1]!]
  if (c === 0xc2 && next >= 0xa0 && next <= 0xbf) return 2
  if (c === 0xe2 && (next === 0x80 || next === 0x81)) return 3
  if (c === 0xe3 && next === 0x80) return 3
  return c === 0xef && next === 0xbf && b[i + 2] === 0xbd ? 3 : 0
}

/** Bytes to skip at a separator: a string escape (`\n`, `\u2014`) is one character, no letter of the next word. */
function escapeLength(b: Uint8Array, i: number): number {
  if (b[i] !== BACKSLASH) return 1
  const c = b[i + 1]
  return c === 110 || c === 114 || c === 116 ? 2 : c === 117 ? 6 : 1
}

/** Arrays `wordsOf` writes into, kept between texts: a whole tree is read without one allocation per file. */
class WordRoom {
  hash = new Uint32Array(0)
  at = new Uint32Array(0)
  fit(words: number): void {
    if (this.hash.length >= words) return
    this.hash = new Uint32Array(words * 2)
    this.at = new Uint32Array(words * 2)
  }
}
const shared = new WordRoom()

/** The words of `b`; the arrays are overwritten by the next call (`keepWords` copies them). */
export function wordsOf(b: Uint8Array): Words {
  shared.fit((b.length >>> 1) + 1)
  const { hash, at } = shared
  let count = 0
  const n = b.length
  for (let i = 0; i < n; ) {
    const start = i
    let h = 0
    for (; i < n; i++) {
      const c = b[i]!
      const add = WORD_BYTE[c]!
      if (add === 0 || (c >= 0xc2 && punctuationLength(b, i) > 0)) break
      h = (Math.imul(h, BASE) + add) | 0
    }
    if (i > start) {
      hash[count] = h
      at[count++] = start
    }
    if (i < n) i += b[i]! >= 0xc2 ? punctuationLength(b, i) : escapeLength(b, i)
  }
  return { hash, at, count }
}

export const keepWords = (w: Words): Words => ({
  hash: w.hash.slice(0, w.count),
  at: w.at.slice(0, w.count),
  count: w.count,
})

/** Smallest power of two with room for `n` entries at half load. */
const tableSize = (n: number): number => 2 ** Math.ceil(Math.log2(Math.max(n, 8) * 2))
const spread = (h: number): number => Math.imul(h ^ (h >>> 15), 0x9e3779b1) >>> 0

/** The distinct runs of `length` consecutive words of some texts, each named by its index. */
export class RunIndex {
  readonly length: number
  /** Word hashes of every text, one after the other. */
  private readonly words: Uint32Array
  /** Open-addressing table: word position of a run + 1; 0: free. */
  private readonly slots: Uint32Array
  private readonly slotHash: Uint32Array
  private readonly mask: number
  /** `BASE ** (length - 1)`: what the oldest word of a window weighs. */
  private readonly oldest: number
  size = 0

  constructor(length: number, texts: readonly Words[]) {
    this.length = length
    const total = texts.reduce((sum, t) => sum + t.count, 0)
    this.words = new Uint32Array(total)
    const size = tableSize(total)
    this.slots = new Uint32Array(size)
    this.slotHash = new Uint32Array(size)
    this.mask = size - 1
    let weight = 1
    for (let i = 1; i < length; i++) weight = Math.imul(weight, BASE)
    this.oldest = weight
    let from = 0
    for (const t of texts) {
      this.words.set(t.hash.subarray(0, t.count), from)
      const offset = from
      this.windows(t, (h, i) => {
        const slot = this.slotOf(h, t.hash, i)
        if (this.slots[slot] !== 0) return
        this.slots[slot] = offset + i + 1
        this.slotHash[slot] = h
        this.size++
      })
      from += t.count
    }
  }

  /** Calls `visit(hash, first word)` for every window of `length` words. */
  private windows(t: Words, visit: (h: number, first: number) => void): void {
    const { length, oldest } = this
    let h = 0
    for (let i = 0; i < t.count; i++) {
      if (i >= length) h = (h - Math.imul(t.hash[i - length]!, oldest)) | 0
      h = (Math.imul(h, BASE) + t.hash[i]!) | 0
      if (i >= length - 1) visit(h >>> 0, i - length + 1)
    }
  }

  /** The slot holding the run that starts at word `i` of `hash`, or the free slot where it belongs. */
  private slotOf(h: number, hash: Uint32Array, i: number): number {
    for (let slot = spread(h) & this.mask; ; slot = (slot + 1) & this.mask) {
      const held = this.slots[slot]!
      if (held === 0) return slot
      if (this.slotHash[slot] !== h) continue
      let k = 0
      while (k < this.length && this.words[held - 1 + k] === hash[i + k]) k++
      if (k === this.length) return slot
    }
  }

  /** Calls `visit(run, first word)` for every window of `t` that is one of the indexed runs; `run` names it. */
  matches(t: Words, visit: (run: number, first: number) => void): void {
    this.windows(t, (h, i) => {
      const slot = this.slotOf(h, t.hash, i)
      if (this.slots[slot] !== 0) visit(slot, i)
    })
  }
}
