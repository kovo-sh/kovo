/**
 * Unicode response tokens, bounded token-sequence alignment and repeat-read drift slots (core layer; C51 W0).
 *
 * The one tokenizer and diff primitive behind discovery similarity (`response-similarity.ts`), the control-vs-variant
 * summary (`response-diff.ts`) and the R3-05 kernel comparisons (`kernel/support/structural-diff.ts`,
 * `kernel/oracles/query-differential.ts`); the kernel call-graph walk pulls it into `scripts/kernel-manifest.json`.
 *
 * - Tokens: NFC + default (locale-free) lower-casing. Unspaced scripts (Han / Hiragana / Katakana / Thai / Lao / Khmer
 *   / Myanmar, by `Script_Extensions`) emit overlapping character bigrams (a lone character emits itself); every other
 *   Letter / Number run (combining marks attached) is one token. No `Intl.Segmenter`: output never depends on ICU
 *   data or locale.
 * - Alignment: LCS over the unaligned middle after trimming the common prefix / suffix, bounded per side by the
 *   registered `RESPONSE_DIFF_MAX_TOKENS` ceiling; order is preserved, so swapped tokens are a real difference.
 * - Drift: dynamic values are never recognised by shape, length or key name. Two reads of the same request mark the
 *   hunks where they differ as slots; a later difference is explained only when it lies inside a slot and is no wider
 *   than the drift that slot showed.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
/**
 * DoS ceiling on the unaligned middle of a token-sequence diff: after the common prefix / suffix is trimmed, each
 * side's remaining tokens must fit under it before the quadratic LCS alignment runs (bounds work on large HTML shells).
 * Registered via the `run-safety-budgets.ts` facade; defined here because kernel files may value-import only kernel
 * members. Never silent: over it, similarity falls back to an order-aware shingle multiset with `truncated: true`, and
 * drift-masked comparisons fail closed (`over_ceiling`).
 */
export const RESPONSE_DIFF_MAX_TOKENS = 1_500

const UNSPACED_CHAR_RE =
  /^[\p{scx=Han}\p{scx=Hiragana}\p{scx=Katakana}\p{scx=Thai}\p{scx=Lao}\p{scx=Khmer}\p{scx=Myanmar}]$/u
const WORD_CHAR_RE = /^[\p{L}\p{N}]$/u
const MARK_CHAR_RE = /^\p{M}$/u

type RunKind = 'none' | 'spaced' | 'unspaced'

/** Class of the code point at `s[i, i + width)`: a run kind, or `mark` (a combining mark extends the current unit). */
function classify(s: string, i: number, cp: number, width: number): RunKind | 'mark' {
  if (cp < 0x80) {
    const alnum = (cp >= 48 && cp <= 57) || (cp >= 97 && cp <= 122) || (cp >= 65 && cp <= 90)
    return alnum ? 'spaced' : 'none'
  }
  const ch = s.slice(i, i + width)
  if (MARK_CHAR_RE.test(ch)) return 'mark'
  if (!WORD_CHAR_RE.test(ch)) return 'none'
  return UNSPACED_CHAR_RE.test(ch) ? 'unspaced' : 'spaced'
}

/** Order-preserving Unicode tokens of `text` (see module doc). */
export function unicodeTokens(text: string): string[] {
  const s = text.toLowerCase().normalize('NFC')
  const out: string[] = []
  let kind: RunKind = 'none'
  let start = 0
  let units: string[] = []
  const flush = (end: number): void => {
    if (kind === 'spaced') out.push(s.slice(start, end))
    else if (kind === 'unspaced') {
      if (units.length === 1) out.push(units[0]!)
      for (let u = 0; u + 1 < units.length; u += 1) out.push(units[u]! + units[u + 1]!)
      units = []
    }
  }
  for (let i = 0; i < s.length;) {
    const cp = s.codePointAt(i)!
    const width = cp > 0xffff ? 2 : 1
    const cls = classify(s, i, cp, width)
    if (cls === 'mark') {
      if (kind === 'unspaced') units[units.length - 1] += s.slice(i, i + width)
      else if (kind === 'none') {
        kind = 'spaced'
        start = i
      }
    } else {
      if (cls !== kind) {
        flush(i)
        kind = cls
        start = i
      }
      if (cls === 'unspaced') units.push(s.slice(i, i + width))
    }
    i += width
  }
  flush(s.length)
  return out
}

/** One maximal non-matching stretch: `left[leftStart, leftEnd)` aligns against `right[rightStart, rightEnd)`. */
export interface TokenHunk {
  readonly leftStart: number
  readonly leftEnd: number
  readonly rightStart: number
  readonly rightEnd: number
}

export type TokenAlignment =
  | { readonly kind: 'aligned'; readonly common: number; readonly hunks: readonly TokenHunk[] }
  /** The unaligned middle of a side exceeds `RESPONSE_DIFF_MAX_TOKENS`; no alignment was computed. */
  | { readonly kind: 'over_ceiling'; readonly middleLeft: number; readonly middleRight: number }

/** Bounded LCS alignment of two token sequences (deterministic tie-break: prefer advancing `left`). */
export function alignTokenSequences(
  left: readonly string[],
  right: readonly string[],
): TokenAlignment {
  let pre = 0
  while (pre < left.length && pre < right.length && left[pre] === right[pre]) pre += 1
  let suf = 0
  while (
    suf < left.length - pre &&
    suf < right.length - pre &&
    left[left.length - 1 - suf] === right[right.length - 1 - suf]
  )
    suf += 1
  const m = left.length - pre - suf
  const n = right.length - pre - suf
  if (m > RESPONSE_DIFF_MAX_TOKENS || n > RESPONSE_DIFF_MAX_TOKENS) {
    return { kind: 'over_ceiling', middleLeft: m, middleRight: n }
  }
  // lcs[i * (n + 1) + j] = LCS length of left[pre + i ..] and right[pre + j ..] within the middle.
  const width = n + 1
  const lcs = new Uint16Array((m + 1) * width)
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      lcs[i * width + j] =
        left[pre + i] === right[pre + j]
          ? lcs[(i + 1) * width + j + 1]! + 1
          : Math.max(lcs[(i + 1) * width + j]!, lcs[i * width + j + 1]!)
    }
  }
  const hunks: TokenHunk[] = []
  let i = 0
  let j = 0
  let hunkI = 0
  let hunkJ = 0
  const closeHunk = (): void => {
    if (i > hunkI || j > hunkJ) {
      hunks.push({
        leftStart: pre + hunkI,
        leftEnd: pre + i,
        rightStart: pre + hunkJ,
        rightEnd: pre + j,
      })
    }
  }
  while (i < m || j < n) {
    if (i < m && j < n && left[pre + i] === right[pre + j]) {
      closeHunk()
      i += 1
      j += 1
      hunkI = i
      hunkJ = j
    } else if (j >= n || (i < m && lcs[(i + 1) * width + j]! >= lcs[i * width + j + 1]!)) i += 1
    else j += 1
  }
  closeHunk()
  return { kind: 'aligned', common: pre + suf + lcs[0]!, hunks }
}

/** Order-aware multiset fallback: unigrams plus adjacent-pair shingles (linear; swapped order still differs). */
function shingleCounts(tokens: readonly string[]): Map<string, number> {
  const counts = new Map<string, number>()
  const bump = (key: string): void => {
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  for (let i = 0; i < tokens.length; i += 1) {
    bump(`1\u0000${tokens[i]}`)
    if (i + 1 < tokens.length) bump(`2\u0000${tokens[i]}\u0000${tokens[i + 1]}`)
  }
  return counts
}

export interface TokenSimilarity {
  /** Dice coefficient in [0, 1]; 1 only for identical sequences. */
  readonly similarity: number
  /** The alignment exceeded `RESPONSE_DIFF_MAX_TOKENS`; `similarity` is the shingle-multiset fallback. */
  readonly truncated: boolean
}

/** Order-preserving similarity of two token sequences (two empty sequences are identical: 1). */
export function tokenSequenceSimilarity(
  left: readonly string[],
  right: readonly string[],
): TokenSimilarity {
  if (left.length === 0 && right.length === 0) return { similarity: 1, truncated: false }
  const aligned = alignTokenSequences(left, right)
  if (aligned.kind === 'aligned') {
    const dice = (2 * aligned.common) / (left.length + right.length)
    return { similarity: Number(dice.toFixed(4)), truncated: false }
  }
  const a = shingleCounts(left)
  const b = shingleCounts(right)
  let shared = 0
  let total = 0
  for (const [key, count] of a) {
    shared += Math.min(count, b.get(key) ?? 0)
    total += count
  }
  for (const count of b.values()) total += count
  return { similarity: Number(((2 * shared) / total).toFixed(4)), truncated: true }
}

/** A stretch `[start, end)` of one read that differed in a repeat read; `width` = widest side of that drift hunk. */
export interface DriftSlot {
  readonly start: number
  readonly end: number
  readonly width: number
}

/** One read's tokens plus the slots repeat reads showed to be dynamic. */
export interface DriftRead {
  readonly tokens: readonly string[]
  readonly slots: readonly DriftSlot[]
}

export type DriftDerivation =
  | { readonly kind: 'derived'; readonly reference: DriftRead }
  | { readonly kind: 'over_ceiling' }

/**
 * Drift slots of `reads[0]` (the reference) from its alignment against every later repeat of the same request. A
 * single read yields no slots, so a lone read can never explain a difference away.
 */
export function deriveRepeatDrift(reads: readonly (readonly string[])[]): DriftDerivation {
  const reference = reads[0] ?? []
  const slots: DriftSlot[] = []
  for (const repeat of reads.slice(1)) {
    const aligned = alignTokenSequences(reference, repeat)
    if (aligned.kind === 'over_ceiling') return { kind: 'over_ceiling' }
    for (const h of aligned.hunks) {
      const width = Math.max(h.leftEnd - h.leftStart, h.rightEnd - h.rightStart)
      slots.push({ start: h.leftStart, end: h.leftEnd, width })
    }
  }
  return { kind: 'derived', reference: { tokens: reference, slots } }
}

function slotExplains(
  slots: readonly DriftSlot[],
  start: number,
  end: number,
  otherWidth: number,
): boolean {
  return slots.some(
    s => s.start <= start && end <= s.end && Math.max(end - start, otherWidth) <= s.width,
  )
}

export type DriftDelta =
  | {
      readonly kind: 'compared'
      /** Hunks neither side's drift slots explain (empty = equal modulo drift). */
      readonly unexplained: readonly TokenHunk[]
      /**
       * Unexplained hunks that neither overlap nor touch a drift slot on their side. A slot is only a lower bound on
       * the drifting region (repeats can agree on part of a dynamic value), so a hunk contiguous with a slot is
       * ambiguous: it is never equality, and never evidence of a delta either.
       */
      readonly evidence: readonly TokenHunk[]
    }
  | { readonly kind: 'over_ceiling' }

const touchesSlot = (slots: readonly DriftSlot[], start: number, end: number): boolean =>
  slots.some(s => s.start <= end && start <= s.end)

/**
 * Differences between two drift-annotated reads that drift does not explain. A hunk is explained when it lies inside
 * a slot of either side and neither of its sides is wider than that slot's observed drift.
 */
export function unexplainedDrift(left: DriftRead, right: DriftRead): DriftDelta {
  const aligned = alignTokenSequences(left.tokens, right.tokens)
  if (aligned.kind === 'over_ceiling') return { kind: 'over_ceiling' }
  const unexplained = aligned.hunks.filter(h => {
    const leftWidth = h.leftEnd - h.leftStart
    const rightWidth = h.rightEnd - h.rightStart
    return (
      !slotExplains(left.slots, h.leftStart, h.leftEnd, rightWidth) &&
      !slotExplains(right.slots, h.rightStart, h.rightEnd, leftWidth)
    )
  })
  const evidence = unexplained.filter(
    h =>
      !touchesSlot(left.slots, h.leftStart, h.leftEnd) &&
      !touchesSlot(right.slots, h.rightStart, h.rightEnd),
  )
  return { kind: 'compared', unexplained, evidence }
}

/** Tokens on both sides of `hunks` (left side first), in order. */
export function hunkTokens(
  left: readonly string[],
  right: readonly string[],
  hunks: readonly TokenHunk[],
): string[] {
  const out: string[] = []
  for (const h of hunks) {
    out.push(...left.slice(h.leftStart, h.leftEnd), ...right.slice(h.rightStart, h.rightEnd))
  }
  return out
}
