/**
 * c111 W1-A: the ONE entropy formula for a uniform host draw (pure k2 leaf, zero imports).
 *
 * A value drawn uniformly from `alphabetSize ** length` strings is guessed by a server that never saw it with
 * probability at most `1 / (alphabetSize ** length - 1)` once it rules out the values it did see. So the honest credit
 * is `floor(log2(alphabetSize ** length - 1))` bits, never the domain's own `log2`. That keeps an exact power of two
 * one bit short: 32 hex chars = `127` (below the 128-bit bar), a UUID v4's 122 random bits = `121`, 34 hex = `135`.
 *
 * Bounds are checked BEFORE the `**`. A non-integer, an alphabet with fewer than two code points, an empty draw, or a
 * draw longer than any sealed wire body can carry is `null` (no credit), so a forged length never makes a huge BigInt.
 */

/** Unicode scalar values: an alphabet of distinct code points never has more. */
const MAX_ALPHABET_CODE_POINTS = 0x110000
// kovo-cap: physical:WIRE_BODY_CHARS — a draw longer than the 1 MiB decoded-body ceiling can never be sealed whole.
const MAX_DRAW_CODE_POINTS = 1 << 20

/** `floor(log2(n))` for `n >= 1n`. */
function floorLog2(n: bigint): number {
  return n.toString(2).length - 1
}

/** Honest bits of one uniform draw of `length` code points from `alphabetSize` distinct code points, else `null`. */
export function uniformSpanBits(alphabetSize: number, length: number): number | null {
  if (!Number.isSafeInteger(alphabetSize) || !Number.isSafeInteger(length)) return null
  if (alphabetSize < 2 || alphabetSize > MAX_ALPHABET_CODE_POINTS) return null
  if (length < 1 || length > MAX_DRAW_CODE_POINTS) return null
  return floorLog2(BigInt(alphabetSize) ** BigInt(length) - 1n)
}
