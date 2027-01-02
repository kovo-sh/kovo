/** The one grammar that tells a chain of plain words from random letters. Pure leaf: shape and entropy, never a wordlist. */
import { shannonEntropyBitsPerChar } from './entropy.ts'

/** An identifier segment shorter than this is a word, never an opaque random run. */
const MIN_OPAQUE_SEGMENT_LENGTH = 16
/** Bits/char a single-case letter run must reach to read as random rather than a word. */
const MIN_OPAQUE_SEGMENT_ENTROPY_BITS = 3.5
/** A letter run this long drawn only from the hex alphabet is a digest fragment that happens to hold no digits. */
const MIN_HEX_LETTER_RUN_LENGTH = 8

const isLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const isHexLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')

/** One identifier segment that reads as random material rather than a word. */
function isOpaqueSegment(segment: string): boolean {
  if (segment.length >= MIN_HEX_LETTER_RUN_LENGTH && [...segment].every(isHexLetter)) return true
  return (
    segment.length >= MIN_OPAQUE_SEGMENT_LENGTH &&
    shannonEntropyBitsPerChar(segment) >= MIN_OPAQUE_SEGMENT_ENTROPY_BITS
  )
}

/**
 * Letter-only words of one case joined by `.`, `_` or `-` (`in_progress`, `response.output_text.delta`): a protocol /
 * schema name or a slug, unless one of its segments is itself random material: a long high-entropy letter run (a random
 * lowercase session id, optionally prefixed) or a digit-free hex digest fragment. Whole-chain entropy is not used:
 * separators and word variety inflate it (`response.output_text.delta` reads 3.56 bits/char).
 */
export function isWordIdentifierChain(value: string): boolean {
  if (value !== value.toLowerCase() && value !== value.toUpperCase()) return false
  const segments = value.replaceAll('_', '-').replaceAll('.', '-').split('-')
  return segments.every(s => s !== '' && [...s].every(isLetter) && !isOpaqueSegment(s))
}
