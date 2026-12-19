/**
 * Shared structural + entropy gate for target-derived secret material (council c83 Change 2): heuristic-derived
 * exact-scrub needles (`vault-secret-needles.ts`) and derived capability scrub / auto-bind values (`derived.ts`).
 *
 * The gate judges value shape only, never an English wordlist: a protocol event name, JSON field name, media type,
 * status enum, or static route is rejected because of its grammar, so a vocabulary the list never saw is rejected
 * the same way. Operator-supplied primary credentials never pass through here (`isAcceptablePrimarySecretNeedle`
 * keeps its minimal floor so weak test passwords are always scrubbed).
 *
 * Two tiers share the grammar: auto-bind / strict cookie needles use `isOpaqueDerivedTokenValue`, while exact-scrub of
 * custodied material additionally keeps long word chains (`isFailClosedScrubWordChain`) so scrubbing fails closed.
 */
import { shannonEntropyBitsPerChar } from '../../core/text/entropy.ts'
import { isStaticRouteLiteral } from '../../core/url/static-route-literal.ts'
import { isJwtShaped } from '../auth/session-liveness.ts'

/** Why a derived value was rejected: each arm names the structural grammar it matched. */
type DerivedNeedleRejection =
  | 'single_char_repeat'
  | 'static_route_literal'
  | 'media_type'
  | 'identifier_chain'

export type DerivedNeedleShape =
  | { readonly kind: 'opaque'; readonly basis: 'jwt' | 'shape_and_entropy' }
  | { readonly kind: 'structural'; readonly rejection: DerivedNeedleRejection }

/**
 * A single-case word chain shorter than this is a preference / enum flag (`input_text`, `concise`); at or above it the
 * value may be a lowercase app-minted token or passphrase, so custody scrubbing keeps it (fail closed).
 */
const MIN_FAIL_CLOSED_WORD_CHAIN_LENGTH = 12
/** Character variety a long word chain needs before it is treated as possible secret material. */
const MIN_FAIL_CLOSED_WORD_CHAIN_DISTINCT_CHARS = 4
const MIN_FAIL_CLOSED_WORD_CHAIN_ENTROPY_BITS = 1.8

/** An identifier segment shorter than this is a word, never an opaque random run. */
const MIN_OPAQUE_SEGMENT_LENGTH = 16
/** Bits/char a single-case letter run must reach to read as random rather than a word. */
const MIN_OPAQUE_SEGMENT_ENTROPY_BITS = 3.5

/** RFC 9110 `type/subtype` media type (`application/json`, `text/event-stream`). */
const MEDIA_TYPE_RE = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/
/** Letter-only words joined by `.`, `_`, or `-` (`in_progress`, `response.output_text.delta`). */
const IDENTIFIER_CHAIN_RE = /^[a-z]+(?:[._-][a-z]+)*$/i
const SINGLE_CHAR_REPEAT_RE = /^(.)\1+$/
/** A letter run drawn only from the hex alphabet: a digest fragment that happens to hold no digits. */
const HEX_LETTER_RUN_RE = /^[a-f]{8,}$/i

/** One identifier segment that reads as random material rather than a word. */
function isOpaqueSegment(segment: string): boolean {
  if (HEX_LETTER_RUN_RE.test(segment)) return true
  return (
    segment.length >= MIN_OPAQUE_SEGMENT_LENGTH &&
    shannonEntropyBitsPerChar(segment) >= MIN_OPAQUE_SEGMENT_ENTROPY_BITS
  )
}

/**
 * A single-case identifier chain is a protocol / schema name unless one of its segments is itself random material:
 * a long high-entropy letter run (a random lowercase session id, optionally prefixed) or a digit-free hex digest
 * fragment. Whole-chain entropy is not used: separators and word variety inflate it (`response.output_text.delta`
 * reads 3.56 bits/char).
 */
function isWordIdentifierChain(value: string): boolean {
  if (!IDENTIFIER_CHAIN_RE.test(value)) return false
  if (value !== value.toLowerCase() && value !== value.toUpperCase()) return false
  return !value.split(/[._-]/).some(isOpaqueSegment)
}

/** Structural classification of one trimmed derived value (JWTs are opaque unconditionally). */
export function classifyDerivedNeedleValue(value: string): DerivedNeedleShape {
  const trimmed = value.trim()
  if (isJwtShaped(trimmed)) return { kind: 'opaque', basis: 'jwt' }
  if (SINGLE_CHAR_REPEAT_RE.test(trimmed))
    return { kind: 'structural', rejection: 'single_char_repeat' }
  if (isStaticRouteLiteral(trimmed))
    return { kind: 'structural', rejection: 'static_route_literal' }
  if (MEDIA_TYPE_RE.test(trimmed)) return { kind: 'structural', rejection: 'media_type' }
  if (isWordIdentifierChain(trimmed)) return { kind: 'structural', rejection: 'identifier_chain' }
  return { kind: 'opaque', basis: 'shape_and_entropy' }
}

/** True when a target-derived value may be secret material (not a structural grammar token). */
export function isOpaqueDerivedTokenValue(value: string): boolean {
  return classifyDerivedNeedleValue(value).kind === 'opaque'
}

/**
 * Exact-scrub tier (fail closed): a long single-case word chain with real character variety is kept as a scrub needle
 * even though it is structural for auto-bind. Over-redacting a long enum (`dark_mode_enabled`) costs nothing, while
 * dropping a custodied lowercase token or passphrase from exact scrubbing is a custody breach.
 */
export function isFailClosedScrubWordChain(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_FAIL_CLOSED_WORD_CHAIN_LENGTH) return false
  const shape = classifyDerivedNeedleValue(trimmed)
  if (shape.kind !== 'structural' || shape.rejection !== 'identifier_chain') return false
  return (
    new Set(trimmed).size >= MIN_FAIL_CLOSED_WORD_CHAIN_DISTINCT_CHARS &&
    shannonEntropyBitsPerChar(trimmed) >= MIN_FAIL_CLOSED_WORD_CHAIN_ENTROPY_BITS
  )
}
