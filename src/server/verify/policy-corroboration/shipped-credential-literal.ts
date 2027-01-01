/**
 * Whether the value a probe was let in by is a string literal of the production source a reviewer cited. The reviewer says
 * what the code means; the host alone says that the bytes are there. Neutral: it imports no tier file.
 *
 * A capsule keeps most credentials as an equality-preserving seal (`kis-fingerprint.ts`), so each literal of the cited
 * lines is sealed the same way and the two seals are compared: equal seals are equal bytes.
 */
import { isNonProductionPath } from '../../core/fs/non-production-path.ts'
import { fingerprintOf, sealCredential } from '../replay/kis-fingerprint.ts'
import type { SpanVerification } from './span-attestor.ts'
import type { GatedCredential, SourceReviewFacts } from './verdict-facts-shared.ts'

/** The seals a capsule may show `value` as. Sealing a seal returns it, so a sealed and a plain value compare alike. */
export const credentialSpellingsOf = (value: string): readonly string[] => [
  ...new Set([sealCredential(value, fingerprintOf), fingerprintOf(value)]),
]

const isQuote = (c: string): boolean => c === '"' || c === "'" || c === '`'

/**
 * The quoted string literals of `line`, without their quotes. One with an escape in it does not stand in the source byte
 * for byte, so it is left out, and so is one the line does not close.
 */
function literalsOf(line: string): readonly string[] {
  const out: string[] = []
  let open: { readonly quote: string; readonly start: number } | null = null
  let hasEscape = false
  for (let at = 0; at < line.length; at++) {
    const c = line[at]!
    if (open === null) {
      if (isQuote(c)) {
        open = { quote: c, start: at + 1 }
        hasEscape = false
      }
    } else if (c === '\\') {
      hasEscape = true
      at++
    } else if (c === open.quote) {
      if (!hasEscape && at > open.start) out.push(line.slice(open.start, at))
      open = null
    }
  }
  return out
}

/** Why a conviction on a shipped credential does not stand (`null`: it does, or it rests on another basis). */
export function shippedCredentialGapOf(
  { restrictionBasis }: Pick<SourceReviewFacts, 'restrictionBasis'>,
  checks: readonly SpanVerification[],
  credential: GatedCredential,
): string | null {
  if (restrictionBasis !== 'shipped_source_credential') return null
  if (credential === 'none') return 'the wire shows no value that the operation checks'
  const production = checks.flatMap(c =>
    c.kind === 'verified' && !isNonProductionPath(c.span.path) ? [c.executableText] : [],
  )
  if (production.length === 0) return 'no cited span is production source'
  const presented = new Set(credential.spellings)
  const isShipped = production
    .flatMap(text => text.split('\n'))
    .flatMap(literalsOf)
    .some(literal => credentialSpellingsOf(literal).some(v => presented.has(v)))
  return isShipped ? null : 'the value the probe presented is no string literal of the cited lines'
}
