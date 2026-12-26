/**
 * Equal-length secret masking of an uncompressed binary body: every exact secret (encoded variants included) and every
 * credential-shaped run is overwritten with `*` in place, so offsets, lengths and all other bytes stay the wire's own.
 * Matching runs over the latin1 view, where one character is one byte. Overwriting only removes target bytes: it can
 * never produce a host-minted value.
 */
import { maskSecretSpans, type NamedSecret } from '../../redact.ts'

export interface BinaryMaskContext {
  readonly secrets: readonly NamedSecret[]
  /** Host-minted canaries: evidence, kept verbatim even as a credential-named field's value. */
  readonly canaries: readonly string[]
  /** The body was cut at the response ceiling: a secret straddling the cut is masked from its first byte. */
  readonly clipped: boolean
}

export interface MaskedBytes {
  readonly bytes: Buffer
  readonly maskedSpanCount: number
}

/** A canary this short can occur by chance, so it is no evidence and shields nothing. */
// kovo-cap: physical:CANARY_SHIELD_MIN_CHARS — the same floor as the capsule redactor's `isShieldableMint`.
const CANARY_SHIELD_MIN_CHARS = 8

const latin1Of = (value: string): string => Buffer.from(value, 'utf8').toString('latin1')

/** `null`: the masker cannot vouch for the result (secret overflow, over the redactor's input ceiling). */
export function maskBinarySecrets(bytes: Buffer, ctx: BinaryMaskContext): MaskedBytes | null {
  const text = bytes.toString('latin1')
  // A non-ASCII secret is on the wire as its UTF-8 octets, which the latin1 view reads one by one.
  const secrets = ctx.secrets.flatMap(s => {
    const octets = latin1Of(s.value)
    return octets === s.value ? [s] : [s, { ...s, value: octets }]
  })
  const masked = maskSecretSpans(text, secrets, ctx.clipped)
  if (masked === null) return null
  const out = Buffer.from(masked.text, 'latin1')
  const exact = Buffer.from(masked.exactText, 'latin1')
  for (const canary of new Set(ctx.canaries)) {
    const needle = Buffer.from(canary, 'utf8')
    if (needle.length < CANARY_SHIELD_MIN_CHARS) continue
    for (let at = bytes.indexOf(needle); at !== -1; at = bytes.indexOf(needle, at + 1)) {
      // An exact secret overlapping the canary wins: only a heuristic hit is undone.
      if (exact.compare(needle, 0, needle.length, at, at + needle.length) === 0)
        needle.copy(out, at)
    }
  }
  let maskedSpanCount = 0
  for (let i = 0; i < out.length; i += 1)
    if (out[i] !== bytes[i] && (i === 0 || out[i - 1] === bytes[i - 1])) maskedSpanCount += 1
  return { bytes: out, maskedSpanCount }
}
