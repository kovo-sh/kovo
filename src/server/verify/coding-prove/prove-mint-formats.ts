/**
 * Strict-field shapes for host-minted canary secrets (`kovo.mint('victimCanary' | 'mutationCanary', { format })`,
 * `layer: verify`).
 *
 * Every shape is cut from one host-drawn lowercase-hex secret (`canarySecretBytesOf`: `randomBytes(17)` behind every
 * `mutationCanary` and every slug / email / URL secret, `randomBytes(16)` behind a `uuid` layout and the default owner
 * seed), so the script never chooses the value and strict slug / email / UUID / URL validators accept it verbatim:
 *   - `slug`  — the hex secret itself;
 *   - `email` — the hex secret as the local part of a reserved `.invalid` (RFC 6761, never deliverable) domain;
 *   - `uuid`  — the secret laid out as an RFC 9562 v4 UUID (the version + variant nibbles fix 6 bits: 122 random);
 *   - `httpsUrl` / `url` — `https://<hex>.kovo-mint.invalid/cb` (a reserved, never-resolvable host).
 * Formatted mints are self-substituting (handle === plaintext), so the value the script sends is byte-identical to the
 * value a readback echoes (exact leaf equality holds). They carry no kernel seed prefix: a formatted mint's ledger
 * record carries its host draw ({@link formattedDrawOf}) instead, so a 128-bit slug / email / httpsUrl victimCanary
 * settles as a `victim_seed` in every mode ({@link isSeedVictimMint}); a v4 uuid stays a read-mode baseline id.
 */
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import {
  admitsSeedCanary,
  formattedCanaryFormatOf,
  formattedDrawRandomBits,
  formattedMintTokenOf,
  isPrefixedSeedCanary,
  MINT_DOMAIN,
  type HostCanaryDraw,
} from '../../kernel/support/formatted-canary-custody.ts'
import {
  FORMATTED_CANARY_ENTROPY_BAR_BITS,
  UUID_V4_VICTIM_SEED_RANDOM_BITS,
} from '../../run-safety-budgets.ts'
import type { SdkMintKind } from './oracle-spec-registry.ts'
import { kovoMintUsage, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export type ProveCanaryFormat = 'slug' | 'email' | 'uuid' | 'httpsUrl' | 'url'

const CANARY_FORMATS: Readonly<Record<ProveCanaryFormat, 1>> = {
  slug: 1,
  email: 1,
  uuid: 1,
  httpsUrl: 1,
  url: 1,
}
/** Canary kinds whose mint takes `{ format }` (registry mint kinds only). */
type FormattedCanaryKind = Extract<SdkMintKind, 'victimCanary' | 'mutationCanary'>
const FORMATTED_CANARY_KINDS: Readonly<Record<FormattedCanaryKind, true>> = {
  victimCanary: true,
  mutationCanary: true,
}

const isCanaryFormat = (format: unknown): format is ProveCanaryFormat =>
  typeof format === 'string' && Object.hasOwn(CANARY_FORMATS, format)

/**
 * The requested strict-field format of a canary mint (`undefined` = the default `kovo_tc_` seed). Only
 * `victimCanary` / `mutationCanary` take a non-default format; anything else fails fast as API misuse.
 */
export function canaryMintFormatOf(
  kind: string,
  format: unknown,
  kinds: Iterable<string>,
): ProveCanaryFormat | undefined {
  if (format === undefined || format === 'default') return undefined
  // A UUID layout fixes 6 of its 128 bits (122 random): below the 128-bit bar every `attacker_mutation` must clear.
  if (
    kind === 'mutationCanary' &&
    isCanaryFormat(format) &&
    formattedDrawRandomBits(format === 'url' ? 'httpsUrl' : format) <
      FORMATTED_CANARY_ENTROPY_BAR_BITS
  )
    throw new ProveSandboxApiMisuseError(
      `kovo.mint: mutationCanary refuses { format: "${format}" } (a v4 UUID carries ${UUID_V4_VICTIM_SEED_RANDOM_BITS} ` +
        `random bits, below the ${FORMATTED_CANARY_ENTROPY_BAR_BITS}-bit mutation canary bar)`,
      'send a slug / email / httpsUrl mutationCanary, or the default seed: kovo.mint("mutationCanary", { format: "slug" })',
    )
  if (Object.hasOwn(FORMATTED_CANARY_KINDS, kind) && isCanaryFormat(format)) return format
  const formats = ['default', ...Object.keys(CANARY_FORMATS)]
    .map(f => JSON.stringify(f))
    .join(' | ')
  throw new ProveSandboxApiMisuseError(
    `kovo.mint: only victimCanary / mutationCanary accept { format: ${formats} } ` +
      `(got kind "${kind}", format ${JSON.stringify(format)})`,
    kovoMintUsage(kinds),
  )
}

/** Random bytes behind a `uuid` layout (its 32 hex digits) and the default `kovo_tc_` owner seed. */
const CANARY_SECRET_BYTES = 16
/**
 * Random bytes behind every `mutationCanary` and every slug / email / URL secret: 34 lowercase-hex chars,
 * `floor(log2(16^34 - 1)) = 135` bits, past the 128-bit bar (`delta-witness.ts`) that a 32-hex draw
 * (`floor(log2(16^32 - 1)) = 127`) misses.
 */
const DELTA_MINT_SECRET_BYTES = 17
/** The alphabet every `slug` mint code point is drawn from, uniformly (`randomBytes(n).toString('hex')`). */
const HEX_ALPHABET = '0123456789abcdef'

/**
 * Random bytes the host draws for one canary secret of `kind` laid out in `format` (`undefined` = `kovo_tc_` seed):
 * 128-bit-clearing for every `mutationCanary` and every slug / email / URL secret; a `uuid` layout takes exactly its
 * 32 hex digits (refused for `mutationCanary` by {@link canaryMintFormatOf}).
 */
export function canarySecretBytesOf(
  kind: FormattedCanaryKind,
  format: ProveCanaryFormat | undefined,
): number {
  if (format === 'uuid') return CANARY_SECRET_BYTES
  return kind === 'mutationCanary' || format !== undefined
    ? DELTA_MINT_SECRET_BYTES
    : CANARY_SECRET_BYTES
}

/**
 * The typed-state-delta ledger entry of one canary mint, or `null` (fail closed) unless every wire code point was
 * drawn uniformly from the declared alphabet: only a `slug` `mutationCanary` whose plaintext is exactly the bare
 * `DELTA_MINT_SECRET_BYTES` hex draw qualifies. The `kovo_tc_` seed prefix and the email / URL / UUID punctuation (and
 * UUID's fixed version / variant nibbles) are not uniform draws, so crediting them would overstate entropy.
 */
export function canaryDeltaMintOf(
  kind: FormattedCanaryKind,
  format: ProveCanaryFormat | undefined,
  handle: string,
  plaintext: string,
): HostDeltaMint | null {
  if (kind !== 'mutationCanary' || format !== 'slug') return null
  const points = [...plaintext]
  if (points.length !== DELTA_MINT_SECRET_BYTES * 2) return null
  if (!points.every(c => HEX_ALPHABET.includes(c))) return null
  return {
    kind: 'string',
    mintId: handle,
    alphabet: HEX_ALPHABET,
    length: points.length,
    value: plaintext,
  }
}

/**
 * The uniform hex draw one host canary mint lays out, as a string delta mint whose `value` is the draw ALONE: the
 * `kovo_tc_` prefix and the email / URL punctuation are host constants, so they stay out of the credited value instead of
 * being overstated as entropy. A wire that carries the mint carries the draw verbatim. `null` for a `uuid` layout (its
 * dashes and fixed nibbles interrupt the draw).
 */
export function canaryHexDrawOf(
  c: CanaryMintDrawFields & { readonly handle: string },
): Extract<HostDeltaMint, { readonly kind: 'string' }> | null {
  const token = formattedMintTokenOf(c.plaintext)
  if (token?.format === 'uuid') return null
  const value = isPrefixedSeedCanary(c.plaintext)
    ? c.plaintext.slice(c.plaintext.lastIndexOf('_') + 1)
    : token?.hexBody
  if (value === undefined) return null
  return {
    kind: 'string',
    mintId: c.handle,
    alphabet: HEX_ALPHABET,
    length: value.length,
    value,
  }
}

/** Lay a (>= 32-char) lowercase-hex secret out in the requested strict-field format. */
export function shapeCanaryFormat(format: ProveCanaryFormat, hex: string): string {
  switch (format) {
    case 'slug':
      return hex
    case 'email':
      return `${hex}@${MINT_DOMAIN}`
    case 'httpsUrl':
    case 'url':
      return `https://${hex}.${MINT_DOMAIN}/cb`
    case 'uuid': {
      const variant = ((parseInt(hex[16]!, 16) & 0x3) | 0x8).toString(16)
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
    }
    default: {
      const unreachable: never = format
      throw new Error(`unhandled canary format ${String(unreachable)}`)
    }
  }
}

/** The mint fields a ledger draw reads (`ProveCanaryMint`; structural, so this module imports no choreography type). */
interface CanaryMintDrawFields {
  readonly kind: string
  readonly plaintext: string
  readonly format?: ProveCanaryFormat
}

/** CFVC: the host draw a formatted mint's ledger record attests (its exact layout); a default seed carries none. */
export function formattedDrawOf(c: CanaryMintDrawFields): HostCanaryDraw | null {
  const format = c.format ? formattedCanaryFormatOf(c.plaintext) : null
  return format ? { kind: 'formatted_mint', format } : null
}

/**
 * An owner mint that settles as a `victim_seed` in every mode: a default `kovo_tc_` seed (the kernel judges its entropy
 * verbatim), or a formatted mint whose host draw clears the kernel's own `victim_seed` bar (`admitsSeedCanary`: a
 * 128-bit `slug` / `email` / `httpsUrl`, or a v4 `uuid`'s 122 random bits; only a `mutationCanary` needs 128).
 */
export function isSeedVictimMint(c: CanaryMintDrawFields): boolean {
  if (c.kind !== 'victimCanary') return false
  if (c.format === undefined) return true
  const draw = formattedDrawOf(c)
  return (
    draw !== null &&
    admitsSeedCanary(c.plaintext, { canary: c.plaintext, purpose: 'victim_seed', draw })
  )
}
