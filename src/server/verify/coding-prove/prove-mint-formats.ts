/**
 * Strict-field shapes for host-minted canary secrets (`kovo.mint('victimCanary' | 'mutationCanary', { format })`,
 * `layer: verify`).
 *
 * Every shape is cut from one host-drawn lowercase-hex secret (`canarySecretBytesOf`: `randomBytes(17)` behind every
 * `mutationCanary` and every slug / email / URL secret, `randomBytes(16)` behind a `uuid` layout and the default victim
 * seed), so the script never chooses the value and strict slug / email / UUID / URL validators accept it verbatim:
 *   - `slug`  — the hex secret itself;
 *   - `email` — the hex secret as the local part of a reserved `.invalid` (RFC 6761, never deliverable) domain;
 *   - `uuid`  — the secret laid out as an RFC 9562 v4 UUID (the version + variant nibbles fix 6 bits: 122 random);
 *   - `httpsUrl` / `url` — `https://<hex>.kovo-mint.invalid/cb` (a reserved, never-resolvable host).
 * Formatted mints are self-substituting (handle === plaintext), so the value the script sends is byte-identical to the
 * value a readback echoes (exact leaf equality holds). They carry no kernel seed prefix, so tenancy settlement binds a
 * formatted victimCanary only as an explicit `victim_baseline_id` host mint (`formattedVictimBinding`), never as a
 * `victim_seed` entry.
 */
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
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

/** Reserved, never-deliverable / never-resolvable domain for email- and URL-shaped mints. */
const MINT_DOMAIN = 'kovo-mint.invalid'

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
  if (kind === 'mutationCanary' && format === 'uuid')
    throw new ProveSandboxApiMisuseError(
      'kovo.mint: mutationCanary refuses { format: "uuid" } (a v4 UUID carries 122 random bits, below the ' +
        '128-bit mutation canary bar)',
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

/** Random bytes behind a `uuid` layout (its 32 hex digits) and the default `kovo_tc_` victim seed. */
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

/** The canonical strict-field format of a host draw (`url` is an SDK alias of `httpsUrl`, the same wire shape). */
export type HostCanaryFormat = Exclude<ProveCanaryFormat, 'url'>

/** A 32- or 34-char lowercase-hex body: the `randomBytes(16 | 17).toString('hex')` draw behind every canary mint. */
const isMintHexBody = (body: string): boolean =>
  (body.length === CANARY_SECRET_BYTES * 2 || body.length === DELTA_MINT_SECRET_BYTES * 2) &&
  [...body].every(c => HEX_ALPHABET.includes(c))

/** Exactly the {@link shapeCanaryFormat} `uuid` layout: 8-4-4-4-12 lowercase hex, version `4`, variant `8`-`b`. */
function isMintUuid(value: string): boolean {
  const groups = value.split('-')
  const widths = [8, 4, 4, 4, 12]
  if (groups.length !== widths.length) return false
  if (
    !groups.every((g, i) => g.length === widths[i] && [...g].every(c => HEX_ALPHABET.includes(c)))
  )
    return false
  return groups[2]![0] === '4' && '89ab'.includes(groups[3]![0]!)
}

/** The `kovo_tc_` / `kovo_exp_` seed prefixes (`mintUniqueSecret`, the sealed tenancy seed). */
const SEED_PREFIXES = ['kovo_tc_', 'kovo_exp_'] as const

/**
 * The strict-field format whose {@link shapeCanaryFormat} layout `value` is, else `null` (the inverse grammar: a 32- or
 * 34-char lowercase-hex body, the reserved `kovo-mint.invalid` domain for email / URL, the RFC 9562 v4 layout for
 * `uuid`). Grammar only: a slug / UUID layout says nothing about WHO drew the value (a target can issue one too).
 */
export function formattedCanaryFormatOf(value: string): HostCanaryFormat | null {
  if (isMintHexBody(value)) return 'slug'
  if (isMintUuid(value)) return 'uuid'
  const emailTail = `@${MINT_DOMAIN}`
  if (value.endsWith(emailTail) && isMintHexBody(value.slice(0, -emailTail.length))) return 'email'
  const urlHead = 'https://'
  const urlTail = `.${MINT_DOMAIN}/cb`
  if (
    value.startsWith(urlHead) &&
    value.endsWith(urlTail) &&
    isMintHexBody(value.slice(urlHead.length, -urlTail.length))
  )
    return 'httpsUrl'
  return null
}

/** Is `value` a host-drawn `kovo_tc_` / `kovo_exp_` seed (`mintUniqueSecret` / sealed tenancy seed grammar)? */
export const isPrefixedSeedCanary = (value: string): boolean =>
  SEED_PREFIXES.some(p => value.startsWith(p) && isMintHexBody(value.slice(p.length)))
