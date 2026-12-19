/**
 * Formatted canary custody (`layer: kernel`, pure): the ONE source of the host canary mint grammar and draw custody.
 *
 * Every host canary secret is cut from one lowercase-hex CSPRNG draw (32 or 34 chars) and laid out as a `kovo_tc_` /
 * `kovo_exp_` prefixed seed or a strict-field formatted mint (`kovo.mint(..., { format })`):
 *   - `slug`     — the hex draw itself;
 *   - `email`    — `<hex>@kovo-mint.invalid` (RFC 6761 `.invalid`: never deliverable);
 *   - `uuid`     — the draw laid out as an RFC 9562 v4 UUID (version + variant nibbles fix 6 bits: 122 random);
 *   - `httpsUrl` — `https://<hex>.kovo-mint.invalid/cb` (never resolvable).
 * The host shaper (`verify/coding-prove/prove-mint-formats.ts`) and the KIS capsule codec read this grammar; the kernel
 * reads it directly. Grammar alone never says WHO drew a value: a slug / UUID layout is one a target issues natively,
 * so a `victim_baseline_id` record attests a host draw by grammar only in the reserved-domain `email` / `httpsUrl`
 * layouts, and in a slug / UUID layout only through the record's explicit host `draw` ({@link mintRecordDrawOf}).
 */

/** Reserved, never-deliverable / never-resolvable domain of every `email` / `httpsUrl` mint. */
export const MINT_DOMAIN = 'kovo-mint.invalid'
/** Anti-reflection sliding-window width (`hasReflectionInRequest`): every `MIN_SLIDING_WINDOW`-char needle substring. */
export const MIN_SLIDING_WINDOW = 12
/**
 * Shortest trimmed needle the anti-reflection scan reads (`hasReflectionInRequest`); a shorter one is no canary secret.
 * Kernel-local soundness constant (not a runtime cap).
 */
export const CANARY_REFLECTION_MIN_SECRET_CHARS = 4
/**
 * Kernel-local mirrors of the registered soundness bars (`run-safety-budgets.ts`, not runtime caps;
 * `tests/kernel-formatted-canary-custody.test.ts` pins them equal): every slug / email / httpsUrl secret and every
 * `attacker_mutation` clears 128 random bits; a v4 UUID carries 122.
 */
const FORMATTED_CANARY_ENTROPY_BAR_BITS = 128
const UUID_V4_VICTIM_SEED_RANDOM_BITS = 122

/** The canonical strict-field format of a host draw (the SDK `url` alias is `httpsUrl`, the same wire shape). */
export type HostCanaryFormat = 'slug' | 'email' | 'uuid' | 'httpsUrl'

/** How the host drew one canary secret: a prefixed kernel seed, or a self-substituting strict-field mint. */
export type HostCanaryDraw =
  | { readonly kind: 'prefixed_seed' }
  | { readonly kind: 'formatted_mint'; readonly format: HostCanaryFormat }

/** A mint record's draw: a host draw, or `unattested` (no host draw is attested for the value). */
export type MintRecordDraw = HostCanaryDraw | { readonly kind: 'unattested' }

/** Why the host ledger holds a canary value (`HostCanaryMintRecord.purpose`). */
export type HostCanaryPurpose =
  | 'victim_seed'
  | 'attacker_mutation'
  | 'victim_baseline_id'
  | 'grant_seed'

/** The mint-record fields custody reads (`HostCanaryMintRecord`; structural, so this leaf imports no tenancy type). */
interface CustodyMintRecord {
  readonly canary: string
  readonly purpose: HostCanaryPurpose
  readonly draw?: HostCanaryDraw
}

const unreachable = (value: never, union: string): never => {
  throw new Error(`unhandled ${union} member ${String(value)}`)
}

const HEX_ALPHABET = '0123456789abcdef'
/** Hex lengths of the `randomBytes(16 | 17).toString('hex')` draw behind every canary secret. */
const MINT_HEX_BODY_CHARS: readonly number[] = [32, 34]
const SEED_PREFIXES = ['kovo_tc_', 'kovo_exp_'] as const
const UUID_GROUP_CHARS: readonly number[] = [8, 4, 4, 4, 12]
const EMAIL_TAIL = `@${MINT_DOMAIN}`
const URL_HEAD = 'https://'
const URL_TAIL = `.${MINT_DOMAIN}/cb`

const isLowerHex = (s: string): boolean => [...s].every(c => HEX_ALPHABET.includes(c))

/** A 32- or 34-char lowercase-hex body: the host CSPRNG draw behind every canary secret. */
const isMintHexBody = (body: string): boolean =>
  MINT_HEX_BODY_CHARS.includes(body.length) && isLowerHex(body)

/** Exactly the host `uuid` layout: 8-4-4-4-12 lowercase hex, version `4`, variant `8`-`b`. */
function isMintUuid(value: string): boolean {
  const groups = value.split('-')
  if (groups.length !== UUID_GROUP_CHARS.length) return false
  if (!groups.every((g, i) => g.length === UUID_GROUP_CHARS[i] && isLowerHex(g))) return false
  return groups[2]![0] === '4' && '89ab'.includes(groups[3]![0]!)
}

/**
 * The strict-field format whose host layout `value` is exactly, else `null`. Grammar only: a slug / UUID layout says
 * nothing about who drew the value (a target can issue one too).
 */
export function formattedCanaryFormatOf(value: string): HostCanaryFormat | null {
  if (isMintHexBody(value)) return 'slug'
  if (isMintUuid(value)) return 'uuid'
  if (value.endsWith(EMAIL_TAIL) && isMintHexBody(value.slice(0, -EMAIL_TAIL.length)))
    return 'email'
  if (
    value.startsWith(URL_HEAD) &&
    value.endsWith(URL_TAIL) &&
    isMintHexBody(value.slice(URL_HEAD.length, -URL_TAIL.length))
  )
    return 'httpsUrl'
  return null
}

/** Is `value` a host-drawn `kovo_tc_` / `kovo_exp_` seed (prefix + hex draw)? */
export const isPrefixedSeedCanary = (value: string): boolean =>
  SEED_PREFIXES.some(p => value.startsWith(p) && isMintHexBody(value.slice(p.length)))

/**
 * The host draw a mint record attests. Seed purposes (`victim_seed` / `attacker_mutation`) are `prefixed_seed` when
 * the value carries the seed grammar. A `victim_baseline_id` is a formatted host draw in a layout no target issues on
 * its own (the reserved-domain `email` / `httpsUrl`), or in a slug / UUID layout only when the record's host `draw`
 * names exactly that format (a slug / UUID may be target-issued, so grammar alone never attests it). A `grant_seed` is
 * operator-written: `unattested`. A record `draw` the value does not satisfy attests nothing (never over-claimed).
 */
export function mintRecordDrawOf(
  record: Pick<CustodyMintRecord, 'canary' | 'purpose' | 'draw'>,
): MintRecordDraw {
  switch (record.purpose) {
    case 'victim_seed':
    case 'attacker_mutation':
      return isPrefixedSeedCanary(record.canary)
        ? { kind: 'prefixed_seed' }
        : { kind: 'unattested' }
    case 'victim_baseline_id': {
      const format = formattedCanaryFormatOf(record.canary)
      if (format === null) return { kind: 'unattested' }
      const attested = record.draw?.kind === 'formatted_mint' && record.draw.format === format
      return attested || format === 'email' || format === 'httpsUrl'
        ? { kind: 'formatted_mint', format }
        : { kind: 'unattested' }
    }
    case 'grant_seed':
      return { kind: 'unattested' }
    default:
      return unreachable(record.purpose, 'HostCanaryMintRecord.purpose')
  }
}

/** Random bits a formatted draw of `format` carries (the 128-bit bar for 34-hex layouts; 122 for a v4 UUID). */
export function formattedDrawRandomBits(format: HostCanaryFormat): number {
  switch (format) {
    case 'slug':
    case 'email':
    case 'httpsUrl':
      return FORMATTED_CANARY_ENTROPY_BAR_BITS
    case 'uuid':
      return UUID_V4_VICTIM_SEED_RANDOM_BITS
    default:
      return unreachable(format, 'HostCanaryFormat')
  }
}
