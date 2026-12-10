/**
 * Strict-field shapes for host-minted canary secrets (`kovo.mint('victimCanary' | 'mutationCanary', { format })`,
 * `layer: verify`).
 *
 * Every shape is cut from one host-drawn 128-bit lowercase-hex secret (`randomBytes(16)`), so the script never
 * chooses the value and strict slug / email / UUID / URL validators accept it verbatim:
 *   - `slug`  — the 32-hex secret itself;
 *   - `email` — the 32-hex secret as the local part of a reserved `.invalid` (RFC 6761, never deliverable) domain;
 *   - `uuid`  — the secret laid out as an RFC 9562 v4 UUID (the version + variant nibbles fix 6 bits: 122 random);
 *   - `httpsUrl` / `url` — `https://<32hex>.kovo-mint.invalid/cb` (a reserved, never-resolvable host).
 * Formatted mints are self-substituting (handle === plaintext), so the value the script sends is byte-identical to the
 * value a readback echoes (exact leaf equality holds). They carry no kernel seed prefix, so tenancy settlement binds a
 * formatted victimCanary only as an explicit `victim_baseline_id` host mint (`formattedVictimBinding`), never as a
 * `victim_seed` entry.
 */
import { kovoMintUsage, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export type ProveCanaryFormat = 'slug' | 'email' | 'uuid' | 'httpsUrl' | 'url'

const CANARY_FORMATS: Readonly<Record<ProveCanaryFormat, 1>> = {
  slug: 1,
  email: 1,
  uuid: 1,
  httpsUrl: 1,
  url: 1,
}
/** Canary kinds whose mint takes `{ format }`. */
const FORMATTED_CANARY_KINDS: ReadonlySet<string> = new Set(['victimCanary', 'mutationCanary'])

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
  if (FORMATTED_CANARY_KINDS.has(kind) && isCanaryFormat(format)) return format
  const formats = ['default', ...Object.keys(CANARY_FORMATS)]
    .map(f => JSON.stringify(f))
    .join(' | ')
  throw new ProveSandboxApiMisuseError(
    `kovo.mint: only victimCanary / mutationCanary accept { format: ${formats} } ` +
      `(got kind "${kind}", format ${JSON.stringify(format)})`,
    kovoMintUsage(kinds),
  )
}

/** Lay a 32-char lowercase-hex secret out in the requested strict-field format. */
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
