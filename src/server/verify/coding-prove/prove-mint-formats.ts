/**
 * Strict-field shapes for host-minted `victimCanary` secrets (`kovo.mint('victimCanary', { format })`, `layer: verify`).
 *
 * Every shape is cut from one host-drawn 128-bit lowercase-hex secret (`randomBytes(16)`), so the script never
 * chooses the value and strict slug / email / UUID validators accept it verbatim:
 *   - `slug`  — the 32-hex secret itself;
 *   - `email` — the 32-hex secret as the local part of a reserved `.invalid` (RFC 6761, never deliverable) domain;
 *   - `uuid`  — the secret laid out as an RFC 9562 v4 UUID (the version + variant nibbles fix 6 bits: 122 random).
 * Formatted mints are self-substituting (handle === plaintext) and carry no kernel seed prefix, so tenancy settlement
 * binds them only as explicit `victim_baseline_id` host mints (`formattedVictimBinding`), never as `victim_seed` entries.
 */
import { kovoMintUsage, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export type ProveCanaryFormat = 'slug' | 'email' | 'uuid'

const CANARY_FORMATS: ReadonlySet<string> = new Set(['slug', 'email', 'uuid'])

/** Reserved, never-deliverable mailbox domain for email-shaped mints. */
const EMAIL_MINT_DOMAIN = 'kovo-mint.invalid'

/**
 * The requested strict-field format of a canary mint (`undefined` = the default `kovo_tc_` seed). Only `victimCanary`
 * takes a non-default format; anything else fails fast as API misuse.
 */
export function canaryMintFormatOf(
  kind: string,
  format: unknown,
  kinds: Iterable<string>,
): ProveCanaryFormat | undefined {
  if (format === undefined || format === 'default') return undefined
  if (kind === 'victimCanary' && typeof format === 'string' && CANARY_FORMATS.has(format))
    return format as ProveCanaryFormat
  throw new ProveSandboxApiMisuseError(
    'kovo.mint: only victimCanary accepts { format: "default" | "slug" | "email" | "uuid" }',
    kovoMintUsage(kinds),
  )
}

/** Lay a 32-char lowercase-hex secret out in the requested strict-field format. */
export function shapeCanaryFormat(format: ProveCanaryFormat, hex: string): string {
  if (format === 'slug') return hex
  if (format === 'email') return `${hex}@${EMAIL_MINT_DOMAIN}`
  const variant = ((parseInt(hex[16]!, 16) & 0x3) | 0x8).toString(16)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}
