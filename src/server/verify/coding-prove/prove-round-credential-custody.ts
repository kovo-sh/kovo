/**
 * EP-PROBE-ISO P0-2 (layer `verify`): the host-attested credential custody a prove round hop's tenancy kernel view
 * carries on its credential plane, read off the hop's own immutable run fact (never a persona label).
 *
 * The tenancy kernels compare a same-principal readback's raw request plane to its anchor's (`requestPlaneParityGap`),
 * and the round records the script's headers while the transport injects the credential, so `toTenancyExchange` stamps
 * each broker-attested credential header with this custody's value. It must be hop-stable for one credential and differ
 * for different credentials, without ever being host-invented:
 *   - `vault_bound`: the broker's persona-vault custody atoms of THIS hop (`HostWireAuthCustody.hostPersonaBinding`:
 *     run-scoped HMACs of exactly the credential values the vault put on the wire). Stable while a jar churns on every
 *     response (quirk Q15: Set-Cookie per reply re-fingerprints the whole jar), different after a real credential
 *     rotation, and equal for two labels the vault backs with one credential (no label-keyed identity split).
 *   - `wire_attested`: no vault binding on the fact (jar-only, unprojected or unrecorded hop), so the hop's own broker
 *     fingerprint. It can only split one principal across hops (a fail-closed refutation), never collapse two.
 *   - `unattested`: no broker attestation at all: the hop stays credential-free and the kernels fail closed.
 */
import { createHash } from 'node:crypto'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'

export type RoundCredentialCustody =
  | { readonly kind: 'vault_bound'; readonly atomHmacs: readonly WireBindingHmac[] }
  | { readonly kind: 'wire_attested'; readonly fingerprint: string }
  | { readonly kind: 'unattested' }

const UNATTESTED: RoundCredentialCustody = Object.freeze({ kind: 'unattested' })

/**
 * The custody of one round hop: its matched run fact's vault binding (`fact` = the hop's run-log fact agreeing on
 * method / origin / path; `undefined` when the run log holds none), else its own attested wire fingerprint.
 */
export function roundCredentialCustodyOf(
  fact: Pick<HostExchangeFact, 'wireAuthCustody'> | undefined,
  hop: { readonly credentialFingerprint: string | null },
): RoundCredentialCustody {
  const binding = fact?.wireAuthCustody?.hostPersonaBinding
  if (binding?.kind === 'persona' && binding.atomHmacs.length > 0)
    return Object.freeze({
      kind: 'vault_bound',
      atomHmacs: Object.freeze([...binding.atomHmacs].sort()),
    })
  const fp = hop.credentialFingerprint?.trim() ?? ''
  return fp === '' ? UNATTESTED : Object.freeze({ kind: 'wire_attested', fingerprint: fp })
}

const HEX_NIBBLES = '0123456789abcdef'
/**
 * 16 header-safe symbols outside every alphabet the kernel's plane decoder unwraps (`plane-decode.ts`: digits, base64 /
 * base64url `[A-Za-z0-9+/_=-]`, hex, and the `%` / `\\` / `&#` / quote escapes) and free of header list separators (`,` `;`).
 * No symbol may spell a kernel mask (`isMaskedWireValue`: `***`, `[redacted`): `*` did, so a hex `555` run in one
 * credential's HMAC (~1.5% of credentials, per run key) read as masked and left that principal unobserved.
 */
const DECODE_INERT_NIBBLES = '!#$()<.?@[]^{|}~'

/**
 * One broker atom HMAC (a lowercase hex digest, `BrokerWireAuthCustody.bind`) re-encoded nibble for nibble over
 * {@link DECODE_INERT_NIBBLES}: same bytes, same length, bijective. `firstSight` substring-scans every request plane in
 * every decoded view, credential headers included, so a hex tag (raw digits) or a letter-only tag (its base64 decode
 * yields digit bytes) would contain small integer object IDs and refute a freshly minted ID as requester-supplied; this
 * tag has no raw digit and no decodable run. A non-hex atom violates the brand: fail closed (throw), never pass through.
 */
function decodeInertNibbles(hmac: WireBindingHmac): string {
  let out = ''
  for (const ch of hmac) {
    const nibble = HEX_NIBBLES.indexOf(ch)
    if (nibble < 0)
      throw new Error('roundCredentialStampOf: vault atom HMAC is not a lowercase hex digest')
    out += DECODE_INERT_NIBBLES[nibble]
  }
  return out
}

/** The credential-plane value of a custody (`null` = unattested: nothing is stamped). Never a secret: HMACs / digests. */
export function roundCredentialStampOf(custody: RoundCredentialCustody): string | null {
  switch (custody.kind) {
    case 'vault_bound':
      return `kovo-credential:vault:${custody.atomHmacs.map(decodeInertNibbles).join('+')}`
    case 'wire_attested':
      return credentialStamp('wire', custody.fingerprint)
    case 'unattested':
      return null
    default:
      return assertNever(custody)
  }
}

/** Hash the opaque fingerprint and spell each digest byte with the same two nibble symbols as a vault HMAC. */
export function credentialStamp(kind: 'wire' | 'authz', fingerprint: string): string {
  const digest = createHash('sha256')
    .update(`kovo.credential-stamp.v1\0${kind}\0${fingerprint}`)
    .digest()
  const tag = Array.from(
    digest,
    byte => DECODE_INERT_NIBBLES[byte >>> 4]! + DECODE_INERT_NIBBLES[byte & 0xf]!,
  ).join('')
  return `kovo-credential:${kind}:${tag}`
}
