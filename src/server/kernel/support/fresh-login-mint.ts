/**
 * GEN10 sign-off P0 (`temporal_revocation` `fresh_login_denied`): cookie-plane identity of the granted login's mint.
 * Pure, synchronous, zero-I/O, fail-closed. A `Set-Cookie` the login minted binds the baseline only as that name's one
 * value identity on both sides. When the broker projected wire-auth custody on BOTH arms, values are compared only as
 * run-scoped HMAC atoms (`setCookieTransitions` minted vs. `wireCredentialAtoms` cookie), the one identity a
 * vault-scrubbed plane keeps; otherwise the oracle supplies recorded non-redacted text. A `null` identity (cleared or
 * redacted) never binds, and a name the login set twice, or the baseline sent twice, is ambiguous and binds nothing.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { sealWireAuthCustody } from './evidence-binding-types.ts'

/** Broker wire-auth custody (run-scoped HMAC atoms, never a value) of the granted login and of the baseline read. */
export interface FreshLoginMintCustody {
  readonly granted: WireAuthCustodyPlane
  readonly baseline: WireAuthCustodyPlane
}

/** A cookie name and its value identity (`null`: cleared or redacted, so it identifies nothing). */
export type CookieIdentity = readonly [name: string, value: string | null]

/** `[minted by granted, sent by baseline]` HMAC identities, or `null` when either arm's plane is unprojected/malformed. */
export function custodyCookieIdentities(
  custody: FreshLoginMintCustody,
): readonly [CookieIdentity[], CookieIdentity[]] | null {
  const g = sealWireAuthCustody(custody?.granted),
    b = sealWireAuthCustody(custody?.baseline)
  if (g === null || b === null) return null
  return [
    g.setCookieTransitions.map(t => [t.name, t.kind === 'minted' ? t.valueHmac : null]),
    b.wireCredentialAtoms.filter(a => a.carrier === 'cookie').map(a => [a.name, a.valueHmac]),
  ]
}

/** One identity per name; a name seen twice is ambiguous (`null`). */
function byName(ids: readonly CookieIdentity[]): ReadonlyMap<string, string | null> {
  const out = new Map<string, string | null>()
  for (const [name, value] of ids) out.set(name, out.has(name) ? null : value)
  return out
}

/** The login minted one identity the baseline sent, each side unambiguous for that name. */
export function cookieIdentityMinted(
  minted: readonly CookieIdentity[],
  sent: readonly CookieIdentity[],
): boolean {
  const sentByName = byName(sent)
  return [...byName(minted)].some(([name, v]) => v !== null && sentByName.get(name) === v)
}
