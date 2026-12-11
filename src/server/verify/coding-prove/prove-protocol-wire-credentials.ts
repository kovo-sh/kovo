/**
 * Wire-credential custody of one `protocol_state` arm (`layer: verify`): every credential the request carried, split
 * by who put it on the wire. `presented` = the principal-credential headers the SCRIPT set (canonical
 * `exchangeAuthHeaderPredicate` over the broker-attested auth header names, never a header wordlist); `attached` =
 * the broker's own attached-credential record (`WireCredentialProvenance`: persona-vault headers / cookies and
 * session-jar cookies, names only), `null` when the host holds no wire record for the exchange.
 */
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'

export interface ProtocolWireCredentials {
  /** Sorted `name:value` principal-credential headers the script presented. */
  readonly presented: readonly string[]
  /** Sorted broker-attached credential identities (names only); `null` = no broker wire record (custody unknown). */
  readonly attached: readonly string[] | null
  /** Whether the broker vouched for a caller-presented credential as a real in-run token (`ephemeral_observed`). */
  readonly observedValid: boolean
}

export function protocolWireCredentialsOf(
  requestHeaders: Readonly<Record<string, string>>,
  wire: Readonly<WireCredentialProvenance> | undefined,
): ProtocolWireCredentials {
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: wire?.headerNames ?? [] })
  const presented = Object.entries(requestHeaders)
    .filter(([k, v]) => isAuth(k) && v.trim().length > 0)
    .map(([k, v]) => `${k.trim().toLowerCase()}:${v}`)
    .sort()
  if (!wire) return { presented, attached: null, observedValid: false }
  const persona = wire.personaHandle ?? ''
  const attached = [
    ...wire.vaultHeaderNames.map(n => `vault-header:${persona}:${n.toLowerCase()}`),
    ...wire.vaultCookieNames.map(n => `vault-cookie:${persona}:${n}`),
    ...wire.jarCookieNames.map(n => `jar-cookie:${wire.session ?? ''}:${n}`),
  ].sort()
  return { presented, attached, observedValid: wire.sources.includes('ephemeral_observed') }
}

/**
 * A forged `jwt_oauth_bypass` arm (tampered probe / invalid control) is credential-free apart from what the script
 * presented: no registered principal, a broker wire record exists, the broker attached no persona or session
 * credential, and no presented credential is a broker-observed real token. Anything else fails closed: the server
 * may have authenticated the attached credential and ignored the forged one.
 */
export function isCredentialFreeForgedArm(
  principal: string | null,
  creds: ProtocolWireCredentials,
): boolean {
  return (
    principal === null &&
    creds.attached !== null &&
    creds.attached.length === 0 &&
    !creds.observedValid
  )
}

export const FORGED_ARM_CUSTODY_GAP =
  "role:'probe' and role:'control' must be sent as 'anonymous' carrying only the script-presented token: the host " +
  'refuses a forged arm sent as an authenticated persona, one the broker attached a persona or session-jar ' +
  'credential to (cookies a prior anonymous response set in this round), or one without a broker wire record; send ' +
  'any session-setting request after the forged arms'
