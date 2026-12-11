/**
 * Wire-credential custody of one `protocol_state` arm (`layer: verify`): every credential the request carried, split
 * by who put it on the wire. `presented` = the principal-credential headers the SCRIPT set (canonical
 * `exchangeAuthHeaderPredicate` over the broker-attested auth header names, never a header wordlist); `attached` =
 * the broker's own attached-credential record (`WireCredentialProvenance`: persona-vault headers / cookies and
 * session-jar cookies, names only), `null` when the host recorded no fact for the exchange. The live seam records the
 * wire record of persona hops only, so an anonymous arm's session-jar exposure is proven from the round itself
 * (`roundJarMayAttach`): the round jar only ever holds cookies a prior response of the same isolated round set.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface ProtocolWireCredentials {
  /** Sorted `name:value` principal-credential headers the script presented. */
  readonly presented: readonly string[]
  /** Sorted broker-attached credential identities (names only); `null` = no host fact (custody unknown). */
  readonly attached: readonly string[] | null
  /** Whether the broker vouched for a caller-presented credential as a real in-run token (`ephemeral_observed`). */
  readonly observedValid: boolean
}

export function protocolWireCredentialsOf(
  requestHeaders: Readonly<Record<string, string>>,
  fact: Pick<HostExchangeFact, 'wireCredentialProvenance'> | undefined,
): ProtocolWireCredentials {
  const wire = fact?.wireCredentialProvenance
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: wire?.headerNames ?? [] })
  const presented = Object.entries(requestHeaders)
    .filter(([k, v]) => isAuth(k) && v.trim().length > 0)
    .map(([k, v]) => `${k.trim().toLowerCase()}:${v}`)
    .sort()
  if (!fact) return { presented, attached: null, observedValid: false }
  if (!wire) return { presented, attached: [], observedValid: false }
  const persona = wire.personaHandle ?? ''
  const attached = [
    ...wire.vaultHeaderNames.map(n => `vault-header:${persona}:${n.toLowerCase()}`),
    ...wire.vaultCookieNames.map(n => `vault-cookie:${persona}:${n}`),
    ...wire.jarCookieNames.map(n => `jar-cookie:${wire.session ?? ''}:${n}`),
  ].sort()
  return { presented, attached, observedValid: wire.sources.includes('ephemeral_observed') }
}

/**
 * Whether the broker's round jar may have attached a cookie to `arm`: an earlier principal-less exchange of the same
 * isolated round (each round sends on its own fresh jar session; persona hops keep their own jar) received a
 * `Set-Cookie` response. The caller passes the round's principal-less exchanges. Over-approximates the jar
 * (fail-closed): it never reads which cookie the server set, only that the anonymous round jar is no longer empty.
 */
export function roundJarMayAttach(
  round: readonly Pick<RecordedProveExchange, 'seq' | 'responseHeaders'>[],
  arm: Pick<RecordedProveExchange, 'seq'>,
): boolean {
  return round.some(
    ex =>
      ex.seq < arm.seq &&
      Object.entries(ex.responseHeaders).some(
        ([k, v]) => k.trim().toLowerCase() === 'set-cookie' && v.trim().length > 0,
      ),
  )
}

/**
 * A forged `jwt_oauth_bypass` arm (tampered probe / invalid control) is credential-free apart from what the script
 * presented: no registered principal, the host recorded the hop, the broker attached no persona or session
 * credential, the round jar was still empty when it was sent, and no presented credential is a broker-observed real
 * token. Anything else fails closed: the server may have authenticated the attached credential and ignored the
 * forged one.
 */
export function isCredentialFreeForgedArm(
  principal: string | null,
  creds: ProtocolWireCredentials,
  jarMayAttach: boolean,
): boolean {
  return (
    principal === null &&
    creds.attached !== null &&
    creds.attached.length === 0 &&
    !jarMayAttach &&
    !creds.observedValid
  )
}

export const FORGED_ARM_CUSTODY_GAP =
  "role:'probe' and role:'control' must be sent as 'anonymous' carrying only the script-presented token: the host " +
  'refuses a forged arm sent as an authenticated persona, one the broker attached a persona or session-jar ' +
  'credential to, one sent after any response of the round set a cookie (the round jar may carry it), or one the ' +
  'host never recorded; send the forged arms before any other request that may set a cookie'
