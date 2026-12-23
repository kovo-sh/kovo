/**
 * Auth-sink wire grammar (pure, zero I/O): an auth-redirect target (3xx `Location`, Next `x-action-redirect`, bare
 * Flight navigation-directive row) is an auth sink by protocol grammar alone when it is an RFC 6749 / OIDC
 * authorization request or a SAML 2.0 message ({@link matchAuthWireSink}), on any origin (e.g. an external IdP).
 *
 * Custody-attested sinks (observed login targets, login entry routes, IdP origins, anonymous-control `Location`
 * differentials) are deliberately absent: they join this seam only together with a live producer that binds the
 * run's custody facts to each decoded response, never as an optional field that silently falls back when unset.
 */
import { matchAuthWireSink } from './auth-custody-facts.ts'

/** OAuth 2.0 authorization request / SAML 2.0 message by protocol grammar alone (any origin, e.g. an external IdP). */
export function authWireGrammarSink(target: string, base: string): boolean {
  const url = URL.parse(target, base)?.href
  if (url === undefined) return false
  const kind = matchAuthWireSink({ method: 'GET', url, body: null })?.kind
  return kind === 'oauth2_authorization_request' || kind === 'saml2_message'
}
