/**
 * What of a persona's login a `BrokerHttpRequest.hostTokenAlone` hop carries: its token, never a cookie. The one place
 * that decides it, on the very headers the hop was about to send, whichever login they are of and however new.
 */
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { ridesAt } from '../auth/credential-place.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { stageOutboundHeaders, type StagedOutboundHeaders } from './broker-types.ts'

/**
 * `held` without its cookies. `undefined` when no credential is left among them: a routing selector or another
 * request-shaping header signs nobody in, so the hop then speaks for nobody.
 */
export function tokenAloneHeaders(
  held: HeaderBag,
  persona: Pick<ResolvedPersona, 'routingHeaders'> | undefined,
): StagedOutboundHeaders | undefined {
  const left = Object.entries(held ?? {}).filter(([name]) => ridesAt('token', name))
  const routing = new Set(Object.keys(persona?.routingHeaders ?? {}).map(n => n.toLowerCase()))
  const own = new Set(left.map(([name]) => name.toLowerCase()).filter(name => !routing.has(name)))
  const signsIn = [...own].some(name => isPrincipalCredentialHeader(name, own))
  return signsIn ? stageOutboundHeaders(Object.fromEntries(left)) : undefined
}
