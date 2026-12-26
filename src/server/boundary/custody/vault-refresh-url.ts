/**
 * Save-time admission of a captured browser session's declared renewal endpoint (`loginConfig.refreshUrl`): the
 * unattended refresher may later write to it, so it must be on an origin the operator already approved for this persona.
 */
import type { PersonaLoginConfig } from '../../../domain.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'

/** Throws unless the config's `refreshUrl` is on the persona's allowlist or one of its approved identity providers. */
export function assertRefreshUrlInScope(
  config: Pick<PersonaLoginConfig, 'refreshUrl' | 'idpOrigins'>,
  originAllowlist: readonly string[],
): void {
  const { refreshUrl, idpOrigins = [] } = config
  if (refreshUrl === undefined) return
  const origin = normalizeScopeOrigin(URL.parse(refreshUrl)?.origin ?? '')
  const approved = [...originAllowlist, ...idpOrigins].map(entry => normalizeScopeOrigin(entry))
  if (origin !== null && approved.includes(origin)) return
  throw new Error(
    `Refresh URL origin "${origin ?? refreshUrl}" is not approved for this persona: add it to the persona origin ` +
      'allowlist or to its identity provider origins.',
  )
}
