/**
 * The configured persona behind a recorded exchange's handle (`layer: verify`, pure leaf: it sends nothing, so a
 * synchronous projector builder may read it without importing the sending host core).
 */
import { canonicalPersonaId } from './persona-aliases.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'

/**
 * Configured persona metadata. Unconfigured ids are never treated as authenticated: an unauthenticated
 * alias or unknown id classifies as unauthenticated with no tenant/role (no label inference).
 */
export function personaInfoOf(
  core: Pick<ProveHostCore, 'personaMap'>,
  persona: string,
): CodingProvePersonaInfo {
  const known = core.personaMap.get(persona) ?? core.personaMap.get(canonicalPersonaId(persona))
  if (known) return known
  return { id: persona, tenant: null, role: null, authenticated: false, routingHeaders: {} }
}
