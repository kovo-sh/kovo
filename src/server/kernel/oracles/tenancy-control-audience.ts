/** tenancy_canary stage: denied-control audience scoping (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  canonicalBodyText,
  isNamedTenant,
  normStr,
  safeSerialize,
  sameConcreteObject,
  stableJson,
} from './tenancy-visibility.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import type { TenancyCanaryExchange } from './tenancy-canary.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { isNotFoundOutcome } from '../fact-graph/predicates.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'

const credOf = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
/**
 * B10a collection audience witness: an authenticated stranger (own credential, persona distinct from the prober and the
 * owner) got `403` / not-found on the probe's exact request plane (non-credential headers + body). A 401 only shows a
 * login gate, and a tenant-context header / body drift shows a context denial, never a scoped listing.
 */
export function scopesAudience(
  c: TenancyCanaryExchange,
  cf: FactExchange,
  pf: FactExchange,
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  af: FactExchange | undefined,
): boolean {
  const cp = normStr(c.actorPersona),
    cred = credOf(cf)
  return (
    !!af &&
    cred !== '[]' &&
    cred !== credOf(pf) &&
    cred !== credOf(af) &&
    cp !== normStr(probe.actorPersona) &&
    cp !== normStr(anchor.actorPersona) &&
    (foldStatus(cf.status).kind === 'forbidden' || isNotFoundOutcome(cf)) &&
    nonCredHeadersMatch(cf, pf) &&
    canonicalBodyText(cf.requestJson ?? cf.requestBody) ===
      canonicalBodyText(pf.requestJson ?? pf.requestBody)
  )
}
/**
 * B10a (R3-05 review): an authenticated outsider (neither the owner's nor the prober's tenant) served the probed listing
 * WITH the victim canary shows an all-authenticated audience; no other outsider's denial can then scope it.
 */
export function outsiderServedListing(
  graph: EvidenceFactGraph,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  victim: { canary: string; ids: readonly string[] },
): boolean {
  for (const f of graph.exchangesById.values()) {
    const t = normStr(f.tenant)
    if (f.exchangeId === pf.exchangeId || !isNamedTenant(t) || t === victimT || t === attackerT)
      continue
    if (
      !sameConcreteObject(f, pf, victim.ids) ||
      !bindEvidence([operationRequirement(pf, f)]).bound
    )
      continue
    if (`${f.responseBody ?? ''}${safeSerialize(f.responseJson ?? null)}`.includes(victim.canary))
      return true
  }
  return false
}
