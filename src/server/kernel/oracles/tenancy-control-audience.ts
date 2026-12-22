/** tenancy_canary stage: denied-control audience scoping (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { canonicalBodyText, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { sameConcreteObject } from './tenancy-visibility.ts'
import { scopesAudience as scopesAudienceWith } from '../support/tenancy-share-grant-primitives.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'

/** C60: one sealed legacy host-window view of the distinct facts `fs` (`null` when the seal refuses them). */
const sealFacts = (fs: readonly FactExchange[]): EvidenceView | null =>
  sealFactTranscript([...new Map(fs.map(f => [f.exchangeId, f] as const)).values()])
/** B10a collection audience witness (k2: moved to `support/tenancy-share-grant-primitives.ts`, sealed body equality here). */
export const scopesAudience = (
  c: TenancyCanaryExchange,
  cf: FactExchange,
  pf: FactExchange,
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  af: FactExchange | undefined,
): boolean => scopesAudienceWith(c, cf, pf, probe, anchor, af, sameCanonicalSealedBody)
/** C60: both request bodies observable through one sealed view (wire text, never a lossy record), canonically equal. */
function sameCanonicalSealedBody(cf: FactExchange, pf: FactExchange): boolean {
  const v = sealFacts([cf, pf]),
    [bc, bp] = v ? [sealedRequestBody(v, cf), sealedRequestBody(v, pf)] : [null, null]
  return !!bc && !!bp && canonicalBodyText(bc.text) === canonicalBodyText(bp.text)
}
/**
 * C60: `f`'s sealed response wire text (`''`: no body, or one kept only pre-parsed, whose JSON record the caller still
 * scans); `null` = unobservable (a cut body, an unsealed exchange), which counts as serving the canary (fail closed).
 */
function sealedResponseText(f: FactExchange): string | null {
  const v = sealFacts([f]),
    r = v?.ref(f.exchangeId)
  if (!v || !r || 'kind' in r) return null
  const t = v.rawBodyText(r, 'response')
  if (!('kind' in t)) return v.read(t)
  return t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy' ? '' : null
}
/**
 * B10a (R3-05 review): an authenticated outsider (neither the owner's nor the prober's tenant) served the probed listing
 * WITH the principal_b canary shows an all-authenticated audience; no other outsider's denial can then scope it.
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
    if (!sameConcreteObject(f, pf, victim.ids)) continue
    // QA-5A51-B (veto polarity): only a contradicted operation binding leaves the veto set; a missing one stays (fail closed).
    const op = bindEvidence([operationRequirement(pf, f)])
    if (!op.bound && op.kind === 'contradicted') continue
    const text = sealedResponseText(f)
    if (text === null || `${text}${safeSerialize(f.responseJson ?? null)}`.includes(victim.canary))
      return true
  }
  return false
}
