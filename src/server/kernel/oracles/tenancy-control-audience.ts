/** tenancy_canary stage: denied-control audience scoping (pure, moved verbatim). */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { canonicalBodyText, safeSerialize, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { sameConcreteObject } from './tenancy-visibility.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { isNotFoundOutcome } from '../fact-graph/predicates.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'

const credOf = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
/** C60: one sealed legacy host-window view of the distinct facts `fs` (`null` when the seal refuses them). */
const sealFacts = (fs: readonly FactExchange[]): EvidenceView | null =>
  sealFactTranscript([...new Map(fs.map(f => [f.exchangeId, f] as const)).values()])
/**
 * B10a collection audience witness: an authenticated stranger (own credential, persona distinct from the prober and the
 * owner) got `403` / not-found on the probe's exact request plane (non-credential headers + body). A 401 only shows a
 * login gate, and a tenant-context header / body drift shows a context denial, never a scoped listing. A raw control,
 * probe or anchor record that repeats a case-folded request header name never scopes (QA 6bade8aad: first-wins servers).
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
    ![c, probe, anchor].some(repeatsHeaderName) &&
    cred !== '[]' &&
    cred !== credOf(pf) &&
    cred !== credOf(af) &&
    cp !== normStr(probe.actorPersona) &&
    cp !== normStr(anchor.actorPersona) &&
    (foldStatus(cf.status).kind === 'forbidden' || isNotFoundOutcome(cf)) &&
    nonCredHeadersMatch(cf, pf) &&
    sameCanonicalSealedBody(cf, pf)
  )
}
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
    const text = sealedResponseText(f)
    if (text === null || `${text}${safeSerialize(f.responseJson ?? null)}`.includes(victim.canary))
      return true
  }
  return false
}
