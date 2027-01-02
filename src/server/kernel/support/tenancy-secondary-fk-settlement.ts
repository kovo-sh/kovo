/**
 * V10-W7 cross-tenant secondary-FK write oracle, Stage 3 (C95-S4 strangler split of `tenancy-secondary-fk.ts`):
 * `settleSecondaryFkControls` settles the publicness controls (anon leak / public veto), the same-operation anonymous
 * refusal control and the intervening share / mutation window, then confirms. Also the shared tenancy publicness and
 * anonymous state-refusal helpers (`hasPublicVeto`, `anyPublicVeto`, `anonStateRefusal`, `NEVER_INERT`) and the readers
 * only Stage 3 and outside callers need (`dataPayloadMayContainCanary`, `hasEmptyReqBody`, the `seq` window folds).
 */
import { hasPublicAccessVeto, isHttp2xx, publicVetoCode } from '../fact-graph/predicates.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type {
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
} from '../fact-graph/types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from './tenancy-types.ts'
import { sealFactTranscript, sealedRequestBody } from './created-location-id.ts'
import {
  dataPayloadContainsCanary,
  rawResponseContainsCanary,
} from './tenancy-secondary-fk-primitives.ts'

/** A held public veto: `public_route_or_anon_canary_leak` for a sighting, else the reason no sighting was decided. */
interface HeldPublicVeto {
  readonly code: 'public_route_or_anon_canary_leak' | AbsentRefusalUndecidableReason
  readonly reason: string
}
const publicSighting = (reason: string): HeldPublicVeto => ({
  code: 'public_route_or_anon_canary_leak',
  reason,
})
export function hasPublicVeto(
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  victimCanary: string,
  victimId: string,
  stateRefused: AnonRefused,
): HeldPublicVeto | null {
  const seen = new Set<string>(),
    inert = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (seen.has(ak)) continue
    seen.add(ak)
    const af = graph.exchangesById.get(ak)
    if (!af) continue
    if (mode !== 'read' && stateRefused(anon, af)) {
      inert.add(af.exchangeId)
      continue
    }
    if (mode === 'read' && isHttp2xx(af.status) && rawResponseContainsCanary(anon, victimCanary))
      return publicSighting(`anon 2xx ${anon.exchangeId} leaked canary`)
    if (
      mode !== 'read' &&
      isHttp2xx(af.status) &&
      af.semanticOutcome === 'ok' &&
      !af.hasTypedDenialError &&
      af.operationKey === pf.operationKey
    ) {
      return publicSighting(`anon ${anon.exchangeId} succeeded on overlapping op`)
    }
  }
  // P1: a state-refused anon replay's soft refusal page is no public sighting; every other veto fact stays.
  const view = inert.size
    ? { ...graph, publicVetoes: graph.publicVetoes.filter(v => !inert.has(v.exchangeId)) }
    : graph
  const veto = hasPublicAccessVeto(view, {
    probeExchangeId: pf.exchangeId,
    targetObjectId: victimId,
  })
  if (veto.ok) return null
  const code = publicVetoCode(veto, 'public_route_or_anon_canary_leak')
  return { code, reason: `public access veto (${veto.rejectedBy})` }
}
/** `hasPublicVeto` over each bound victim id: a sighting of any id wins, else the first undecided one. */
export const anyPublicVeto = (
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  input: TenancyCanaryInput,
  anon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  ids: readonly string[],
  inert: AnonRefused,
): HeldPublicVeto | null => {
  const held = ids.flatMap(
    id => hasPublicVeto(graph, mode, anon, pf, input.victimCanary, id, inert) ?? [],
  )
  return held.find(v => v.code === 'public_route_or_anon_canary_leak') ?? held[0] ?? null
}
/** P1: `anon` (with its sequenced fact `af`) is a write / delete replay the state witness proves inert. */
export type AnonRefused = (anon: TenancyCanaryExchange, af: FactExchange) => boolean
export const NEVER_INERT: AnonRefused = () => false

/** C60: the sealed request body is observed and blank (an unobservable body is never empty). */
export function hasEmptyReqBody(f: FactExchange): boolean {
  const v = sealFactTranscript([f]),
    b = v && sealedRequestBody(v, f)
  return !!b && !b.text.trim() && b.json == null
}
/** Veto polarity of {@link dataPayloadContainsCanary}: an unobservable non-JSON response may carry it. */
export const dataPayloadMayContainCanary = (
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean =>
  fact.responseJson === undefined
    ? rawResponseContainsCanary(ex, canary)
    : dataPayloadContainsCanary(ex, fact, canary)
