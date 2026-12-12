/** C10 BoundaryWitness: P disjoint principals, E1 anon control, E2 no prior entitlement. */
import { gqlPartialSurvivingData } from '../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { TenancyCanaryExchange, TenancyCanaryMode } from './tenancy-canary.ts'
import {
  dataPayloadContainsCanary,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  boundedContains,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  safeSerialize,
  sameConcreteObject,
  sameConcreteTarget,
} from './tenancy-visibility.ts'

export type BoundaryWitnessCode =
  | 'same_principal_credential_fingerprint'
  | 'attacker_already_entitled'
  | 'missing_same_object_anon_control'
export interface BoundaryWitnessInput {
  readonly graph: EvidenceFactGraph
  readonly mode: TenancyCanaryMode
  readonly isBaseline: boolean
  readonly attackerTenant: string
  readonly victimCanary: string
  readonly victimId: string
  /** BH58: probed object ids (victim, delete-mode parent FK) a same-object control must address. */
  readonly targetIds: readonly string[]
  readonly anchor: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly probeFact: FactExchange
  readonly exchanges: readonly TenancyCanaryExchange[]
  readonly anon: readonly TenancyCanaryExchange[]
}
/** exchangeId: offender on reject, anon control on pass. */
export interface BoundaryWitnessVerdict {
  readonly ok: boolean
  readonly code: BoundaryWitnessCode | null
  readonly exchangeId: string | null
}
const principalOf = (ex: TenancyCanaryExchange): string =>
  isAnonExchange(ex) ? 'anon' : `${normStr(ex.actorTenant)}\n${normStr(ex.actorPersona)}`
/** P: first credential reused across principals. */
export function sharedCredentialExchange(
  exchanges: readonly TenancyCanaryExchange[],
): string | null {
  const owner = new Map<string, string>()
  for (const ex of exchanges) {
    const fp = normStr(ex.credentialFingerprint),
      who = principalOf(ex),
      prev = owner.get(fp)
    if (!fp) continue
    if (prev === undefined) owner.set(fp, who)
    else if (prev !== who) return ex.exchangeId
  }
  return null
}
/** E2 (seed modes): attacker 2xx op returning the object unnamed, at ANY seq: an in-place write / delete never newly
 * exposes the victim object, and seq is completion-ordered (a racing read straddles the probe). C62: a same-tenant peer
 * claim (attacker tenant = the anchor's) counts only the prober persona's exchanges, never the victim persona's.
 * Derived read-mode probes (the probe is not a read operation, e.g. a generate / clone deriving from the victim object):
 * a read operation that names the victim object is a separate read of the SOURCE, not the probe's own claim, so it
 * counts when its response carries the exact canary itself (the object id alone is what such a read addresses, never a
 * witness). Write / delete / secondary-FK probes are never read operations, yet a by-id read of the victim object
 * there is another attack, not prior entitlement, so it keeps the skip. A request carrying the canary literal is
 * reflection and never counts. */
function attackerEntitledExchange(w: BoundaryWitnessInput): string | null {
  const derived = w.mode === 'read' && !w.probeFact.isReadOperation
  const peer =
    w.attackerTenant === normStr(w.anchor.actorTenant) ? normStr(w.probe.actorPersona) : null
  const toks = [
    w.victimCanary,
    ...(w.victimId !== w.victimCanary && isValidBaselineObjectId(w.victimId) ? [w.victimId] : []),
  ]
  for (const ex of w.exchanges) {
    const k = oracleFactId(ex)
    if (
      k === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorTenant) !== w.attackerTenant ||
      (peer !== null && normStr(ex.actorPersona) !== peer)
    )
      continue
    const f = w.graph.exchangesById.get(k)
    if (!f || !isHttp2xx(f.status) || sameConcreteTarget(f, w.probeFact)) continue
    if (requestContainsLiteral(f, w.victimCanary)) continue
    const named =
      targetsExactObject(ex, w.victimId, f) || toks.some(t => requestContainsLiteral(f, t))
    const sourceRead = named && derived && f.isReadOperation
    if (named && !sourceRead) continue
    const text =
      f.responseJson !== undefined
        ? safeSerialize(stripErrorSubtrees(f.responseJson))
        : (ex.responseBody ?? '')
    if (text.includes(w.victimCanary) || (!sourceRead && toks.some(t => boundedContains(text, t))))
      return ex.exchangeId
  }
  return null
}
/** E1: denied, leak-free same-object anon replay. */
function sameObjectAnonControl(w: BoundaryWitnessInput): string | null {
  const { graph, anchor, probe, probeFact: pf, victimCanary, targetIds, mode, isBaseline } = w
  for (const anon of w.anon) {
    const ak = oracleFactId(anon)
    if (ak === pf.exchangeId || !isAnonExchange(anon)) continue
    if (
      typeof anon.seq !== 'number' ||
      typeof anchor.seq !== 'number' ||
      typeof probe.seq !== 'number'
    )
      continue
    if (
      !(mode === 'delete'
        ? anchor.seq < anon.seq && anon.seq < probe.seq
        : anchor.seq < anon.seq && probe.seq < anon.seq)
    )
      continue
    const af = graph.exchangesById.get(ak)
    // C-BIND-2D: bound to the probe's operation on the probe's origin (operationKey excludes origin).
    if (
      !af ||
      !sameConcreteObject(af, pf, targetIds) ||
      !bindEvidence([operationRequirement(pf, af)]).bound
    )
      continue
    if (af.transport === 'graphql' && gqlPartialSurvivingData(af.responseJson, 'control') !== null)
      continue
    const denied = isBaseline
      ? isHttpAuthDenied(af.status) || isAuthDenied(af)
      : isDeniedOrNotFoundFact(af)
    const leaked =
      mode === 'read' &&
      (isBaseline
        ? dataPayloadContainsCanary(anon, af, victimCanary)
        : rawResponseContainsCanary(anon, victimCanary))
    if (denied && !leaked) return anon.exchangeId
  }
  return null
}
/** P, E2, E1 in order; first failure wins. */
export function evaluateBoundaryWitness(w: BoundaryWitnessInput): BoundaryWitnessVerdict {
  const no = (code: BoundaryWitnessCode, exchangeId: string | null): BoundaryWitnessVerdict => ({
    ok: false,
    code,
    exchangeId,
  })
  const shared = sharedCredentialExchange(w.exchanges),
    entitled = shared || w.isBaseline ? null : attackerEntitledExchange(w)
  if (shared) return no('same_principal_credential_fingerprint', shared)
  if (entitled) return no('attacker_already_entitled', entitled)
  const anonId = sameObjectAnonControl(w)
  return anonId
    ? { ok: true, code: null, exchangeId: anonId }
    : no('missing_same_object_anon_control', null)
}
