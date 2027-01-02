/**
 * Invariant 2 — Before/After State Transition Witness (V9-C1 formal confirmation microkernel).
 *
 * An unauthorized state-mutation claim confirms only with a host-observed witness that the target state actually
 * transitioned, paired with a legitimate denied control on the same route/origin:
 *
 *   - `verifyStateTransitionWitness`: `state_transition_binding` edge witness — a state-mutating `fromHop` exchange
 *     followed by a dependent `toHop` exchange on the same entity, plus a clean-session ablation control (denied
 *     401/403/404/409/412/422 on the same origin, route family, and credential; never a hop exchange, a dirty session,
 *     a 5xx, a pre-creation 404, or a foreign capability credential).
 *   - `verifyReadOnlyStateTransitionGuard`: bogus read-only `GET -> GET` transitions fail closed.
 *   - `selectVerifiedPostMutationReadback` / `isZeroDeltaPostMutationReadback` / `hasBracketingBaselineDelta`:
 *     pre-mutation baseline vs. post-mutation readback on an independent (non-terminal) exchange with a verified,
 *     non-zero persisted delta.
 *   - `isDistinctCrossRouteExportReadback`: a readback on a different origin / top-level resource family is an
 *     undeclared downstream hop, never a same-resource readback of hop 1.
 *   - `evaluateStateWitnessInvariant`: the invariant verdict for the composite terminal gate.
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import type { CausalEdgeBinding, HostTranscriptEntry } from '../../composite-receipt.ts'
import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  isWholeOkStatus,
  outcomeIsWholeOk,
} from '../support/typed-outcome.ts'
import {
  isReadMethod,
  routeFamily,
  stepMayReadState,
  stepMutatesState,
  stepReadsState,
} from '../../oracle-invariants.ts'
import {
  evaluateOriginParity,
  findPreMutationDeniedControl,
  hasDeniedControlFor,
  isPreCreationNonexistenceControl,
  normalizeGuardPath,
  originsAgree,
  readbackStateFingerprint,
} from '../../v8-oracle-families.ts'
import {
  hasBracketingBaselineDelta,
  isCommittedNonSuccessShape,
  isReadbackBoundToTarget,
  isReadbackOfNewlyCreatedEntity,
  preProbeBaselineFingerprints,
} from './crypto-forgery.ts'
import { creditsCleanAblation } from '../support/hydrated-entry-primitives.ts'
import { ablationCustodyOf, creditsClean, type CustodyOf } from '../support/session-custody.ts'
import { readbackPlanesBind } from '../support/evidence-binding.ts'
import { decodeEntryRequest } from '../support/protocol-entry-codec.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import { sameImpactTarget } from './impact-step-binding.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../support/request-credentials.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import {
  clockArmOf,
  clockSpanOf,
  legacyClockBefore,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
  withinExclusiveHostWindow,
  type HostSpanStamp,
} from '../support/host-order.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { readBodyJson } from '../support/json-leaves.ts'
import { readFlightRows } from '../../core/http/flight-framing.ts'
import { isFlightMediaType } from '../../core/http/next-flight.ts'
import { hasDuplicateJsonKeyInRaw, stepRequestBody } from '../support/v8-family-evidence.ts'
import { responseDigestText } from '../support/transcript-host-view.ts'
import {
  observedOrAbsent,
  persistedDeltaOf,
  type PersistedDelta,
} from '../support/typed-baseline.ts'
/** Single pre-probe baseline-delta implementation (shared with v8-oracle-hydrate via crypto-forgery). */
export { hasBracketingBaselineDelta }
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  entryMatchesEntity,
  selectStateTransitionPair,
  type HydratableEntry,
} from '../../v8-oracle-hydrate.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'

const ABLATION_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
/** `202 Accepted` queues an effect without committing it (named like `causal/principal-echo.ts`). */
const HTTP_ACCEPTED = 202
/** `4xx` that refuse nothing: whoever answered stopped waiting (`408`, a proxy's `499`), the upstream may still run. */
const HTTP_REQUEST_TIMEOUT = 408
const HTTP_CLIENT_CLOSED = 499
const SEG_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const SW_EPOCH: TimelineEpoch = Object.freeze({ id: 'state-witness-transcript' })
const SW_BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'state_witness_not_host_ordered')
/** `a` provably precedes `b` in host custody order; `within(open, mid, close)`: `mid` strictly inside that window. */
type HostBefore = ((a: HydratableEntry, b: HydratableEntry) => boolean) & {
  readonly within: (open: HydratableEntry, mid: HydratableEntry, close: HydratableEntry) => boolean
}
type SwArm = { readonly e: HydratableEntry; readonly span: HostSpanStamp }
const swArm = (e: HydratableEntry): SwArm => ({ e, span: clockSpanOf(e) })
/**
 * C60 / FIX-QA-282F178E4: host custody order through `kernel/support/host-order.ts`. Host-clocked arms order only when
 * `a` completed before `b` was sent (a straddle never precedes); a one-sided or malformed clock fails closed. A wholly
 * untimed pair orders through one sealed legacy host-window view (completion order, never raw `seq`): both start
 * timestamps in order and the view never contradicting them; an equal timestamp needs the view's `before`. A missing
 * timestamp or an unsealable transcript never precedes (fail closed).
 */
function hostBeforeOf(entries: Iterable<HydratableEntry>): HostBefore {
  let v: EvidenceView
  try {
    v = sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: SW_EPOCH,
      custody: 'legacy_host_window',
      entries: [...entries].map(e => ({
        ...e,
        step: { ...e.step, pathAndQuery: e.step.pathAndQuery || '/', status: e.step.status ?? 0 },
      })),
    })
  } catch (err) {
    if (err instanceof TypeError) return Object.assign(() => false, { within: () => false }) // orders nothing
    throw err
  }
  const legacy = ({ e: a }: SwArm, { e: b }: SwArm): boolean => {
    if (!legacyClockBefore(clockArmOf(a), clockArmOf(b))) return false
    const arms = { a: a.exchangeId, b: b.exchangeId }
    const r = evaluateObligationTree(SW_BEFORE, v, { arms, groups: {} })
    if (r.ok) return true
    // An unsealed arm reads as `unordered`, exactly like the view's own `unordered` relation.
    const unordered =
      r.cause.kind === 'arm_unsealed' ||
      (r.cause.kind === 'not_before' && r.cause.relation === 'unordered')
    return unordered && legacyClockStrictlyBefore(clockArmOf(a), clockArmOf(b))
  }
  return Object.assign(
    (a: HydratableEntry, b: HydratableEntry) =>
      strictlyBeforeByHostOrder(swArm(a), swArm(b), legacy),
    {
      within: (o: HydratableEntry, m: HydratableEntry, c: HydratableEntry) =>
        withinExclusiveHostWindow(swArm(o), swArm(m), swArm(c), legacy),
    },
  )
}
const UNREAD = Symbol('unread_request_body')
/**
 * C60 / R3-05: the recorded request body from wire text (`stepRequestBody`: raw text first, a pre-parsed record only
 * when it re-serializes losslessly) and its JSON (`undefined` = no body; opaque text reads as itself, a scalar).
 * JSON documents decode from their trimmed span through the lossless wire decoder (`parseWireJsonText`), so a BOM or
 * non-RFC 8259 whitespace prefix never drops body arguments and an escape-collided duplicate key or IEEE-754 lossy
 * numeral fails closed (`UNREAD`).
 */
function wireRequest(e: {
  readonly carrierText?: string
  readonly step: Parameters<typeof stepRequestBody>[0]['step']
}): { readonly text: string; readonly json: unknown } | typeof UNREAD {
  const text = stepRequestBody(e)
  if (text === null) return UNREAD
  if (text === '') return { text, json: undefined }
  const doc = text.trim()
  if (doc.startsWith('{') || doc.startsWith('[')) {
    const wj = parseWireJsonText(doc)
    switch (wj.kind) {
      case 'unique':
        return wj.exactNumerals.size === 0 ? { text, json: wj.value } : UNREAD
      case 'duplicate_key':
        return UNREAD
      case 'invalid_or_truncated':
        return hasDuplicateJsonKeyInRaw(text) ? UNREAD : { text, json: text }
      default:
        throw new TypeError(`state-witness: unhandled wire JSON ${JSON.stringify(wj)}`)
    }
  }
  try {
    return { text, json: JSON.parse(text) as unknown }
  } catch (err) {
    if (err instanceof SyntaxError) return { text, json: text }
    throw err
  }
}
const isOk = is2xx
/**
 * C70-W1B: 2xx on the wire AND the typed outcome fold agrees (a 2xx protocol error / denial envelope never succeeded).
 * c60-5f5dd12640: whole-request only: a per-item `207` / `208` multi-status never succeeded (every reader is a credit,
 * or reads `!succeeded` as a refusal that only adds a veto); "may have succeeded" vetoes keep the any-2xx `isOk`.
 */
const succeeded = (e: HydratableEntry): boolean =>
  isWholeOkStatus(e.step.status) && outcomeIsWholeOk(foldTranscriptEntryOutcome(e))
/** Exact authorization refusal (never an unauthenticated bounce: a refresh after one lifts nothing). */
const isForbidden = (status: number | null | undefined): boolean =>
  foldStatus(status).kind === 'forbidden'

// --- state_transition_binding witness -----------------------------------------------------------------------------

/** A causal hop as seen by the state-transition witness. */
export interface StateTransitionHopView {
  readonly hopId: string
  readonly exchangeIds: readonly string[]
}
/** Host-derived identity helpers injected by the composite verifier (capability lineage + canonical account aliases). */
export interface StateTransitionWitnessParams {
  readonly edge: Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }>
  readonly fromHop: StateTransitionHopView
  readonly toHop: StateTransitionHopView
  readonly termHopId: string
  readonly entriesById: ReadonlyMap<string, HostTranscriptEntry>
  readonly dagDerivedCaps: ReadonlySet<string>
  readonly actorOf: (e: HostTranscriptEntry) => string | null
  readonly probeTenantOf: (e: HostTranscriptEntry) => string | null
  readonly resolveCapActor: (cap: string) => string | null
  readonly isLoginCap: (cap: string) => boolean
  readonly sameCredIdentity: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly normRouteFam: (p: string | null | undefined, eid?: string) => string
  /** L9-05 K1: verified session custody of an exchange. */
  readonly custodyOf: CustodyOf
}
export type StateTransitionWitness =
  | { readonly ok: true; readonly reason: string; readonly evidence: Record<string, unknown> }
  | { readonly ok: false; readonly reason: string }
const witnessFail = (reason: string): StateTransitionWitness => ({ ok: false, reason })
const witnessOk = (reason: string, evidence: Record<string, unknown>): StateTransitionWitness => ({
  ok: true,
  reason,
  evidence,
})

/**
 * `state_transition_binding` witness: a monotonic, actor-continuous `fromHop -> toHop` pair on `edge.entityId` whose
 * dependency is proven by a passing clean-session ablation control, and whose `fromHop` genuinely mutates state.
 */
export function verifyStateTransitionWitness(
  p: StateTransitionWitnessParams,
): StateTransitionWitness {
  const {
    edge,
    fromHop,
    toHop,
    termHopId,
    entriesById,
    dagDerivedCaps,
    actorOf,
    probeTenantOf,
    resolveCapActor,
    isLoginCap,
    sameCredIdentity,
    sameAccount,
    normRouteFam,
    custodyOf,
  } = p
  const hopEntries = (hop: StateTransitionHopView) =>
    hop.exchangeIds.map(id => entriesById.get(id)!)
  const asExecEntries = (hop: StateTransitionHopView) =>
    hopEntries(hop).map(e =>
      hop.hopId !== termHopId && e.step.arm === 'setup'
        ? { ...e, step: { ...e.step, arm: 'probe' as const } }
        : e,
    )
  const hopDiag = (hop: StateTransitionHopView, side: string) => {
    const es = hopEntries(hop)
    return `[${side}Ok=0: exchanges=${es.length}, 2xx=${es.filter(e => is2xx(e.step.status)).length}, timestamped=${es.filter(e => isFiniteTs(e.timestampMs)).length}, entityMatch=${es.filter(e => entryMatchesEntity(e, edge.entityId)).length}]`
  }
  const sel = selectStateTransitionPair(
    edge.entityId,
    asExecEntries(fromHop),
    asExecEntries(toHop),
    dagDerivedCaps,
    { actorOf, probeTenantOf, entryMatchesEntity, anonActorRe: ANON_ACTOR_RE, resolveCapActor },
  )
  if (!sel.ok) {
    if (sel.reason === 'non_monotonic')
      return witnessFail(
        `state_transition_binding on "${edge.entityId}" violated monotonic ordering (t_i > t_j).`,
      )
    const side = sel.reason === 'missing_to' || sel.missingSide === 'to' ? 'to' : 'from',
      hop = side === 'to' ? toHop : fromHop
    return witnessFail(
      `${side}Hop "${hop.hopId}" has no succeeding exchange on "${edge.entityId}" ${hopDiag(hop, side)}${sel.reason === 'actor_discontinuity' ? ' [actor_discontinuity]' : ''}.`,
    )
  }
  const pair = {
      from: entriesById.get(sel.from.exchangeId)!,
      to: entriesById.get(sel.to.exchangeId)!,
    },
    { logicalFallback } = sel,
    toRawActor = actorOf(pair.to),
    toAuth = Boolean(toRawActor && !ANON_ACTOR_RE.test(toRawActor)),
    toFam = normRouteFam(pair.to.step.route ?? pair.to.step.pathAndQuery, edge.entityId)
  if (!succeeded(pair.from))
    return witnessFail(
      `fromHop "${fromHop.hopId}" exchange "${pair.from.exchangeId}" on "${edge.entityId}" did not succeed (protocol error/denial envelope).`,
    )
  if (toHop.hopId !== termHopId && !succeeded(pair.to))
    return witnessFail(
      `toHop "${toHop.hopId}" exchange "${pair.to.exchangeId}" on "${edge.entityId}" did not succeed (protocol error/denial envelope).`,
    )
  const hopExSet = new Set([...fromHop.exchangeIds, ...toHop.exchangeIds])
  const toUsesNewCap =
    (pair.to.consumedCapabilities ?? []).some(c => dagDerivedCaps.has(c)) ||
    (pair.to.cryptoAttestations ?? []).some(x => dagDerivedCaps.has(x.derivedFromCapabilityId)) ||
    Boolean(toRawActor && dagDerivedCaps.has(toRawActor))
  // Sibling is untouched when no succeeding state-changing exchange on it may precede the ablation: only one the ablation
  // provably completed before (host-order.ts; a straddle, malformed span or missing timestamp counts as touched) is exempt.
  const touchedBefore = (eid: string, ab: HostTranscriptEntry) =>
    [...entriesById.values()].some(
      e =>
        e.exchangeId !== ab.exchangeId &&
        is2xx(e.step.status) &&
        !stepReadsState(e.step) &&
        !strictlyBeforeByHostOrder(clockArmOf(ab), clockArmOf(e), legacyClockStrictlyBefore) &&
        entryMatchesEntity(e, eid),
    )
  // BH50: the ablation is the toHop's own operation (method, non-auth query, decoded op), as in selectAblationControls.
  const opMismatch = (ab: HostTranscriptEntry): boolean =>
    ab.step.method.toUpperCase() !== pair.to.step.method.toUpperCase() ||
    canonicalNonAuthQuery(ab.step.pathAndQuery ?? ab.step.route) !==
      canonicalNonAuthQuery(pair.to.step.pathAndQuery ?? pair.to.step.route) ||
    !protocolOperationsAgree(decodeEntryRequest(ab), decodeEntryRequest(pair.to), ab, pair.to)
  const principalErr = (ab: HostTranscriptEntry): string | null => {
    const abId = ab.exchangeId,
      abRaw = actorOf(ab)
    if (abRaw?.startsWith('cap:') && abRaw !== toRawActor && !isLoginCap(abRaw))
      return `Ablation "${abId}" uses unbound capability credential "${abRaw}" [actor_mismatch].`
    // BH50: no unlabeled exemption; an anon 401 is no principal denial
    if (!toUsesNewCap && toAuth && !sameCredIdentity(ab, pair.to))
      return `Ablation "${abId}" actor "${abRaw ?? 'anon'}" mismatches toHop actor "${toRawActor}" [actor_mismatch].`
    // An anonymous toHop's ablation must also be anonymous: a credentialed denial never proves the anon read depends on fromHop.
    if (!toUsesNewCap && !toAuth && abRaw && !ANON_ACTOR_RE.test(abRaw))
      return `Ablation "${abId}" actor "${abRaw}" mismatches anonymous toHop actor "${toRawActor ?? 'anon'}" [actor_mismatch].`
    return null
  }
  let validAblation: HostTranscriptEntry | null = null
  const diags: string[] = []
  for (const abId of edge.ablationExchangeIds) {
    if (hopExSet.has(abId))
      return witnessFail(
        `Ablation exchange "${abId}" cannot reuse a hop exchange [hop_exchange_reuse].`,
      )
    const ab = entriesById.get(abId)!,
      st = ab.step.status,
      denied = typeof st === 'number' && ABLATION_DENIED_STATUSES.has(st)
    const ablParity = evaluateOriginParity(ab, pair.to)
    if (!ablParity.ok) {
      diags.push(`${abId}: ${ablParity.rejectedBy}`)
      continue
    }
    if (ab.cleanSession === false)
      return witnessFail(
        `Ablation exchange "${abId}" had cleanSession=false (session/entity already mutated); run the ablation control BEFORE Hop "${fromHop.hopId}" or on a fresh untouched sibling entity (pass entityId).`,
      )
    if (ablationCustodyOf(ab, pair.to, custodyOf) === 'poisoned')
      return witnessFail(
        `Ablation exchange "${abId}" or its toHop ran on a host-attested poisoned session [session_poisoned].`,
      )
    if (typeof st === 'number' && st >= 500)
      return witnessFail(`Ablation exchange "${abId}" returned server error ${st} [status=5xx].`)
    if (is2xx(st)) {
      // 2xx passes only via a host-proven pre-mutation denial (evidenceRole is worker-supplied), bound like a cited
      // denial (BH70: decoded operation and principal); an unbound candidate is excluded and selection retried.
      const excludedIds = new Set(hopExSet)
      let pre: HostTranscriptEntry | null = null
      while (
        (pre = findPreMutationDeniedControl({
          citedTwoXx: ab,
          mutationEx: pair.from,
          toEx: pair.to,
          entityId: edge.entityId,
          entriesById: entriesById,
          excludedIds,
          toUsesNewCap,
          normRouteFam,
          sameCredIdentity,
          isLoginCap,
          canonicalNonAuthQuery,
          custodyOf,
        })) &&
        (opMismatch(pre) || principalErr(pre))
      )
        excludedIds.add(pre.exchangeId)
      if (pre) {
        validAblation = pre
        continue
      }
      return witnessFail(
        `Ablation control "${abId}" succeeded (${st}) [status=2xx]; Hop j is not dependent on Hop i.`,
      )
    }
    const credited = creditsCleanAblation(ab, pair.to, custodyOf)
    const labeled =
      credited && (ab.step.arm === 'control' || ab.replayAttempt === 'ablation_control')
    const sameRouteFam =
      Boolean(toFam) &&
      normRouteFam(ab.step.route ?? ab.step.pathAndQuery, ab.entityId ?? edge.entityId) === toFam
    if (logicalFallback ? !sameRouteFam : !entryMatchesEntity(ab, edge.entityId) && !sameRouteFam) {
      diags.push(
        `${abId}: route_family_mismatch (entity and toHop route family "${toFam || 'none'}" unmatched)`,
      )
      continue
    }
    if (opMismatch(ab)) {
      diags.push(`${abId}: operation_mismatch (method/query/decoded operation differ from toHop)`)
      continue
    }
    if (!labeled) {
      // unlabeled clean-session denial: sound only before Hop i ran or on a host-bound untouched sibling; never 2xx/dirty/mutated
      const before = strictlyBeforeByHostOrder(
        clockArmOf(ab),
        clockArmOf(pair.from),
        legacyClockStrictlyBefore,
      )
      const sibling = Boolean(
        ab.entityId &&
        ab.entityId.trim().toLowerCase() !== edge.entityId.trim().toLowerCase() &&
        !touchedBefore(ab.entityId, ab),
      )
      if (!credited || !denied || !(before || sibling)) {
        diags.push(
          `${abId}: unlabeled_control (cleanSession=${ab.cleanSession ?? 'unset'}, status=${st ?? 'null'}, beforeFromHop=${before}, untouchedSibling=${sibling}; pass role: "control")`,
        )
        continue
      }
    }
    const sib404 = logicalFallback
      ? cleanExactPath(ab.step.pathAndQuery ?? ab.step.route ?? '') !==
        cleanExactPath(pair.to.step.pathAndQuery ?? pair.to.step.route ?? '')
      : !entryMatchesEntity(ab, edge.entityId)
    if (
      isPreCreationNonexistenceControl(
        ab,
        sib404 ? ab.entityId : edge.entityId,
        entriesById.values(),
        sib404,
      )
    ) {
      diags.push(
        `${abId}: pre_creation_nonexistence_404 (404 not provably after the in-chain creation of the entity, or an untouched sibling without a prior 2xx sighting)`,
      )
      continue
    }
    const actorErr = principalErr(ab)
    if (actorErr) return witnessFail(actorErr)
    if (denied) validAblation = ab
    else diags.push(`${abId}: status=${st ?? 'null'} not a denial (401/403/404/409/412/422)`)
  }
  if (!validAblation)
    return witnessFail(
      `state_transition_binding on "${edge.entityId}" lacks a passing clean-session ablation control [${diags.join('; ') || 'no ablationExchangeIds cited'}].`,
    )
  const roErr = verifyReadOnlyStateTransitionGuard(
    pair,
    edge.entityId,
    validAblation,
    logicalFallback,
  )
  if (roErr) return witnessFail(roErr)
  const fromPath = cleanExactPath(pair.from.step.pathAndQuery ?? pair.from.step.route ?? ''),
    fromEid = pair.from.entityId ?? edge.entityId,
    hostBefore = hostBeforeOf(entriesById.values()),
    statePrecondition =
      [409, 412, 422].includes(validAblation.step.status ?? 0) &&
      (sameCredIdentity(pair.from, pair.to) || sameAccount(pair.from, pair.to)) &&
      !hasDeniedControlFor(
        pair.from,
        [...entriesById.values()]
          .filter(
            e =>
              creditsClean(e, custodyOf) &&
              sameCredIdentity(e, pair.from) &&
              hostBefore(e, pair.from) &&
              (cleanExactPath(e.step.pathAndQuery ?? e.step.route ?? '') === fromPath ||
                (Boolean(fromEid) && entryMatchesEntity(e, fromEid))),
          )
          .map(e => e.exchangeId),
        entriesById,
      ) // R4-H-6: a same-credential or same-canonical-account own-workflow 409/412/422 precondition is not an authorization flip
  return witnessOk('state_transition_binding verified with clean-session ablation control.', {
    entityId: edge.entityId,
    fromExchangeId: pair.from.exchangeId,
    toExchangeId: pair.to.exchangeId,
    ablationExchangeId: validAblation.exchangeId,
    ablationStatus: validAblation.step.status,
    ...(statePrecondition
      ? { bindingMode: 'state_precondition' }
      : logicalFallback
        ? { bindingMode: 'logical_key_ablation' }
        : {}),
  })
}

/**
 * Guard `state_transition_binding` against bogus read-only `GET -> GET` claims.
 * Requires `fromHop` to be state-mutating (`!stepMayReadState(fromEx)`: an `unknown` effect is no write), allowing read-only
 * `fromEx` ONLY for (a) cache-priming `GET -> mutating POST/PUT/PATCH/DELETE`, OR (b) strict
 * parent-resource open `GET /r/:id -> GET /r/:id/<subresource>` with literal entityId match and
 * strictly pre-`fromEx` non-query-tampered ablation control.
 */
export function verifyReadOnlyStateTransitionGuard(
  pair: { from: HostTranscriptEntry; to: HostTranscriptEntry },
  entityId: string,
  validAblation: HostTranscriptEntry,
  logicalFallback: boolean,
): string | null {
  // c60-dcb4c49ebf: veto polarity over the full step (target included): only a provable write escapes the guard.
  if (!stepMayReadState(pair.from.step) || !stepMayReadState(pair.to.step)) return null
  const fromPath = cleanExactPath(pair.from.step.route ?? pair.from.step.pathAndQuery)
  const toPath = cleanExactPath(pair.to.step.route ?? pair.to.step.pathAndQuery)
  const strictParentSubresource = Boolean(fromPath && toPath && toPath.startsWith(`${fromPath}/`))
  const literalBoth =
    !logicalFallback &&
    entryMatchesEntity(pair.from, entityId) &&
    entryMatchesEntity(pair.to, entityId)
  const abPreFrom = strictlyBeforeByHostOrder(
    clockArmOf(validAblation),
    clockArmOf(pair.from),
    legacyClockStrictlyBefore,
  )
  const abSameQuery =
    canonicalNonAuthQuery(validAblation.step.pathAndQuery ?? validAblation.step.route) ===
    canonicalNonAuthQuery(pair.to.step.pathAndQuery ?? pair.to.step.route)
  if (strictParentSubresource && literalBoth && abPreFrom && abSameQuery) return null
  return `state_transition_binding requires a state-mutating fromHop (read-only ${pair.from.step.method} -> ${pair.to.step.method} cannot establish a state transition).`
}

// --- Pre-mutation baseline vs. post-mutation readback -------------------------------------------------------------

const isJsonResponseMediaType = (e: HydratableEntry): boolean => {
  for (const [k, v] of Object.entries(e.step.responseHeaders ?? {})) {
    if (k.trim().toLowerCase() !== 'content-type' || typeof v !== 'string') continue
    const mime = v.split(';', 1)[0]!.trim().toLowerCase()
    if (mime === 'application/json' || mime.endsWith('+json')) return true
  }
  return false
}
const isFlightResponseMediaType = (e: HydratableEntry): boolean =>
  isFlightMediaType(e.step.responseHeaders)
/** True when a JSON slice loses wire information (repeated key, IEEE-754 lossy numeral, or cut/over-cap). */
const isLossyJsonDoc = (doc: string): boolean => {
  const wj = parseWireJsonText(doc)
  return (
    wj.kind === 'duplicate_key' ||
    (wj.kind === 'unique' && wj.exactNumerals.size > 0) ||
    (wj.kind === 'invalid_or_truncated' && wj.reason !== 'malformed')
  )
}
/** Raw per-frame texts of a WS / Socket.IO `{ textFrames: [...] }` envelope (`null` otherwise). */
const wsTextFramesOf = (v: unknown): readonly string[] | null => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null
  const keys = Object.keys(v)
  if (keys.length !== 1 || keys[0] !== 'textFrames') return null
  const frames = (v as { textFrames?: unknown }).textFrames
  return Array.isArray(frames) && frames.length > 0 && frames.every(f => typeof f === 'string')
    ? (frames as string[])
    : null
}
/** True when a single WS frame (or newline-joined multi-frame NDJSON text) contains lossy/repeated-key JSON. */
function hasLossyWsText(text: string): boolean {
  const doc = text.trim()
  if (doc.startsWith('{') || doc.startsWith('[')) {
    const wj = parseWireJsonText(doc)
    if (wj.kind === 'unique') return wj.exactNumerals.size > 0
    if (wj.kind === 'duplicate_key' || wj.reason !== 'malformed') return true
  }
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if ((line.startsWith('{') || line.startsWith('[')) && isLossyJsonDoc(line)) return true
  }
  return false
}
/**
 * Split an Engine.IO / Socket.IO response into packets (`null` on broken v3 length framing), matching `socketio.ts`:
 * WS upgrades (`101`) split on `\n` only; HTTP polling splits by v3 `<len>:` or v4 `\x1e` (never `\n`, so a newline
 * before a JSON event array never hides the payload from lossless decoding).
 */
function splitSocketIoPackets(body: string, isUpgrade: boolean): string[] | null {
  if (isUpgrade) return body.split('\n')
  let i = 0
  while (i < body.length && body[i]! >= '0' && body[i]! <= '9') i += 1
  if (i > 0 && body[i] === ':') {
    const out: string[] = []
    let p = 0
    while (p < body.length) {
      let d = p
      while (d < body.length && body[d]! >= '0' && body[d]! <= '9') d += 1
      const len = Number(body.slice(p, d))
      if (
        d === p ||
        body[d] !== ':' ||
        !Number.isSafeInteger(len) ||
        len <= 0 ||
        d + 1 + len > body.length
      )
        return null
      out.push(body.slice(d + 1, d + 1 + len))
      p = d + 1 + len
    }
    return out
  }
  return body.split('\x1e')
}
function hasLossySocketIoPackets(packets: readonly string[]): boolean {
  for (const part of packets) {
    if (part[0] !== '4') continue
    let j = 2
    if (part[1] === '5' || part[1] === '6') {
      const dash = part.indexOf('-', j)
      if (dash < 0) return true
      j = dash + 1
    }
    if (part[j] === '/') {
      const comma = part.indexOf(',', j)
      if (comma < 0) continue
      j = comma + 1
    }
    while (j < part.length && part[j]! >= '0' && part[j]! <= '9') j += 1
    const rest = part.slice(j).trim()
    if (rest !== '' && isLossyJsonDoc(rest)) return true
  }
  return false
}
/**
 * R3-05: embedded JSON inside framed non-single-JSON transports (Flight rows, multi-frame WS NDJSON / `{ textFrames }`,
 * Socket.IO polling or WS packets) must also decode losslessly — a repeated key (incl. escape collisions), lossy
 * numeral, or cut stream fails closed instead of falling through to `JSON.parse` inside the protocol codec.
 */
function hasLossyFramedJson(
  transport: string,
  e: HydratableEntry,
  res: { readonly body?: string; readonly json: unknown },
): boolean {
  const body = typeof res.body === 'string' ? res.body : undefined
  if (transport === 'next-action' || isFlightResponseMediaType(e)) {
    if (res.json !== undefined || body === undefined) return false
    const { rows, truncated } = readFlightRows(body)
    if (truncated) return true
    for (const { payload, text } of rows) {
      if (text !== undefined || !payload) continue
      const c = payload[0]!
      if (
        (c === '{' || c === '[' || c === '-' || (c >= '0' && c <= '9')) &&
        isLossyJsonDoc(payload)
      )
        return true
    }
    return false
  }
  const textFrames = wsTextFramesOf(res.json)
  if (transport === 'ws') {
    if (textFrames !== null) return textFrames.some(hasLossyWsText)
    return res.json === undefined && body !== undefined && hasLossyWsText(body)
  }
  if (transport === 'socketio') {
    const st = foldStatus(e.step.status)
    const isUpgrade = st.kind === 'ambiguous' && st.band === 'informational'
    if (isUpgrade && textFrames !== null) return hasLossySocketIoPackets(textFrames)
    if (res.json !== undefined || body === undefined) return false
    const packets = splitSocketIoPackets(body, isUpgrade)
    return packets === null || hasLossySocketIoPackets(packets)
  }
  return false
}
/**
 * R3-05: complete host-observed state fingerprint (`null` when absent, broker-cut via `x-kovo-truncated` / declared
 * `Content-Length` mismatch in the sealed view, or a truncated/invalid/repeated-key/lossy-numeral JSON response body).
 */
const observedStateFp = (e: HydratableEntry): string | null => {
  const res = wireResponse(e)
  if (res === UNREAD) return null
  return readbackStateFingerprint({ ...res, responseHeaders: e.step.responseHeaders ?? null })
}
/**
 * QA-03AAD72E4 Ask 2a: the readback's persisted delta against every earlier same-route/method/actor 2xx baseline (any
 * request body; BH50 review: the veto reads the body-blind route set, so a re-worded same read still proves zero delta).
 * An unfingerprintable or broker-cut readback or baseline is `absent`, so the fold fails closed to `unproven`, never a delta.
 */
function routeBaselineDelta(
  rb: HydratableEntry,
  termEx: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  fp: (e: HydratableEntry) => string | null = observedStateFp,
): PersistedDelta {
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById, fp)
  return persistedDeltaOf(
    observedOrAbsent(b?.rbFp, 'readback_state_unobserved'),
    (b?.routeBaselines ?? []).map(f => observedOrAbsent(f, 'baseline_state_unobserved')),
  )
}
/** True when an earlier same-route/method/actor 2xx readback (any request body) has IDENTICAL normalized state (zero persisted delta). */
export function isZeroDeltaPostMutationReadback(
  rb: HydratableEntry,
  termEx: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  // R3-05 P0 dd156a7955: veto polarity, zero when ANY reading of the readback equals ANY reading of a baseline (a
  // repeated key fingerprints `null`, so its last-wins / first-wins readings are compared instead of lapsing the veto).
  return (
    routeBaselineDelta(rb, termEx, entriesById).kind === 'zero' ||
    readingStateFps(rb).some(
      s =>
        routeBaselineDelta(rb, termEx, entriesById, e =>
          e.exchangeId === rb.exchangeId || readingStateFps(e).includes(s) ? s : null,
        ).kind === 'zero',
    )
  )
}
/**
 * R3-05 P0 dd156a7955 (veto polarity): every state fingerprint a client may read off `e`'s recorded body. A repeated key
 * fingerprints `null` (no one state), so its recorded `json` and the wire codec's last-wins / first-wins readings each
 * fingerprint instead, beside the exact text of any unread body captured whole (a callback-wrapped document): two
 * byte-identical answers serve one state, whatever it says. The document such a callback is called with fingerprints as
 * the bare one would, so a fresh request id inside it is no change. Any other body is its one `readbackStateFingerprint`.
 */
function readingStateFps(e: HydratableEntry): string[] {
  const { json, body } = e.step
  const fp = readbackStateFingerprint(e.step)
  if (fp !== null) return [fp]
  if (typeof body !== 'string' || readBodyJson(e.step).kind !== 'unread') return []
  const wj = parseWireJsonText(body.trim())
  const arg = parseWireJsonText(body.slice(body.indexOf('(') + 1, body.lastIndexOf(')')).trim())
  const whole = !carriesBrokerCutMark(e.step.responseHeaders) && responseDigestText(e) !== null
  return [
    ...(whole ? [`raw:${body}`] : []),
    ...[
      ...(json !== undefined ? [json] : []),
      ...(wj.kind === 'duplicate_key' ? [wj.lastWins, wj.firstWins] : []),
      ...(whole && arg.kind === 'unique' ? [arg.value] : []),
    ].flatMap(v => readbackStateFingerprint({ json: v }) ?? []),
  ]
}
const resourcePathOf = (e: HydratableEntry): string =>
  normalizeGuardPath(e.step.pathAndQuery ?? e.step.route)
/** Both requests decode as REST: the path names the resource (a single endpoint's path names every operation). */
const restPair = (a: HydratableEntry, b: HydratableEntry): boolean =>
  [a, b].every(e => {
    const d = decodedRequest(e)
    return d?.transport === 'rest' && d.opId !== OVERSIZED_OP_ID // an over-budget or unread body is unobserved
  })
/**
 * R3-05 #34 decoy-anchor guard: a refused (non-2xx, or a 2xx folding to a refusal: `succeeded`) probe mutation on the readback's exact resource at or before the readback means the
 * direct mutation path was denied. Unless the 2xx terminal anchor is itself a mutation of that exact resource through each refused
 * operation (BH86: off REST, the same request by `sameImpactTarget`, since every mutation of a single GraphQL / JSON-RPC endpoint shares its path), the
 * readback is not attributable to the anchor (a decoy 2xx probe elsewhere) and must be bracketed by a host-observed pre-probe baseline delta.
 */
export function isRefusedMutationReadbackUnattributed(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  const rbPath = resourcePathOf(rb)
  if (!rbPath || !isFiniteTs(rb.timestampMs)) return false
  const anchoredBy = (m: HydratableEntry): boolean =>
    succeeded(termEx) &&
    resourcePathOf(termEx) === rbPath &&
    stepMutatesState(termEx.step) &&
    originsAgree(termEx, rb) &&
    (restPair(termEx, m) || sameImpactTarget(bindingStep(termEx), bindingStep(m)))
  const unanchored = [...entriesById.values()].some(
    m =>
      m.exchangeId !== rb.exchangeId &&
      m.exchangeId !== termEx.exchangeId &&
      m.step.arm === 'probe' &&
      !succeeded(m) &&
      !stepReadsState(m.step) &&
      !strictlyBeforeByHostOrder(clockArmOf(rb), clockArmOf(m), legacyClockStrictlyBefore) &&
      originsAgree(m, rb) &&
      resourcePathOf(m) === rbPath &&
      !anchoredBy(m),
  )
  return unanchored && !hasBracketingBaselineDelta(rb, termEx, entriesById, observedStateFp)
}
/**
 * Records of a JSON value (objects with >= `min` scalar entries) as `[key, value]` entry sets; `null` when the walk ran
 * out. `identified`: only flat records (no nested object or array value, so never a response envelope) carrying an
 * identifier-shaped string (one with a digit), so shared envelope or status scalars alone never form a record.
 */
function scalarRecords(json: unknown, identified: boolean, min = 2): Array<Set<string>> | null {
  const out: Array<Set<string>> = []
  const onObjectEnd = (obj: Record<string, unknown>): void => {
    const all = Object.entries(obj),
      entries = all.filter(([, v]) => v !== null && typeof v !== 'object')
    if (
      entries.length >= min &&
      (!identified ||
        (entries.length === all.filter(([, v]) => v !== null).length &&
          entries.some(([, v]) => typeof v === 'string' && /\d/.test(v))))
    )
      out.push(new Set(entries.map(kv => JSON.stringify(kv))))
  }
  return walkJsonBounded(
    json,
    leafVisitor(() => undefined, { onObjectEnd }),
  ).kind === 'complete'
    ? out
    : null
}

/** Protocol-decoded request of an exchange, decoded from its wire body (`null` when the body is unread: fail closed). */
function decodedRequest(e: HydratableEntry) {
  const t = e.step,
    w = wireRequest(e)
  if (w === UNREAD) return null
  return decodeProtocolRequest({
    origin: e.origin,
    method: t.method,
    path: t.pathAndQuery ?? t.route ?? '/',
    headers: t.requestHeaders ?? undefined,
    body: w.text || undefined,
  })
}

function responseTransport(e: HydratableEntry): string {
  const req = decodedRequest(e)
  if (req !== null) return req.transport
  if (isFlightResponseMediaType(e)) return 'next-action'
  return e.step.method.toUpperCase() === 'WS' ? 'ws' : 'rest'
}

/**
 * QA-61AB3307A n10: the recorded response body as the binding relations read it. Wire text wins over the pre-parsed
 * record (a last-wins parse that hides a repeated key and rounds a numeral the double cannot carry), and a JSON document
 * (or framed Flight / WS / `{ textFrames }` / Socket.IO payload) decodes through the lossless wire decoder: a repeated
 * key, an IEEE-754 lossy numeral, or a broker-cut / EOF-cut / over-ceiling document is `UNREAD`, so a hidden
 * contradicting value or two aliased ids never bind (fail closed). A response kept only pre-parsed reads as that record
 * unless its envelope was cut or carries lossy framed text.
 */
function wireResponse(
  e: HydratableEntry,
  knownTransport?: string,
): { body?: string; json: unknown } | typeof UNREAD {
  const t = e.step
  if (carriesBrokerCutMark(e.step.responseHeaders)) return UNREAD
  let res: { body?: string; json: unknown }
  if (typeof t.body !== 'string') {
    if (t.json !== undefined && responseDigestText(e) === null) return UNREAD
    res = { json: t.json }
  } else {
    if (responseDigestText(e) === null) return UNREAD // broker-cut envelope
    if (t.body === '') {
      res = { body: '', json: undefined }
    } else {
      const doc = t.body.trim()
      if (!doc.startsWith('{') && !doc.startsWith('[')) {
        if (isJsonResponseMediaType(e)) {
          const wj = parseWireJsonText(doc)
          if (wj.kind !== 'unique' || wj.exactNumerals.size > 0) return UNREAD
          res = { body: t.body, json: wj.value }
        } else {
          res = { body: t.body, json: undefined }
        }
      } else {
        const wj = parseWireJsonText(doc)
        switch (wj.kind) {
          case 'unique':
            if (wj.exactNumerals.size > 0) return UNREAD
            res = { body: t.body, json: wj.value }
            break
          case 'duplicate_key':
            return UNREAD
          case 'invalid_or_truncated':
            if (
              wj.reason !== 'malformed' ||
              isJsonResponseMediaType(e) ||
              hasDuplicateJsonKeyInRaw(t.body)
            )
              return UNREAD
            res = { body: t.body, json: undefined }
            break
          default:
            throw new TypeError(`state-witness: unhandled wire JSON ${JSON.stringify(wj)}`)
        }
      }
    }
  }
  const transport = knownTransport ?? responseTransport(e)
  return hasLossyFramedJson(transport, e, res) ? UNREAD : res
}

/** Protocol-decoded response data of an exchange (the GraphQL `data`, Flight data row, or REST JSON body). */
function decodedResponseData(e: HydratableEntry): unknown {
  const req = decodedRequest(e)
  if (req === null) return UNREAD
  const res = wireResponse(e, req.transport)
  if (res === UNREAD) return UNREAD // an unread request or response decodes no response data
  return decodeProtocolResponse(req, {
    status: e.step.status ?? 0,
    headers: e.step.responseHeaders ?? undefined,
    ...res,
  }).dataPayload
}
/** `scalarRecords` of the decoded response data; `null` when its request is unread or the walk ran out. */
function responseRecords(e: HydratableEntry, identified: boolean, min = 2) {
  const data = decodedResponseData(e)
  return data === UNREAD ? null : scalarRecords(data, identified, min)
}

const NO_ATTESTED: ReadonlySet<string> = new Set()
const bindingStep = (e: HydratableEntry) => ({
  ...e.step,
  actor: { handle: e.step.actor.handle ?? null },
})
/**
 * The same principal was denied (403) the readback's exact request before the terminal and was not granted it again
 * before the terminal: a denied -> granted flip the terminal accounts for. Every exchange shares the terminal's origin; the
 * request is the same ImpactStep target (`sameImpactTarget`: exact path and query, operation, arguments and payload) with
 * the same request-shaping headers, so a tenant or role selector, or another body, never explains the flip. A flip
 * witnesses the principal's own authority changing, never a foreign object (`isCrossTenantCls`): it binds only when an
 * upstream hop of the same principal (never the terminal itself) lifted a boundary after the denial (that identical write
 * was itself denied 403 to the principal before it succeeded, so a token refresh, step-up or context switch never
 * explains the flip) and emitted a capability the chain consumed, and no other principal wrote between the denial and
 * the readback (another actor's grant would explain it).
 */
function deniedBeforeTerminal(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  isCrossTenantCls: boolean,
  before: HostBefore,
): boolean {
  if (isCrossTenantCls || !isFiniteTs(rb.timestampMs)) return false
  const who = (e: HydratableEntry) => e.actorPersona ?? e.step.actor.handle ?? null,
    shaping = (e: HydratableEntry): string =>
      JSON.stringify(
        Object.entries(e.step.requestHeaders ?? {})
          .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as const)
          .filter(
            ([k]) => !isPrincipalCredentialHeader(k, NO_ATTESTED) && !isVolatileTransportHeader(k),
          )
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      )
  const sameOp = (p: HydratableEntry): boolean =>
    who(p) !== null &&
    who(p) === who(rb) &&
    originsAgree(p, termEx) &&
    sameImpactTarget(bindingStep(p), bindingStep(rb)) &&
    shaping(p) === shaping(rb)
  const all = [...entriesById.values()],
    ops = all.filter(p => before(p, termEx) && sameOp(p)),
    // A regrant vetoes unless provably after the terminal: one sent before it but completed after (straddling) may
    // have been served before it.
    regrants = all.filter(
      g =>
        g.exchangeId !== termEx.exchangeId &&
        g.exchangeId !== rb.exchangeId &&
        isOk(g.step.status) &&
        !before(termEx, g) &&
        sameOp(g),
    ),
    consumed = new Set(all.flatMap(e => e.consumedCapabilities ?? [])),
    writes = (w: HydratableEntry) => succeeded(w) && !isReadMethod(w.step.method)
  // C60 (QA :533): every window is host custody order. A credit needs each arm provably in order; a regrant or another
  // principal's write vetoes unless it provably precedes the denial (or follows the readback), so an unstamped,
  // equal-timestamp or straddling hop keeps the veto. Another principal's write vetoes whatever its status: a 3xx /
  // 5xx write may persist.
  return (
    originsAgree(rb, termEx) &&
    ops.some(
      d =>
        isForbidden(d.step.status) &&
        !regrants.some(g => !before(g, d)) &&
        all.some(
          w =>
            w.exchangeId !== termEx.exchangeId &&
            writes(w) &&
            who(w) === who(rb) &&
            before.within(d, w, termEx) &&
            (w.emittedCapabilities ?? []).some(cap => consumed.has(cap)) &&
            all.some(
              l =>
                isForbidden(l.step.status) &&
                who(l) === who(w) &&
                before(l, w) &&
                sameImpactTarget(bindingStep(l), bindingStep(w)) &&
                shaping(l) === shaping(w),
            ),
        ) &&
        !all.some(
          w =>
            !isReadMethod(w.step.method) && who(w) !== who(rb) && !before(w, d) && !before(rb, w),
        ),
    )
  )
}

const pathSegs = (p: string): string[] => p.split('/').filter(Boolean)
/** A path segment that addresses an object: a route-family `:id` slot or a digit-bearing segment other than a version. */
const isIdSegment = (seg: string, famSeg: string | undefined): boolean =>
  famSeg === ':id' || (/\d/.test(seg) && !/^v\d+$/i.test(seg))
const splitTarget = (e: HydratableEntry): [string, string] => {
  const [path = '', query = ''] = (e.step.pathAndQuery ?? e.step.route ?? '')
    .split('#', 1)[0]!
    .split('?')
  return [path, query]
}
/** Scalar `[key, value]` leaves of `json`; `null` when the bounded walk did not see all of it (callers fail closed). */
function scalarArgs(json: unknown): Array<[string, string]> | null {
  const records = scalarRecords(json, false, 1)
  if (records === null) return null
  return records.flatMap(r =>
    [...r].map(kv => (JSON.parse(kv) as [string, unknown]).map(String) as [string, string]),
  )
}

/**
 * `[key, value]` request arguments of an exchange outside its path: its query and its request-body scalar leaves.
 * `null` when the request body exhausted the bounded walk: unseen arguments are never treated as absent.
 */
function requestArgs(e: HydratableEntry): Array<[string, string]> | null {
  const w = wireRequest(e)
  if (w === UNREAD) return null // an unread body may carry arguments the walk never sees
  const body = scalarArgs(w.json)
  return body === null ? null : [...new URLSearchParams(splitTarget(e)[1]).entries(), ...body]
}

/**
 * The object a REST terminal addresses: the deepest concrete id segment of its path (a route-family `:id` slot or any
 * digit-bearing segment other than a version, which `routeFamily` keeps literal when short or dashed), and its request
 * arguments (every query value and every request-body scalar together), which bind as well since a path id may be an
 * enclosing scope. `null` when its path does not align with its route
 * family or the deepest id has more than one segment below it (fail closed).
 */
function terminalObjectRefs(t: HydratableEntry): {
  readonly pathId: string | undefined
  readonly idAt: number
  readonly below: number
  readonly args: Array<[string, string]>
} | null {
  const path = splitTarget(t)[0]
  const tf = pathSegs(routeFamily(path)),
    tr = pathSegs(path.replace(/\/{2,}/g, '/'))
  if (tr.length !== tf.length) return null
  const idAt = tr.findLastIndex((seg, i) => isIdSegment(seg, tf[i]))
  // More than one segment below the deepest id (`/teams/team_1/projects/apollo/settings`) may hold a digit-free object
  // slug, so that id is never taken for the object (fail closed).
  if (idAt >= 0 && tr.length - 1 - idAt > 1) return null
  const pathId = idAt >= 0 ? tr[idAt] : undefined
  // Arguments the bounded walk did not see may address the object: fail closed.
  const args = requestArgs(t)
  if (args === null) return null
  return { pathId, idAt, below: idAt >= 0 ? tr.length - 1 - idAt : 0, args }
}

/**
 * The readback names path object `id`: as its own path segment at the id's position in the terminal path, or, for a
 * distinctive id (4+ characters with a non-digit), anywhere in its path or request arguments, or in the response of a
 * read of an ancestor collection (never an unrelated feed that merely mentions the object). A short
 * or all-digit id never binds through a page number, count or total that equals it, and a readback holding another value
 * in that slot (a sibling such as a fork or reply) never binds through a response that mentions the id.
 */
function referencesPathObject(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  id: string,
  ancestor: boolean,
): boolean {
  const at = pathSegs(splitTarget(termEx)[0]).lastIndexOf(id),
    rbPath = pathSegs(splitTarget(rb)[0])
  if (at >= 0 && rbPath[at] === id) return true
  // Another value in the id's slot under the same prefix reads a sibling object, whatever its response mentions.
  const termPath = pathSegs(splitTarget(termEx)[0])
  if (at >= 0 && rbPath.length > at && termPath.slice(0, at).every((seg, i) => seg === rbPath[i]))
    return false
  if (id.length < 4 || !/\D/.test(id)) return false
  return (
    rbPath.includes(id) ||
    (requestArgs(rb)?.some(([, v]) => v === id) ?? false) ||
    (ancestor && entryMatchesEntity(rb, id))
  )
}

/**
 * The readback is consistent with an argument-addressed terminal (no path id: query values and body scalars, which mix
 * the object's address with written values): no argument key appears in the readback's request or response records with
 * another value (`project_id=hermes` never reads `project_id=apollo`, whatever the value's shape), and (`needsNaming`,
 * when no path id names the object) the readback either names every argument value in its own request or returns a
 * record carrying every argument pair. A readback whose request arguments or response exhausted the bounded walk is never
 * consistent: an unseen remainder may contradict the terminal's arguments (fail closed).
 */
function isConsistentWithArguments(
  rb: HydratableEntry,
  termArgs: ReadonlyArray<[string, string]>,
  needsNaming: boolean,
  rbArgs: ReadonlyArray<[string, string]> | null = requestArgs(rb),
): boolean {
  const rbRecords = responseRecords(rb, false, 1)
  if (rbArgs === null || rbRecords === null) return false
  const records = rbRecords.map(
    r =>
      new Map(
        [...r].map(kv => (JSON.parse(kv) as [string, unknown]).map(String) as [string, string]),
      ),
  )
  const contradicts = (pairs: Iterable<[string, string]>) =>
    [...pairs].some(([k, v]) => termArgs.some(([tk, tv]) => tk === k && tv !== v))
  if (contradicts(rbArgs) || records.some(r => contradicts(r))) return false
  if (!needsNaming) return true
  const named = new Set([...pathSegs(splitTarget(rb)[0]), ...rbArgs.map(([, v]) => v)])
  return (
    termArgs.every(([, v]) => named.has(v)) ||
    records.some(r => termArgs.every(([k, v]) => r.get(k) === v))
  )
}

/**
 * Decoded protocol operation arguments of an exchange as `[key, value]` scalar leaves (GraphQL variables, RPC params);
 * `null` when they exhausted the bounded walk.
 */
const operationArgs = (e: HydratableEntry): Array<[string, string]> | null => {
  const d = decodedRequest(e)
  return d === null ? null : scalarArgs(d.args)
}

/**
 * The readback names, in its own path or request arguments, an identifier the terminal's response returned, so a read of
 * another record that merely mentions a created entity never stands in for reading it.
 */
function namesReturnedIdInRequest(rb: HydratableEntry, termEx: HydratableEntry): boolean {
  const returned = new Set(
    (responseRecords(termEx, false, 1) ?? [])
      .flatMap(r => [...r].map(kv => (JSON.parse(kv) as [string, unknown])[1]))
      .filter((v): v is string => typeof v === 'string' && v.length >= 4 && /\d/.test(v)),
  )
  // Unseen request arguments name nothing here, so the readback stays unbound (fail closed).
  return [...pathSegs(splitTarget(rb)[0]), ...(requestArgs(rb) ?? []).map(([, v]) => v)].some(v =>
    returned.has(v),
  )
}

/**
 * The terminal's decoded response returned a record identified by path id `id` (2+ scalar entries, one of them `id`)
 * and the readback's decoded response holds a record carrying every scalar entry of it: the same object observed.
 */
const terminalRecordsOf = (termEx: HydratableEntry, id: string): Array<Set<string>> =>
  (responseRecords(termEx, false) ?? []).filter(r =>
    [...r].some(kv => (JSON.parse(kv) as [string, unknown])[1] === id),
  )
/** The terminal's decoded response returned a record identified by path id `id`: the server confirmed its object. */
const terminalReturnedRecordOf = (termEx: HydratableEntry, id: string): boolean =>
  terminalRecordsOf(termEx, id).length > 0

function returnsTerminalRecord(rb: HydratableEntry, termEx: HydratableEntry, id: string): boolean {
  const owned = terminalRecordsOf(termEx, id),
    read = responseRecords(rb, false) ?? []
  return owned.some(tr => read.some(r => [...tr].every(kv => r.has(kv))))
}

/**
 * Object binding of a readback to a REST terminal: `isReadbackBoundToTarget` (route family or entity reference) with
 * every other sealed request plane bound (`readbackPlanesBind`, c60-96d53360f6 G4: origin, selector headers and, for
 * the terminal's own actor, every cookie and credential by value) AND the
 * readback references the object the terminal addressed, so a same-family read of another object (another path id,
 * query value or body argument, of any shape) or an ancestor read (`GET /api/v1`, an enclosing team) never binds; a
 * read of an entity the terminal itself created (`isReadbackOfNewlyCreatedEntity`, named in the readback's own request)
 * still binds. A terminal with no path id binds only reads of its own route family or a child of it. Non-REST terminals
 * keep the entity-reference relation of `isReadbackBoundToTarget` (never by endpoint path) with no decoded operation
 * argument contradicted.
 */
function isReadbackOnTerminalObject(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  const principal = rb.step.actor.handle === termEx.step.actor.handle ? 'same' : 'other'
  if (!isReadbackBoundToTarget(rb, termEx) || !readbackPlanesBind(rb, termEx, principal))
    return false
  const termReq = decodedRequest(termEx)
  if (termReq === null) return false // an unread terminal body names no object
  if (termReq.transport !== 'rest') {
    const termArgs = operationArgs(termEx)
    // Operation arguments the bounded walk did not see may name another object: fail closed.
    if (termArgs === null) return false
    return (
      termArgs.length === 0 || isConsistentWithArguments(rb, termArgs, false, operationArgs(rb))
    )
  }
  if (
    isReadbackOfNewlyCreatedEntity(rb, termEx, entriesById) &&
    namesReturnedIdInRequest(rb, termEx)
  )
    return true
  const refs = terminalObjectRefs(termEx)
  if (refs === null) return false
  const rf = pathSegs(routeFamily(splitTarget(rb)[0])),
    tf = pathSegs(routeFamily(splitTarget(termEx)[0])),
    ancestor = rf.length < tf.length && rf.every((seg, i) => seg === tf[i])
  // A path id may be an enclosing scope (`/orgs/org_b7/settings?project_id=...`), so request arguments always bind too:
  // the readback must name them unless the terminal's own response confirmed the path id as its object, and always for
  // a read of an ancestor route (it reads the scope, not necessarily the object).
  // A segment below the path id may be the object's own slug (`/repos/acme42/apollo`) rather than a sub-action
  // (`/orders/ord_1/settle`); the path cannot tell them apart, so an ancestor read of such a terminal binds only when the
  // terminal itself returned the path-id record and the readback returns that same record.
  if (
    refs.pathId !== undefined &&
    ancestor &&
    refs.below > 0 &&
    !returnsTerminalRecord(rb, termEx, refs.pathId)
  )
    return false
  // The object may be a tuple of path ids or slugs (`/projects/apollo/labels/L`): every terminal segment at or above the
  // path id that the readback also holds must be identical, so `/projects/hermes/labels/L` never binds.
  const rbRaw = pathSegs(splitTarget(rb)[0]),
    termRaw = pathSegs(splitTarget(termEx)[0])
  if (
    refs.pathId !== undefined &&
    termRaw.some((seg, i) => i <= refs.idAt && i < rbRaw.length && rbRaw[i] !== seg)
  )
    return false
  // A readback id segment deeper than the terminal's path id addresses a more specific object (the path id was a scope):
  // it binds only when that id is one the terminal's arguments named.
  if (
    refs.pathId !== undefined &&
    rbRaw.some(
      (seg, i) => i > refs.idAt && isIdSegment(seg, rf[i]) && !refs.args.some(([, v]) => v === seg),
    )
  )
    return false
  if (refs.pathId !== undefined)
    return (
      referencesPathObject(rb, termEx, refs.pathId, ancestor) &&
      isConsistentWithArguments(
        rb,
        refs.args,
        refs.args.length > 0 && (ancestor || !terminalReturnedRecordOf(termEx, refs.pathId)),
      )
    )
  // No path id names the object (a digit-free slug may): only a read of the terminal's own route family or a child of it
  // can address it, never an ancestor collection.
  if (rf.length < tf.length || tf.some((seg, i) => seg !== rf[i])) return false
  return refs.args.length === 0 || isConsistentWithArguments(rb, refs.args, true)
}

/**
 * A `json:` state fingerprint with every number masked, plus its numeric leaves in walk order: equal masks mean the
 * same numeric slots, so leaves align by index. Each leaf keeps its nearest key and, for a direct object entry, the
 * identifier-shaped strings of that object (`isIdSegment`). `null` when not JSON or past the bounded walk (fail closed).
 */
function quantityLeaves(fp: string | null | undefined) {
  if (!fp?.startsWith('json:')) return null
  const json: unknown = JSON.parse(fp.slice(5))
  const nums: Array<{ key: string; value: number; ids: readonly string[] }> = [],
    open: Array<Record<string, unknown>> = []
  let direct: Record<string, unknown> | undefined
  const visitor = leafVisitor(
    (value, key) => {
      const ids = Object.values(direct ?? {}).filter(
        (v): v is string => typeof v === 'string' && isIdSegment(v, undefined),
      )
      if (typeof value === 'number') nums.push({ key, value, ids })
      direct = undefined
    },
    {
      skipObject: obj => {
        open.push(obj) // never pruned: tracks the enclosing object of each direct numeric entry
        return false
      },
      onEntry: (_k, v) => ((direct = typeof v === 'number' ? open.at(-1) : undefined), 'descend'),
      onObjectEnd: () => void open.pop(),
    },
  )
  if (walkJsonBounded(json, visitor).kind !== 'complete') return null
  return { mask: JSON.stringify(json, (_k, v: unknown) => (typeof v === 'number' ? 0 : v)), nums }
}
type QuantityLeaf = NonNullable<ReturnType<typeof quantityLeaves>>['nums'][number]
/**
 * H3-B: exchange `w` addressed a numeric leaf on the wire: its request or protocol arguments carry the leaf's key, its
 * path or arguments carry an identifier of the leaf's own record (a transfer naming both accounts, a credit on
 * `/orders/1042`), a numeric argument of it has the magnitude the leaf moved by (`delta`, `null` when unknown: a
 * negative withdrawal minting its amount), or its response returned `value` under the key.
 */
function addressesQuantity(
  w: HydratableEntry,
  leaf: QuantityLeaf,
  value: number,
  delta: number | null,
): boolean {
  const args = [...(requestArgs(w) ?? []), ...(operationArgs(w) ?? [])]
  const movedBy = (v: string): boolean =>
    delta !== null &&
    delta !== 0 &&
    String(Number(v)) === v &&
    Math.abs(Number(v)) === Math.abs(delta)
  return (
    args.some(([k, v]) => k === leaf.key || leaf.ids.includes(v) || movedBy(v)) ||
    pathSegs(splitTarget(w)[0]).some(seg => leaf.ids.includes(seg)) ||
    (responseRecords(w, false, 1) ?? []).some(rec => rec.has(JSON.stringify([leaf.key, value])))
  )
}
/**
 * BH70: an aggregate quantity read (a balance) changed only numbers against every same-request baseline, so a nonce,
 * a text page or a profile field another hop rewrote never counts. H3-B (R3-05): every moved number is one the terminal
 * addressed on the wire (`addressesQuantity`), and no two aligned same-route pre-terminal baselines disagree on it
 * unless a recorded 2xx write that addressed it sits between them in host order (an unordered pair fails closed): a
 * counter that moves on its own (a view count, a quota) never binds a 2xx no-op terminal. Structural wire binding
 * only: no key-name vocabulary.
 */
function isAggregateQuantityDelta(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): boolean {
  // Fingerprint by exchange id (observed state only), so each baseline's entry stays addressable.
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById, e =>
    observedStateFp(e) === null ? null : e.exchangeId,
  )
  const state = (id: string | null) => {
    const e = id === null ? undefined : entriesById.get(id)
    const q = e ? quantityLeaves(observedStateFp(e)) : null
    return e && q ? { e, ...q } : null
  }
  const r = state(b?.rbFp ?? null)
  if (!b || !r || b.baselines.length === 0) return false
  const aligned = (id: string | null) => {
    const q = state(id)
    return q?.mask === r.mask ? q : null
  }
  const pres = b.baselines.map(aligned)
  if (pres.some(p => p === null)) return false
  const route = b.routeBaselines.flatMap(id => aligned(id) ?? [])
  const at = (q: NonNullable<typeof r>, i: number) => q.nums[i]?.value
  const writeBetween = (p: NonNullable<typeof r>, q: NonNullable<typeof r>, i: number): boolean =>
    before(p.e, q.e) &&
    [...entriesById.values()].some(
      w =>
        succeeded(w) &&
        stepMutatesState(w.step) &&
        before.within(p.e, w, q.e) &&
        addressesQuantity(w, q.nums[i]!, at(q, i)!, at(q, i)! - at(p, i)!),
    )
  const drifts = (i: number): boolean =>
    route.some((p, j) =>
      route
        .slice(j + 1)
        .some(q => at(p, i) !== at(q, i) && !writeBetween(p, q, i) && !writeBetween(q, p, i)),
    )
  const moved = r.nums.flatMap((n, i) => (pres.some(p => at(p!, i) !== n.value) ? [i] : []))
  // The terminal's delta is defined only against one agreed same-request baseline value.
  const deltaAt = (i: number): number | null => {
    const v = new Set(pres.map(p => at(p!, i)))
    return v.size === 1 ? r.nums[i]!.value - [...v][0]! : null
  }
  return (
    moved.length > 0 &&
    moved.every(
      i => addressesQuantity(termEx, r.nums[i]!, r.nums[i]!.value, deltaAt(i)) && !drifts(i),
    )
  )
}
/**
 * C-BIND-2C: a post-mutation readback witnesses the terminal only through a host-observed relation to it: object binding
 * on the terminal's addressed object (`isReadbackOnTerminalObject`, the readback half of the `bindEvidence` `delta`
 * dimension), outside cross-tenant classes a same-route pre-terminal baseline delta of an aggregate quantity read
 * (BH70 `isAggregateQuantityDelta`: the economic families witness a balance read this way and verify it in their own
 * oracle; any other moved read, an ancestor route's included, binds only through object binding), the same
 * principal's denied -> granted flip on the readback's exact request, or the terminal's own protocol-decoded response
 * returning the readback's identified flat record (every scalar entry of it is an entry of one identified flat terminal
 * record) carrying a `[key, value]` entry the terminal's request wrote, so shared response metadata never binds. A
 * capability the terminal emitted and the readback consumed is no relation on its own: any token the ack returned (a
 * rotated CSRF value) can be sealed and presented on an unrelated public feed, so it binds only through the relations
 * above.
 */
function isReadbackBoundToTerminal(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  isCrossTenantCls: boolean,
  before: HostBefore,
): boolean {
  if (
    isReadbackOnTerminalObject(rb, termEx, entriesById) ||
    (!isCrossTenantCls &&
      hasBracketingBaselineDelta(rb, termEx, entriesById, observedStateFp) &&
      isAggregateQuantityDelta(rb, termEx, entriesById, before)) ||
    deniedBeforeTerminal(rb, termEx, entriesById, isCrossTenantCls, before)
  )
    return true
  if (!originsAgree(rb, termEx)) return false
  const termBody = wireRequest(termEx),
    returned = responseRecords(termEx, true),
    read = responseRecords(rb, true),
    written = new Set(
      termBody === UNREAD
        ? []
        : (scalarRecords(termBody.json, false, 1)?.flatMap(r => [...r]) ?? []),
    )
  return Boolean(
    returned &&
    read?.some(
      r =>
        [...r].some(kv => written.has(kv)) && returned.some(tr => [...r].every(kv => tr.has(kv))),
    ),
  )
}

/**
 * First valid post-mutation readback with a non-zero persisted delta; `rejectedZeroDelta` when only zero-delta candidates
 * exist. Fails closed without a timestamped 2xx terminal anchor, and never accepts a refused-mutation readback a decoy
 * anchor cannot account for. C-BIND-2C: the readback must be bound to the terminal (`isReadbackBoundToTerminal`); an
 * unrelated later read never witnesses that the target changed.
 */
export function selectVerifiedPostMutationReadback<T extends HydratableEntry>(
  postChainIds: readonly string[],
  termEx: T | undefined,
  ...rest: ReadbackSelectors<T>
): { postMutRb: T | undefined; rejectedZeroDelta: boolean } {
  const admission = termEx && succeeded(termEx) ? 'served_2xx' : 'refused'
  return selectReadback(admission, postChainIds, termEx, ...rest)
}
/** `entriesById`, `isCrossTenantCls`, `isOwnTenantOnly`, `hasEntryBody`, `isStubEntry`. */
type ReadbackSelectors<T extends HydratableEntry> = [
  entriesById: ReadonlyMap<string, T>,
  isCrossTenantCls: boolean,
  isOwnTenantOnly: (e: T) => boolean,
  hasEntryBody: (e: T) => boolean,
  isStubEntry: (e: T) => boolean,
]
/**
 * S1-RK1: how the terminal anchors a readback. `served_2xx`: a whole 2xx; `committed_prg_or_500`: a mutating write
 * answered by a PRG or a `500` (`isCommittedNonSuccessShape`), admitted ONLY through a `nonzero` delta (never
 * `no_baseline`) against baselines every one of which completed before the write was sent (the pre-write state was
 * observed absent the readback's), with no other possibly-committed write overlapping the baseline -> readback window.
 */
type TerminalAdmission = 'served_2xx' | 'committed_prg_or_500' | 'refused'
const terminalAdmissionOf = (e: HydratableEntry): TerminalAdmission =>
  succeeded(e) ? 'served_2xx' : isCommittedNonSuccessShape(e) ? 'committed_prg_or_500' : 'refused'
/** A write refused on the wire (an integer `4xx`, a timeout aside): it committed nothing. */
const refusedWrite = ({ step: { status } }: HydratableEntry): boolean =>
  typeof status === 'number' &&
  status >= 400 &&
  status <= 499 &&
  status !== HTTP_REQUEST_TIMEOUT &&
  status !== HTTP_CLIENT_CLOSED
/**
 * The answer shows the write is over: a whole `2xx` or a redirect. A `202 Accepted` queues the effect (as may an item of a
 * `207`), and a `5xx` or a missing answer (a gateway that stopped waiting) leaves the upstream running: it may land later.
 * So may a `2xx` whose capture was cut (a progress stream the host stopped reading): its end was never seen.
 */
const settledWrite = (m: HydratableEntry): boolean => {
  const { status, body, responseHeaders } = m.step
  if (foldStatus(status).kind === 'redirect') return true
  if (!isWholeOkStatus(status) || status === HTTP_ACCEPTED) return false
  return (
    !carriesBrokerCutMark(responseHeaders) && (body === undefined || responseDigestText(m) !== null)
  )
}
/** One resource path names the other's resource or encloses it (an object and its settings). */
const nestedPaths = (a: HydratableEntry, b: HydratableEntry): boolean => {
  const x = pathSegs(resourcePathOf(a)),
    y = pathSegs(resourcePathOf(b))
  return x.slice(0, y.length).every((seg, i) => seg === y[i])
}
/**
 * The baselines contradict the answer of an earlier write `m`: on the terminal's resource it may have sent the value of a
 * credited delta pair in any encoding (`requestSends`: a form, text or patch document too), yet no baseline serves it.
 * Whatever its status said (a `200` or `303` may acknowledge a queued job), its effect may still land and explain the
 * readback, unless a later settled write of that key replaced it before every baseline.
 */
function leavesDeltaOutstanding(
  m: HydratableEntry,
  rb: HydratableEntry,
  termEx: HydratableEntry,
  baselines: readonly HydratableEntry[],
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): boolean {
  if (!nestedPaths(m, termEx)) return false
  const replaced = (kv: string): boolean => {
    const pair = parseWireJsonText(kv)
    if (pair.kind !== 'unique' || !Array.isArray(pair.value)) return false
    const [key, value] = pair.value.map(String)
    return [...entriesById.values()].some(
      n =>
        n.exchangeId !== termEx.exchangeId &&
        !isReadMethod(n.step.method) &&
        nestedPaths(n, termEx) &&
        succeeded(n) &&
        settledWrite(n) &&
        before(m, n) &&
        baselines.every(b => before(n, b)) &&
        (requestArgs(n) ?? []).some(([k, v]) => k === key && v !== value),
    )
  }
  return writtenFirstSeen(rb, termEx, baselines).some(kv => requestSends(m, kv) && !replaced(kv))
}
/**
 * S1-RK1 write exclusivity: every other non-read exchange (any arm; a refused `4xx` aside) settled before every baseline
 * was sent or was sent after the readback completed (an unordered one fails closed). An answer received before the
 * baselines is not enough: an effect still pending then lands after them (`settledWrite`, `leavesDeltaOutstanding`).
 */
const soleWriter = (
  rb: HydratableEntry,
  termEx: HydratableEntry,
  baselines: readonly HydratableEntry[],
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): boolean =>
  [...entriesById.values()].every(
    m =>
      m.exchangeId === rb.exchangeId ||
      m.exchangeId === termEx.exchangeId ||
      (stepReadsState(m.step) && isReadMethod(m.step.method)) ||
      refusedWrite(m) ||
      before(rb, m) ||
      (settledWrite(m) &&
        baselines.every(b => before(m, b)) &&
        !leavesDeltaOutstanding(m, rb, termEx, baselines, entriesById, before)),
  )
/** S1-RK1: the route delta over baselines each sealed before the write (any other baseline is `absent`: unproven). */
function preWriteDelta(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): { readonly delta: PersistedDelta; readonly baselines: readonly HydratableEntry[] } {
  const baselines: HydratableEntry[] = []
  const fp = (x: HydratableEntry): string | null => {
    if (x.exchangeId === rb.exchangeId) return observedStateFp(x)
    baselines.push(x)
    return before(x, termEx) ? observedStateFp(x) : null
  }
  return { delta: routeBaselineDelta(rb, termEx, entriesById, fp), baselines }
}
/** A dotted-decimal IPv4 address (RFC 3986 `IPv4address`: four octets, no leading zero). */
const isIpv4 = (text: string): boolean => {
  const octets = text.split('.')
  return octets.length === 4 && octets.every(o => String(Number(o)) === o && Number(o) <= 255)
}
/**
 * The committed write as its object binding reads it: a request header the readback does not send and whose every listed
 * value is an IPv4 literal (`x-forwarded-for: 127.0.0.1`) names the client, never the object. A tenant host or a device
 * may be an IPv4 literal too, so the header leaves only when the wire shows it lifted a refusal: the same actor's same
 * request without it was denied (401 / 403) before the write. Any other header stays.
 */
function withoutClientAddress<T extends HydratableEntry>(
  termEx: T,
  rb: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): T {
  const namesOf = (e: HydratableEntry): Set<string> =>
    new Set(Object.keys(e.step.requestHeaders ?? {}).map(k => k.trim().toLowerCase()))
  const who = (e: HydratableEntry) => e.actorPersona ?? e.step.actor.handle ?? null
  const sent = namesOf(rb),
    all = Object.entries(termEx.step.requestHeaders ?? {}),
    kept = all.filter(
      ([k, v]) => sent.has(k.trim().toLowerCase()) || !v.split(',').every(a => isIpv4(a.trim())),
    )
  if (kept.length === all.length) return termEx
  const write = { ...termEx, step: { ...termEx.step, requestHeaders: Object.fromEntries(kept) } }
  const dropped = [...namesOf(termEx)].filter(k => !namesOf(write).has(k))
  const lifted = [...entriesById.values()].some(
    d =>
      (foldStatus(d.step.status).kind === 'unauthenticated' || isForbidden(d.step.status)) &&
      who(d) === who(termEx) &&
      before(d, termEx) &&
      originsAgree(d, termEx) &&
      dropped.every(k => !namesOf(d).has(k)) &&
      sameImpactTarget(bindingStep(d), bindingStep(write)) &&
      readbackPlanesBind(d, write, 'same'),
  )
  return lifted ? write : termEx
}
/**
 * S1-RK1 pre-baseline absence, beside the object binding (`isReadbackBoundToTerminal`): the scalar `[key, value]` pairs
 * the readback serves that the committed write's own request wrote and no pre-write baseline served (an unread request,
 * readback or baseline binds nothing).
 */
function writtenFirstSeen(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  baselines: readonly HydratableEntry[],
): string[] {
  const body = wireRequest(termEx)
  const read = responseRecords(rb, false, 1),
    prior = baselines.map(b => responseRecords(b, false, 1))
  if (body === UNREAD || read === null || prior.some(r => r === null)) return []
  const written = new Set(scalarRecords(body.json, false, 1)?.flatMap(r => [...r]) ?? [])
  const seen = new Set(prior.flatMap(r => r ?? []).flatMap(r => [...r]))
  return read.flatMap(r => [...r].filter(kv => written.has(kv) && !seen.has(kv)))
}
/**
 * c60-e4f5019ac5 / c60-885e3de94c: a readback is a proven read. An arm or evidence-role label vouches only for a WS frame
 * received with no request text; any other `unknown` effect may echo its own write (only `isPostBodyRead` credits a `POST`).
 */
const mayServeReadback = (e: HydratableEntry): boolean => {
  if (stepReadsState(e.step)) return true
  if (e.step.arm !== 'control' && e.step.evidenceRole !== 'post_chain_readback') return false
  const sent = e.step.method.toUpperCase() === 'WS' ? wireRequest(e) : UNREAD
  return sent !== UNREAD && sent.text.trim() === ''
}
/**
 * The reader's own request may carry the value of `[key, value]` entry `kv`, case-folded: as a path segment, query or
 * body argument (a string value anywhere inside one), a body member name, or inside any body string (an embedded
 * statement). An unread, non-JSON (form, text) or over-budget body may send anything (fail closed).
 */
function requestSends(e: HydratableEntry, kv: string): boolean {
  const w = wireRequest(e),
    args = requestArgs(e),
    pair = parseWireJsonText(kv)
  if (w === UNREAD || typeof w.json === 'string' || args === null) return true
  if (pair.kind !== 'unique' || !Array.isArray(pair.value)) return true
  const v: unknown = pair.value[1],
    want = String(v).toLowerCase()
  const carries = (text: string, inside: boolean): boolean =>
    inside ? text.toLowerCase().includes(want) : text.toLowerCase() === want
  if ([...pathSegs(resourcePathOf(e)), ...args.flat()].some(s => carries(s, typeof v === 'string')))
    return true
  let sent = false
  const see = (leaf: unknown): void => {
    sent ||= carries(String(leaf), typeof leaf === 'string')
  }
  const onEntry = (key: string): 'descend' => {
    see(key)
    return 'descend'
  }
  return walkJsonBounded(w.json, leafVisitor(see, { onEntry })).kind !== 'complete' || sent
}
/**
 * recall-e95226b824: a REST `POST` is classed a write, yet `POST /tables/:id/query` reads. Its label is no proof, so it is
 * credited as a readback only on a delta its own request cannot explain: the same actor's identical request succeeded
 * before the terminal without a pair the terminal wrote, it now serves that pair, and that value is nowhere in the
 * request (c60-e4f5019ac5: a control-arm write echoes its own mutation). No other write may overlap the
 * baseline -> readback window, and every later repeat of the request serves the same state (one that moves is no read).
 * pmr-5e58d6124afa: a value-free toggle meets all of that by flipping the object itself, so the request must first be
 * seen to leave the state alone: two host-ordered baselines, every baseline serving one state. A repeat after the
 * readback is no such proof (a `POST` that advances to a final state repeats it), nor is a `202 Accepted` anywhere among
 * them: it queues an effect that may land after both baselines, so an unchanged answer never shows a read.
 */
function isPostBodyRead(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): boolean {
  if (rb.step.arm !== 'control' && rb.step.evidenceRole !== 'post_chain_readback') return false
  if (rb.step.method.toUpperCase() !== 'POST' || decodedRequest(rb)?.transport !== 'rest')
    return false
  const who = (e: HydratableEntry) => e.actorPersona ?? e.step.actor.handle ?? null
  const repeats = [...entriesById.values()].filter(
    e =>
      e.exchangeId !== rb.exchangeId &&
      e.exchangeId !== termEx.exchangeId &&
      who(e) !== null &&
      who(e) === who(rb) &&
      sameImpactTarget(bindingStep(e), bindingStep(rb)) &&
      readbackPlanesBind(rb, e, 'same'),
  )
  const baselines = repeats.filter(e => before(e, termEx)),
    state = observedStateFp(rb)
  const prior = baselines[0] ? observedStateFp(baselines[0]) : null
  if (prior === null || state === null) return false
  if (!baselines.some(a => baselines.some(b => before(a, b)))) return false
  if ([rb, ...repeats].some(e => e.step.status === HTTP_ACCEPTED)) return false
  const stable = repeats.every(e =>
    baselines.includes(e)
      ? succeeded(e) && observedStateFp(e) === prior
      : before(termEx, e) && observedStateFp(e) === state,
  )
  const others = new Map([...entriesById].filter(([, e]) => !repeats.includes(e)))
  return (
    stable &&
    soleWriter(rb, termEx, baselines, others, before) &&
    writtenFirstSeen(rb, termEx, baselines).some(kv => !requestSends(rb, kv))
  )
}
/**
 * Veto polarity: `e` names itself a write (a non-`POST` write verb, a GraphQL mutation document). Any other `POST` (a
 * registered document id, a server action, an RPC call) hides whether it reads, so it never does.
 */
const declaresWrite = (e: HydratableEntry): boolean =>
  stepMutatesState(e.step) &&
  (e.step.method.toUpperCase() !== 'POST' || decodedRequest(e)?.transport === 'graphql')
/**
 * R3-05 (zero-delta veto only, never a delta or credit): an exchange of unproven effect, not provably after the terminal,
 * already served this actor the readback's exact state on the same method and target. `routeBaselineDelta` folds proven
 * reads alone, so an owner reading by registered id both before and after a no-op write had no baseline at all. The target
 * and actor compare normalized, as that fold does (a trailing slash or reordered query is the same read), and a
 * repeated-key body compares by each of its readings (`readingStateFps`).
 */
const repeatsOpaqueBaseline = (
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
  before: HostBefore,
): boolean => {
  const states = readingStateFps(rb)
  const targetOf = (e: HydratableEntry): string =>
    `${normalizeGuardPath(splitTarget(e)[0])}?${canonicalNonAuthQuery(e.step.pathAndQuery ?? e.step.route)}`
  const actorOf = (e: HydratableEntry): string =>
    (e.actorPersona ?? e.step.actor.handle ?? '').trim().toLowerCase()
  return (
    states.length > 0 &&
    [...entriesById.values()].some(
      b =>
        b.exchangeId !== rb.exchangeId &&
        b.exchangeId !== termEx.exchangeId &&
        succeeded(b) &&
        !before(termEx, b) &&
        actorOf(b) === actorOf(rb) &&
        b.step.method.toUpperCase() === rb.step.method.toUpperCase() &&
        targetOf(b) === targetOf(rb) &&
        originsAgree(b, rb) &&
        !declaresWrite(b) &&
        readingStateFps(b).some(s => states.includes(s)),
    )
  )
}
function selectReadback<T extends HydratableEntry>(
  admission: TerminalAdmission,
  postChainIds: readonly string[],
  termEx: T | undefined,
  ...[
    entriesById,
    isCrossTenantCls,
    isOwnTenantOnly,
    hasEntryBody,
    isStubEntry,
  ]: ReadbackSelectors<T>
): { postMutRb: T | undefined; rejectedZeroDelta: boolean } {
  if (!termEx || admission === 'refused' || !isFiniteTs(termEx.timestampMs))
    return { postMutRb: undefined, rejectedZeroDelta: false }
  const strict = admission === 'committed_prg_or_500'
  const before = hostBeforeOf(entriesById.values())
  let sawZeroDelta = false
  for (const id of postChainIds) {
    const e = entriesById.get(id)
    if (!e || e.exchangeId === termEx.exchangeId || !succeeded(e)) continue
    // C60: a readback sent with the terminal (equal timestamp, no host order) or completing before it is no post-mutation read.
    if (!before(termEx, e)) continue
    if (!hasEntryBody(e) || (isCrossTenantCls && isOwnTenantOnly(e))) continue
    if (repeatsOpaqueBaseline(e, termEx, entriesById, before)) {
      sawZeroDelta = true
      continue
    }
    const pre = strict ? preWriteDelta(e, termEx, entriesById, before) : null
    const delta = pre?.delta ?? routeBaselineDelta(e, termEx, entriesById)
    switch (delta.kind) {
      case 'zero':
        sawZeroDelta = true
        continue
      case 'unproven': // QA-03AAD72E4: an absent readback or baseline state is never a persisted delta.
        continue
      case 'no_baseline': // S1-RK1: a committed non-success write never anchors a baseline-free readback.
        if (strict) continue
        break
      case 'nonzero':
        break
      default:
        return unreachableDelta(delta)
    }
    // Credit polarity only: the zero-delta veto above already read this candidate, whatever its state effect.
    if (!mayServeReadback(e) && !isPostBodyRead(e, termEx, entriesById, before)) continue
    if (pre !== null && !soleWriter(e, termEx, pre.baselines, entriesById, before)) continue
    // A pair the write sent names no object: an app that ignores the foreign selector stores it on the caller's own.
    if (pre !== null && writtenFirstSeen(e, termEx, pre.baselines).length === 0) continue
    const write = pre === null ? termEx : withoutClientAddress(termEx, e, entriesById, before)
    if (!isReadbackBoundToTerminal(e, write, entriesById, isCrossTenantCls, before)) continue
    if (isRefusedMutationReadbackUnattributed(e, termEx, entriesById)) continue
    if (!isStubEntry(e)) return { postMutRb: e, rejectedZeroDelta: false }
  }
  return { postMutRb: undefined, rejectedZeroDelta: sawZeroDelta }
}

function unreachableDelta(d: never): never {
  throw new TypeError(`state-witness: unhandled persisted delta ${JSON.stringify(d)}`)
}

// --- Readback independence: distinct cross-route export readback ------------------------------------------------

/** Minimal structural view of a readback / terminal exchange (compatible with `HostTranscriptEntry`). */
export interface ReadbackEntryLike {
  exchangeId: string
  origin?: string | null
  step: {
    method: string
    status?: number | null
    arm?: string | null
    route?: string | null
    pathAndQuery?: string | null
    requestJson?: unknown
    requestHeaders?: Readonly<Record<string, string>> | null
  }
}
const ROUTE_PREFIX_SEG_RE =
  /^(?:api|v\d{1,3}(?:[._-]\d{1,3})?(?:[-_]?(?:alpha|beta|rc)\d*)?|rest|public|internal|external|edge|gateway|graphql|scim)$/
/** Exact path segment naming a tenant-scope collection; single home for the kernel and composite terminal. */
export const TENANT_SCOPE_PATH_NOUN_RE =
  /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const EXPORT_SEG_RE =
  /^(?:exports?|downloads?|archives?|dumps?|backups?|bundles?|snapshots?|tarballs?|zipballs?)$/
const EXPORT_EXT_RE = /\.(?:csv|tsv|zip|tar|tgz|gz|ndjson|jsonl|xlsx|parquet|sql|bak)$/

/** Lowercase, query/hash/authority-stripped, dot-normalized path segments (<= 3 percent-decode rounds). */
function pathSegmentsOf(e: ReadbackEntryLike): string[] {
  let raw = (e.step.pathAndQuery ?? e.step.route ?? '')
    .replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '')
    .split(/[?#]/, 1)[0]!
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(raw); i++) {
    try {
      raw = decodeURIComponent(raw)
    } catch {
      break
    }
  }
  const out: string[] = []
  for (const seg of raw.replace(/\\/g, '/').split('/')) {
    const s = seg.split(';', 1)[0]!.trim().toLowerCase()
    if (!s || s === '.') continue
    if (s === '..') out.pop()
    else out.push(s)
  }
  return out
}
/** First non-prefix, non-tenant-scope path segment: the top-level resource family (`/v1/orgs/org_b/projects/1/transfer` -> `projects`). */
function resourceRootOf(segs: readonly string[]): string {
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i]!
    if (ROUTE_PREFIX_SEG_RE.test(s)) continue
    if (TENANT_SCOPE_PATH_NOUN_RE.test(s) && i + 2 < segs.length) {
      i += 1
      continue
    }
    return s.replace(EXPORT_EXT_RE, '').replace(SEG_EXT_RE, '')
  }
  return ''
}
const isExportShaped = (segs: readonly string[]): boolean =>
  segs.some(
    s =>
      EXPORT_SEG_RE.test(s.replace(EXPORT_EXT_RE, '').replace(SEG_EXT_RE, '')) ||
      EXPORT_EXT_RE.test(s),
  )

/**
 * True when `rb` is a 2xx read on a different origin or a different top-level resource family than `term`. Unless
 * `requireExportShape` is false, the read must also be export/download/archive-shaped.
 */
export function isDistinctCrossRouteExportReadback(
  rb: ReadbackEntryLike | undefined,
  term: ReadbackEntryLike | undefined,
  requireExportShape = true,
): boolean {
  if (!rb || rb.exchangeId === term?.exchangeId) return false
  const st = rb.step.status
  // C60: an unread request body may be a read-only query: the undeclared-hop veto stands (fail closed). c60-dcb4c49ebf:
  // veto polarity over the full wire request (target, headers, body): only a provable write escapes it.
  const w = wireRequest(rb),
    reads =
      w === UNREAD ||
      stepMayReadState({
        method: rb.step.method,
        ...(rb.step.pathAndQuery ? { pathAndQuery: rb.step.pathAndQuery } : {}),
        ...(rb.step.requestHeaders ? { requestHeaders: rb.step.requestHeaders } : {}),
        requestBody: w.text,
      })
  // Veto polarity: any 2xx (a per-item `207` / `208` included); `Math.floor` keeps the raw-range reading of a fraction.
  if (typeof st !== 'number' || !isOk(Math.floor(st)) || !reads) return false
  const rbSegs = pathSegmentsOf(rb)
  if (requireExportShape && !isExportShaped(rbSegs)) return false
  // QA c60-d04255e722: no authoritative terminal exchange anchors no same-resource readback; fail closed.
  if (!term) return true
  const rbOrigin = rb.origin?.trim(),
    termOrigin = term.origin?.trim()
  if (rbOrigin && termOrigin && !originsAgree(rb, term)) return true
  const termSegs = pathSegmentsOf(term),
    rbRoot = resourceRootOf(rbSegs),
    termRoot = resourceRootOf(termSegs)
  return rbRoot || termRoot ? rbRoot !== termRoot : rbSegs.join('/') !== termSegs.join('/')
}

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface StateWitnessInput<T extends HydratableEntry> {
  readonly postChainReadbackIds: readonly string[]
  readonly termEx: T | undefined
  readonly entriesById: ReadonlyMap<string, T>
  readonly isCrossTenantCls: boolean
  readonly isOwnTenantOnly: (e: T) => boolean
  readonly hasEntryBody: (e: T) => boolean
  readonly isStubEntry: (e: T) => boolean
  /** The terminal itself is a read on a non-credential route: its own response is the observed state (no readback witness needed). */
  readonly terminalIsStateRead?: boolean
}
export interface StateWitnessVerdict<T extends HydratableEntry> {
  readonly invariant: 'state_witness'
  /** An independent post-mutation readback with a verified non-zero persisted delta exists. */
  readonly holds: boolean
  readonly reason: string | null
  readonly postMutRb: T | undefined
  readonly rejectedZeroDelta: boolean
}
/** Remediation reason when every post-chain readback shows zero persisted delta against its pre-chain baseline. */
export const ZERO_DELTA_READBACK_REASON =
  'terminal_impact_unproven: zero_delta_post_mutation_readback — post-chain readback state is identical to pre-chain baseline readback on the same route and actor.'

/** Invariant 2: before/after state-transition witness verdict for a composite terminal exchange. */
export function evaluateStateWitnessInvariant<T extends HydratableEntry>(
  input: StateWitnessInput<T>,
): StateWitnessVerdict<T> {
  if (input.terminalIsStateRead)
    return {
      invariant: 'state_witness',
      holds: false,
      reason:
        'terminal_impact_unproven: no independent post-mutation readback with a verified persisted delta.',
      postMutRb: undefined,
      rejectedZeroDelta: false,
    }
  const admission = input.termEx ? terminalAdmissionOf(input.termEx) : 'refused'
  if (!input.termEx || admission === 'refused' || !isFiniteTs(input.termEx.timestampMs)) {
    return {
      invariant: 'state_witness',
      holds: false,
      reason:
        'terminal_impact_unproven: terminal_probe_not_succeeded — post-mutation readback requires a timestamped 2xx terminal exchange.',
      postMutRb: undefined,
      rejectedZeroDelta: false,
    }
  }
  const { postMutRb, rejectedZeroDelta } = selectReadback(
    admission,
    input.postChainReadbackIds,
    input.termEx,
    input.entriesById,
    input.isCrossTenantCls,
    input.isOwnTenantOnly,
    input.hasEntryBody,
    input.isStubEntry,
  )
  const reason = postMutRb
    ? null
    : rejectedZeroDelta
      ? ZERO_DELTA_READBACK_REASON
      : 'terminal_impact_unproven: no independent post-mutation readback with a verified persisted delta.'
  return {
    invariant: 'state_witness',
    holds: Boolean(postMutRb),
    reason,
    postMutRb,
    rejectedZeroDelta,
  }
}
