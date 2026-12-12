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
import { foldStatus } from '../support/typed-outcome.ts'
import { isReadMethod, routeFamily, stepReadsState } from '../../oracle-invariants.ts'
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
  isReadbackBoundToTarget,
  isReadbackOfNewlyCreatedEntity,
  preProbeBaselineFingerprints,
} from './crypto-forgery.ts'
import { decodeEntryRequest, protocolOperationsAgree } from './victim-setup-idor.ts'
import { sameImpactTarget } from './impact-step-binding.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../support/request-credentials.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
/** Single pre-probe baseline-delta implementation (shared with v8-oracle-hydrate via crypto-forgery). */
export { hasBracketingBaselineDelta }
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  entryMatchesEntity,
  selectStateTransitionPair,
  type HydratableEntry,
} from '../../v8-oracle-hydrate.ts'

const ABLATION_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const SEG_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const isOk = is2xx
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
  const hopExSet = new Set([...fromHop.exchangeIds, ...toHop.exchangeIds])
  const toUsesNewCap =
    (pair.to.consumedCapabilities ?? []).some(c => dagDerivedCaps.has(c)) ||
    (pair.to.cryptoAttestations ?? []).some(x => dagDerivedCaps.has(x.derivedFromCapabilityId)) ||
    Boolean(toRawActor && dagDerivedCaps.has(toRawActor))
  // Sibling is untouched when no succeeding state-changing exchange on it precedes the ablation (missing timestamps count as touched).
  const touchedBefore = (eid: string, ab: HostTranscriptEntry) =>
    [...entriesById.values()].some(
      e =>
        e.exchangeId !== ab.exchangeId &&
        is2xx(e.step.status) &&
        !stepReadsState(e.step) &&
        (!isFiniteTs(e.timestampMs) ||
          !isFiniteTs(ab.timestampMs) ||
          e.timestampMs <= ab.timestampMs) &&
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
    const labeled =
      ab.cleanSession === true &&
      (ab.step.arm === 'control' || ab.replayAttempt === 'ablation_control')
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
      const before = isFiniteTs(ab.timestampMs) && ab.timestampMs < pair.from.timestampMs!
      const sibling = Boolean(
        ab.entityId &&
        ab.entityId.trim().toLowerCase() !== edge.entityId.trim().toLowerCase() &&
        !touchedBefore(ab.entityId, ab),
      )
      if (ab.cleanSession !== true || !denied || !(before || sibling)) {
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
    statePrecondition =
      [409, 412, 422].includes(validAblation.step.status ?? 0) &&
      (sameCredIdentity(pair.from, pair.to) || sameAccount(pair.from, pair.to)) &&
      !hasDeniedControlFor(
        pair.from,
        [...entriesById.values()]
          .filter(
            e =>
              e.cleanSession === true &&
              sameCredIdentity(e, pair.from) &&
              isFiniteTs(e.timestampMs) &&
              isFiniteTs(pair.from.timestampMs) &&
              (e.timestampMs < pair.from.timestampMs ||
                (e.timestampMs === pair.from.timestampMs &&
                  isFiniteTs(e.seq) &&
                  isFiniteTs(pair.from.seq) &&
                  e.seq < pair.from.seq)) &&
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
 * Requires `fromHop` to be state-mutating (`!stepReadsState(fromEx)`), allowing read-only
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
  const fromReads = stepReadsState(pair.from.step)
  if (!fromReads) return null
  const toReads = stepReadsState(pair.to.step)
  if (!toReads) return null
  const fromPath = cleanExactPath(pair.from.step.route ?? pair.from.step.pathAndQuery)
  const toPath = cleanExactPath(pair.to.step.route ?? pair.to.step.pathAndQuery)
  const strictParentSubresource = Boolean(fromPath && toPath && toPath.startsWith(`${fromPath}/`))
  const literalBoth =
    !logicalFallback &&
    entryMatchesEntity(pair.from, entityId) &&
    entryMatchesEntity(pair.to, entityId)
  const abPreFrom =
    isFiniteTs(validAblation.timestampMs) &&
    isFiniteTs(pair.from.timestampMs) &&
    validAblation.timestampMs < pair.from.timestampMs
  const abSameQuery =
    canonicalNonAuthQuery(validAblation.step.pathAndQuery ?? validAblation.step.route) ===
    canonicalNonAuthQuery(pair.to.step.pathAndQuery ?? pair.to.step.route)
  if (strictParentSubresource && literalBoth && abPreFrom && abSameQuery) return null
  return `state_transition_binding requires a state-mutating fromHop (read-only ${pair.from.step.method} -> ${pair.to.step.method} cannot establish a state transition).`
}

// --- Pre-mutation baseline vs. post-mutation readback -------------------------------------------------------------

/** True when an earlier same-route/method/actor 2xx readback (any request body) has IDENTICAL normalized state (zero persisted delta). */
export function isZeroDeltaPostMutationReadback(
  rb: HydratableEntry,
  termEx: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById)
  // BH50 review: a veto reads the body-blind route set; a cosmetically re-worded same read still proves zero delta.
  return Boolean(b && b.routeBaselines.includes(b.rbFp))
}
const resourcePathOf = (e: HydratableEntry): string =>
  normalizeGuardPath(e.step.pathAndQuery ?? e.step.route)
/** Both requests decode as REST: the path names the resource (a single endpoint's path names every operation). */
const restPair = (a: HydratableEntry, b: HydratableEntry): boolean =>
  [a, b].every(e => {
    const d = decodedRequest(e)
    return d.transport === 'rest' && d.opId !== OVERSIZED_OP_ID // an over-budget body is unobserved
  })
/**
 * R3-05 #34 decoy-anchor guard: a refused (non-2xx) probe mutation on the readback's exact resource at or before the readback means the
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
    resourcePathOf(termEx) === rbPath &&
    !stepReadsState(termEx.step) &&
    originsAgree(termEx, rb) &&
    (restPair(termEx, m) || sameImpactTarget(bindingStep(termEx), bindingStep(m)))
  const unanchored = [...entriesById.values()].some(
    m =>
      m.exchangeId !== rb.exchangeId &&
      m.exchangeId !== termEx.exchangeId &&
      m.step.arm === 'probe' &&
      !isOk(m.step.status) &&
      !stepReadsState(m.step) &&
      isFiniteTs(m.timestampMs) &&
      m.timestampMs <= rb.timestampMs! &&
      originsAgree(m, rb) &&
      resourcePathOf(m) === rbPath &&
      !anchoredBy(m),
  )
  return unanchored && !hasBracketingBaselineDelta(rb, termEx, entriesById)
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

/** Protocol-decoded request of an exchange. */
function decodedRequest(e: HydratableEntry) {
  const t = e.step
  return decodeProtocolRequest({
    origin: e.origin,
    method: t.method,
    path: t.pathAndQuery ?? t.route ?? '/',
    headers: t.requestHeaders ?? undefined,
    body: t.requestJson,
  })
}

/** Protocol-decoded response data of an exchange (the GraphQL `data`, Flight data row, or REST JSON body). */
function decodedResponseData(e: HydratableEntry): unknown {
  const t = e.step
  return decodeProtocolResponse(decodedRequest(e), {
    status: t.status ?? 0,
    headers: t.responseHeaders ?? undefined,
    body: t.body,
    json: t.json,
  }).dataPayload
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
): boolean {
  if (isCrossTenantCls || !isFiniteTs(rb.timestampMs)) return false
  const termTs = termEx.timestampMs!,
    rbTs = rb.timestampMs,
    who = (e: HydratableEntry) => e.actorPersona ?? e.step.actor.handle ?? null,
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
    isFiniteTs(p.timestampMs) &&
    p.timestampMs < termTs &&
    who(p) !== null &&
    who(p) === who(rb) &&
    originsAgree(p, termEx) &&
    sameImpactTarget(bindingStep(p), bindingStep(rb)) &&
    shaping(p) === shaping(rb)
  const all = [...entriesById.values()],
    ops = all.filter(sameOp),
    consumed = new Set(all.flatMap(e => e.consumedCapabilities ?? [])),
    writes = (w: HydratableEntry) => isOk(w.step.status) && !isReadMethod(w.step.method)
  return (
    originsAgree(rb, termEx) &&
    ops.some(
      d =>
        isForbidden(d.step.status) &&
        !ops.some(g => isOk(g.step.status) && g.timestampMs! > d.timestampMs!) &&
        all.some(
          w =>
            w.exchangeId !== termEx.exchangeId &&
            writes(w) &&
            who(w) === who(rb) &&
            w.timestampMs! > d.timestampMs! &&
            w.timestampMs! < termTs &&
            (w.emittedCapabilities ?? []).some(cap => consumed.has(cap)) &&
            all.some(
              l =>
                isForbidden(l.step.status) &&
                who(l) === who(w) &&
                isFiniteTs(l.timestampMs) &&
                l.timestampMs < w.timestampMs! &&
                sameImpactTarget(bindingStep(l), bindingStep(w)) &&
                shaping(l) === shaping(w),
            ),
        ) &&
        !all.some(
          w =>
            writes(w) &&
            who(w) !== who(rb) &&
            (!isFiniteTs(w.timestampMs) ||
              (w.timestampMs > d.timestampMs! && w.timestampMs < rbTs)),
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
  const body = scalarArgs(e.step.requestJson)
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
  const rbRecords = scalarRecords(decodedResponseData(rb), false, 1)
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
const operationArgs = (e: HydratableEntry): Array<[string, string]> | null =>
  scalarArgs(decodedRequest(e).args)

/**
 * The readback names, in its own path or request arguments, an identifier the terminal's response returned, so a read of
 * another record that merely mentions a created entity never stands in for reading it.
 */
function namesReturnedIdInRequest(rb: HydratableEntry, termEx: HydratableEntry): boolean {
  const returned = new Set(
    (scalarRecords(decodedResponseData(termEx), false, 1) ?? [])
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
  (scalarRecords(decodedResponseData(termEx), false) ?? []).filter(r =>
    [...r].some(kv => (JSON.parse(kv) as [string, unknown])[1] === id),
  )
/** The terminal's decoded response returned a record identified by path id `id`: the server confirmed its object. */
const terminalReturnedRecordOf = (termEx: HydratableEntry, id: string): boolean =>
  terminalRecordsOf(termEx, id).length > 0

function returnsTerminalRecord(rb: HydratableEntry, termEx: HydratableEntry, id: string): boolean {
  const owned = terminalRecordsOf(termEx, id),
    read = scalarRecords(decodedResponseData(rb), false) ?? []
  return owned.some(tr => read.some(r => [...tr].every(kv => r.has(kv))))
}

/**
 * Object binding of a readback to a REST terminal: `isReadbackBoundToTarget` (route family or entity reference) AND the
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
  if (!isReadbackBoundToTarget(rb, termEx)) return false
  if (decodedRequest(termEx).transport !== 'rest') {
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

/** Decoded JSON state with every number masked: equal masks mean the readback changed only quantities. */
const quantityMaskFp = (e: HydratableEntry): string | null => {
  const fp = readbackStateFingerprint(e.step.json, e.step.body)
  return fp?.startsWith('json:')
    ? JSON.stringify(JSON.parse(fp.slice(5)), (_k, v: unknown) => (typeof v === 'number' ? 0 : v))
    : null
}
/**
 * BH70: an aggregate quantity read (a balance) changed only numbers against every same-request baseline, so a nonce,
 * a text page or a profile field another hop rewrote never counts. Same single baseline selector, masked state slice.
 */
function isAggregateQuantityDelta(
  rb: HydratableEntry,
  termEx: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  const b = preProbeBaselineFingerprints(rb, termEx, entriesById, quantityMaskFp)
  return Boolean(b && b.baselines.length > 0 && b.baselines.every(fp => fp === b.rbFp))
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
): boolean {
  if (
    isReadbackOnTerminalObject(rb, termEx, entriesById) ||
    (!isCrossTenantCls &&
      hasBracketingBaselineDelta(rb, termEx, entriesById) &&
      isAggregateQuantityDelta(rb, termEx, entriesById)) ||
    deniedBeforeTerminal(rb, termEx, entriesById, isCrossTenantCls)
  )
    return true
  if (!originsAgree(rb, termEx)) return false
  const returned = scalarRecords(decodedResponseData(termEx), true),
    read = scalarRecords(decodedResponseData(rb), true),
    written = new Set(scalarRecords(termEx.step.requestJson, false, 1)?.flatMap(r => [...r]) ?? [])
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
  entriesById: ReadonlyMap<string, T>,
  isCrossTenantCls: boolean,
  isOwnTenantOnly: (e: T) => boolean,
  hasEntryBody: (e: T) => boolean,
  isStubEntry: (e: T) => boolean,
): { postMutRb: T | undefined; rejectedZeroDelta: boolean } {
  if (!termEx || !isOk(termEx.step.status) || !isFiniteTs(termEx.timestampMs))
    return { postMutRb: undefined, rejectedZeroDelta: false }
  const termTs = termEx.timestampMs
  let sawZeroDelta = false
  for (const id of postChainIds) {
    const e = entriesById.get(id)
    if (!e || e.exchangeId === termEx.exchangeId || !isOk(e.step.status)) continue
    if (!isFiniteTs(e.timestampMs) || e.timestampMs < termTs) continue
    if (
      !(
        stepReadsState(e.step) ||
        e.step.arm === 'control' ||
        e.step.evidenceRole === 'post_chain_readback'
      ) ||
      !hasEntryBody(e) ||
      (isCrossTenantCls && isOwnTenantOnly(e))
    )
      continue
    if (isZeroDeltaPostMutationReadback(e, termEx, entriesById)) {
      sawZeroDelta = true
      continue
    }
    if (!isReadbackBoundToTerminal(e, termEx, entriesById, isCrossTenantCls)) continue
    if (isRefusedMutationReadbackUnattributed(e, termEx, entriesById)) continue
    if (!isStubEntry(e)) return { postMutRb: e, rejectedZeroDelta: false }
  }
  return { postMutRb: undefined, rejectedZeroDelta: sawZeroDelta }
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
  if (!rb || !term || rb.exchangeId === term.exchangeId) return false
  const st = rb.step.status
  if (
    typeof st !== 'number' ||
    st < 200 ||
    st >= 300 ||
    !stepReadsState({ method: rb.step.method.trim(), requestJson: rb.step.requestJson })
  )
    return false
  const rbSegs = pathSegmentsOf(rb),
    termSegs = pathSegmentsOf(term)
  if (requireExportShape && !isExportShaped(rbSegs)) return false
  const rbOrigin = rb.origin?.trim(),
    termOrigin = term.origin?.trim()
  if (rbOrigin && termOrigin && !originsAgree(rb, term)) return true
  const rbRoot = resourceRootOf(rbSegs),
    termRoot = resourceRootOf(termSegs)
  return Boolean(rbRoot && termRoot && rbRoot !== termRoot)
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
  if (!input.termEx || !isOk(input.termEx.step.status) || !isFiniteTs(input.termEx.timestampMs)) {
    return {
      invariant: 'state_witness',
      holds: false,
      reason:
        'terminal_impact_unproven: terminal_probe_not_succeeded — post-mutation readback requires a timestamped 2xx terminal exchange.',
      postMutRb: undefined,
      rejectedZeroDelta: false,
    }
  }
  const { postMutRb, rejectedZeroDelta } = selectVerifiedPostMutationReadback(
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
