/**
 * V10-P2 intra-tenant RBAC/BFLA oracle, Stage 3 (strangler split of `intra-tenant-rbac.ts`; pure, sync, fail-closed):
 * `settleRbacVerdict` settles a controlled claim. A write probe needs durable state proof behind the one readback chain
 * (capability unlock, delete / twin custody, enum-role delta, or host-marker custody); a read probe needs substantive
 * data at parity with the privileged control. No effective share / grant may re-scope the actor inside the window.
 */
import {
  hasPublicAccessVeto,
  publicVetoCode,
  isAuthDenied,
  isHttp2xx,
  isHttpAuthDenied,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { enumPriorRoleContradicted } from '../support/rbac-enum-subject-state.ts'
import { findInterveningMutationId, readsAttestedRole } from '../support/rbac-probe-marker.ts'
import { evaluateSuperiorTargetMutation, soleResponseJson } from '../support/capability-lattice.ts'
import { assessRowRemovalSlotDelta } from '../support/rbac-slot-delta.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import { isWholeOkStatus } from '../support/typed-outcome.ts'
import { transcriptDeleteHeld } from '../support/delete-held.ts'
import { transcriptWriteHeld } from '../support/write-held.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  collectSubjectIds,
  extractBoundRole,
  findFieldValue,
  pathHasSegment,
  probeRequestedRole,
  samePathAndQuery,
  serializedState,
} from '../support/rbac-wire-premise-kit.ts'
import {
  editsObservedFields,
  isBenignFieldOnlyPatch,
  readBflaReadbackParity,
  readVisibilityLeafParity,
} from '../support/rbac-wire-readback.ts'
import {
  validatedPremiseCalibration,
  verifyDynamicReadback,
  type DynamicRolePremise,
} from '../causal/rbac-dynamic-premise-eval.ts'
import {
  deleteReadbackBound,
  extractTargetHint,
  isGraphqlNullDelete,
  rpcCallsRequestRole,
  twinReadbackBound,
} from './intra-tenant-rbac-twin.ts'
import { isAnonExchange, normStr, oracleFactId } from './tenancy-visibility.ts'
import {
  assertNeverStage,
  cited,
  enumReadPairMismatch,
  type Ex,
  type IntraTenantRbacVerdict,
  isOk2xx,
  type RbacReadbackPair,
  type RbacStageRejected,
  rbacVerdict,
  type ReadbackChain,
  sameDecodedQuery,
  sameReadbackObject,
  slotPorts,
  traceReadbackChain,
} from './intra-tenant-rbac-primitives.ts'
import type { ControlledRbacClaim } from './intra-tenant-rbac-controls.ts'
import { inWindowGrant } from './intra-tenant-rbac-premise.ts'
import { missingControlUnsat } from '../primitives/missing-control-unsat.ts'
import {
  verifyTenantResourceAdminMarker,
  verifyWriteMarkerReadback,
} from './intra-tenant-rbac-write-marker.ts'

/** C10: sibling-unlocking effects. */
/** c60-5f5dd12640: a credited readback is a whole-request 2xx `ok`, never a per-item `207` / `208` multi-status. */
const isWholeOk2xx = (f: FactExchange): boolean => isOk2xx(f) && isWholeOkStatus(f.status)
const UNLOCK_EFFECTS: ReadonlySet<string> = new Set([
  'role_change',
  'owner_invite_or_remove',
  'billing_change',
])
type SettledClaim = Exclude<ControlledRbacClaim, RbacStageRejected>

/** Write probe: the durable state proof (a reject, or the discharged readback chain with its bound reader). */
function settleWriteReadback(
  c: Extract<SettledClaim, { kind: 'write_controlled' }>,
): IntraTenantRbacVerdict | RbacReadbackPair {
  const { input, graph, view, probe, probeKey, probeFact, tenant, actorRole, principals, fail } = c
  const { premiseKind, eff, isDynPremise, evBase, transcript, dynCtx, requiredRole } = c
  const { actor, over, roleOrder } = c.roles
  const { anonControlId, isOrgDelete, deleteEffectProbe, slotGone, usedPeerControl } = c
  const { dTwin, dynDel, delProbe, allAnon } = c
  const evRb = { ...evBase, anonControlId }
  const tra = verifyTenantResourceAdminMarker(c, evRb)
  if (tra) return tra
  const peerFail = () =>
    fail('peer_privileged_control_requires_delete_effect', 'peer control needs delete proof', evRb)
  /** C78-W1B branch-final gate (after every legacy branch check: it only adds rejections). */
  const settlePair = (c: ReadbackChain): IntraTenantRbacVerdict | RbacReadbackPair =>
    !c.result.ok
      ? fail(c.result.code, 'readback origin unbound', evRb)
      : c.reader === null
        ? fail('readback_persona_mismatch', 'readback reader is not one principal', evRb)
        : { proofs: c.result.proofs, reader: c.reader }
  const hasExplicitUnlock =
    input.capabilityUnlockBeforeExchange !== undefined ||
    input.capabilityUnlockAfterExchange !== undefined
  const allowEnumOrUnlock =
    !input.readbackMarker?.trim() &&
    (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard')
  // A JSON-RPC batch-item premise settles only the enum-role escalation readback (never a capability unlock): its
  // opaque call endpoint is never a read, so the subject moving from the actor's role to exactly `requiredRole` on a
  // separate read target is the one durable effect it can show.
  const rpcBatchEnum =
    !input.readbackMarker?.trim() &&
    input.premise?.kind === 'wire_role_dominance' &&
    input.premise.scope.kind === 'rpc_batch_item'
  const checkUnlock = (uB: Ex, uA: Ex): IntraTenantRbacVerdict | RbacReadbackPair => {
    if (
      isAnonExchange(uB) ||
      isAnonExchange(uA) ||
      normStr(uB.actorTenant) !== tenant ||
      normStr(uA.actorTenant) !== tenant
    ) {
      return fail('readback_tenant_mismatch', 'unlock tenant mismatch', evRb)
    }
    const tgt = normStr(uB.actorPersona)
    if (!UNLOCK_EFFECTS.has(eff ?? ''))
      return fail('capability_unlock_effect_unbound', 'unlock needs capability effect', evRb)
    const ubK = oracleFactId(uB),
      uaK = oracleFactId(uA),
      noMid = new Set([ubK, probeKey, uaK])
    const ubF = graph.exchangesById.get(ubK)!,
      uaF = graph.exchangesById.get(uaK)!,
      sess = principalCredParity(ubF, uaF)
    if (
      tgt !== normStr(probe.actorPersona) &&
      (eff === 'role_change' || eff === 'owner_invite_or_remove')
    ) {
      // K3: one keyed non-actor target session, provably distinct from the actor's; 401 = session loss.
      if (
        uaF.status === 401 ||
        sess !== 'same' ||
        principalCredParity(probeFact, uaF) !== 'distinct'
      ) {
        return fail('capability_unlock_credential_mismatch', 'target cred mismatch', evRb)
      }
      const r = evaluateSuperiorTargetMutation({
        facts: graph.exchanges,
        actor,
        target: tgt,
        mutationExchangeId: probeKey,
        beforeExchangeId: ubK,
        afterExchangeId: uaK,
      })
      if (!r.ok) return fail(r.rejectedBy, r.failedStage, evRb)
      const chain = traceReadbackChain(view, graph, uB, probe, uA)
      if (!chain) return fail('readback_sequence_invalid', 'before < probe < after', evRb)
      const mid = findInterveningMutationId(view, graph, transcript, [uB], uA, noMid)
      if (mid) return fail('intervening_role_mutation', `intervening ${mid}`, evRb, cited(mid))
      return settlePair(chain)
    }
    if (
      normStr(uB.actorPersona) !== normStr(probe.actorPersona) ||
      normStr(uA.actorPersona) !== normStr(probe.actorPersona)
    ) {
      return fail('capability_unlock_persona_mismatch', 'unlock actor mismatch', evRb)
    }
    const chain = traceReadbackChain(view, graph, uB, probe, uA)
    if (!chain) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
    if (!sameReadbackObject(view, ubF, uaF) || ubF.operationKey === probeFact.operationKey) {
      return fail('capability_unlock_target_mismatch', 'sibling endpoint mismatch', evRb)
    }
    if (!(isHttpAuthDenied(ubF.status) || isAuthDenied(ubF)))
      return fail('capability_unlock_before_not_denied', 'before must be 401/403', evRb)
    if (sess !== 'same' && !(sess === 'none' && ubF.status === 403)) {
      return fail('capability_unlock_credential_mismatch', 'unlock cred mismatch', evRb)
    }
    if (!isOk2xx(uaF) || !isSubstantiveSuccess(uaF)) {
      return fail('capability_unlock_after_not_ok', 'after must be substantive 2xx', evRb)
    }
    const sibAnonOk = allAnon.some(a => {
      const af = graph.exchangesById.get(oracleFactId(a))
      return Boolean(af && isOk2xx(af) && af.operationKey === uaF.operationKey)
    })
    if (sibAnonOk) return fail('public_operation_veto', 'sibling public', evRb)
    const sibVeto = hasPublicAccessVeto(graph, { probeExchangeId: uaK })
    if (!sibVeto.ok)
      return fail(publicVetoCode(sibVeto, 'public_operation_veto'), 'sibling public', evRb)
    const mid = findInterveningMutationId(view, graph, transcript, [uB], uA, noMid)
    return mid
      ? fail('intervening_role_mutation', `intervening ${mid}`, evRb, cited(mid))
      : settlePair(chain)
  }
  if (hasExplicitUnlock) {
    if (usedPeerControl) return peerFail()
    if (!input.capabilityUnlockBeforeExchange || !input.capabilityUnlockAfterExchange) {
      return fail('missing_capability_unlock_pair', 'unlock pair required', evRb)
    }
    if (!allowEnumOrUnlock)
      return fail('invalid_capability_unlock_premise', 'unlock premise invalid', evRb)
    return checkUnlock(input.capabilityUnlockBeforeExchange, input.capabilityUnlockAfterExchange)
  } else {
    const before = input.beforeReadExchange,
      after = input.afterReadExchange
    // W0C: only a missing afterRead is host-dischargable (a pre-probe beforeRead can never be recorded after the fact).
    if (!before || !after) {
      const code = 'missing_state_readback'
      const typed = before
        ? {
            obligationUnsat: missingControlUnsat(
              code,
              ['persistence_readback'],
              [probe.exchangeId],
            ),
          }
        : {}
      return fail(code, 'before/after readback required', evRb, typed)
    }
    if (normStr(before.actorTenant) !== tenant || normStr(after.actorTenant) !== tenant)
      return fail('readback_tenant_mismatch', 'tenant mismatch', evRb)
    const chain = traceReadbackChain(view, graph, before, probe, after)
    if (!chain) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
    const bKey = oracleFactId(before),
      aKey = oracleFactId(after),
      bFact = graph.exchangesById.get(bKey)!,
      aFact = graph.exchangesById.get(aKey)!
    // `c60-5f6e3c61a3`: the enum-role / write-marker credit's own reading of a later read (`null`: another effect),
    // judged last so every earlier settled reject keeps its code.
    let stillShown: ((later: FactExchange) => boolean) | null = null
    if (
      allowEnumOrUnlock &&
      (isHttpAuthDenied(bFact.status) || isAuthDenied(bFact)) &&
      isHttp2xx(aFact.status)
    ) {
      if (usedPeerControl) return peerFail()
      const res = checkUnlock(before, after)
      if (!('proofs' in res)) return res
    } else {
      const exOf = (f: FactExchange): Ex | undefined =>
        [...(input.transcript ?? []), ...(input.controlExchanges ?? []), after].find(
          x => graph.exchangesById.get(oracleFactId(x)) === f,
        )
      const delEffect =
        delProbe &&
        (slotGone ||
          ((dTwin
            ? twinReadbackBound(bFact, aFact, probeFact, dTwin, principals)
            : deleteReadbackBound(
                bFact,
                aFact,
                probeFact,
                extractTargetHint(probe, probeFact),
                isOrgDelete,
                principals,
              )) &&
            // c60-1dcbcc04cf: the pre-delete readback credits only a whole-request 2xx (never a per-item 207 / 208).
            isWholeOk2xx(bFact) &&
            sameReadbackObject(view, bFact, aFact) &&
            // C70-W1A: a non-wire `not_found` credits only on a structured code, never English prose.
            (isNotFoundOutcome(aFact) ||
              isGraphqlNullDelete(before, bFact, after, aFact, principals.same)))) &&
        // R3-05 (`c60-457e81e305`): a later owner read serving the object again never credits the delete.
        // recall-66fc7a5ad3: a later whole `2xx` owner read holds it only on the credit's own gone reading.
        transcriptDeleteHeld(graph.exchanges, aFact, {
          kind: 'whole_ok_gone',
          stillGone: later => {
            const slot = () =>
              assessRowRemovalSlotDelta(
                graph.exchanges,
                probeFact,
                bFact,
                later,
                extractTargetHint(probe, probeFact),
                slotPorts(view),
              ).kind === 'verified'
            const gql = (ex: Ex | undefined) =>
              ex !== undefined && isGraphqlNullDelete(before, bFact, ex, later, principals.same)
            return slotGone
              ? slot()
              : isGraphqlNullDelete(before, bFact, after, aFact, principals.same) &&
                  gql(exOf(later))
          },
        })
      // Twin control proves only target delete custody (never marker / enum-role readbacks), except a JSON-RPC batch-item
      // premise's enum-role escalation: the premise already holds the actor's own refusal of the byte-identical call on
      // the target, so the twin only shows the superior served the operation (the escalation readback is its effect).
      if (dTwin && !delEffect && !rpcBatchEnum)
        return fail('readback_operation_mismatch', 'twin control needs target delete custody', evRb)
      if (dynDel && !delEffect && premiseKind === 'dynamic_sibling_denial') {
        return fail(
          'non_monotonic_sibling_effect_rank',
          'rank-2 delete probe requires durable delete readback',
          evRb,
        )
      }
      const roleField = (input.readbackField ?? 'role').trim()
      // c60-9ec9e66aef: the one sealed response reading (differing readings of a repeated key / a cut body: none).
      const bJson = soleResponseJson(bFact),
        aJson = soleResponseJson(aFact)
      if (
        !delEffect &&
        deleteEffectProbe &&
        !input.readbackMarker?.trim() &&
        bFact.transport === 'graphql' &&
        aFact.transport === 'graphql'
      ) {
        return fail('graphql_null_delete_unproven', 'GraphQL null deletion unproven', evRb)
      }
      if (usedPeerControl && !delEffect) return peerFail()
      const isEnumRole =
        !delEffect &&
        input.readbackMarker === undefined &&
        (allowEnumOrUnlock || rpcBatchEnum) &&
        readsAttestedRole(graph.exchanges, tenant, roleField, [bFact, aFact]) &&
        (rpcBatchEnum ||
          (premiseKind === 'role_defining_mutation' && eff === 'role_change') ||
          (premiseKind === 'whitebox_guard' &&
            (input.readbackField !== undefined ||
              findFieldValue(bJson, roleField) !== undefined ||
              findFieldValue(aJson, roleField) !== undefined)))
      if (isEnumRole) {
        // The chain bound one reader; an enum-role delta additionally needs its credential observed.
        if (chain.reader !== 'keyed' && chain.reader !== 'credential_free')
          return fail('readback_persona_mismatch', 'readback persona/cred mismatch', evRb)
        if (!isWholeOk2xx(bFact)) {
          return fail('readback_operation_mismatch', 'beforeRead not ok', evRb)
        }
        if (!isWholeOk2xx(aFact)) {
          return fail('readback_no_state_delta', 'afterRead not ok', evRb)
        }
        if (!bFact.isReadOperation && !isBenignFieldOnlyPatch(before, bFact, probeFact, roleField))
          return fail('before_read_patch_not_benign', 'before PATCH not benign', evRb)
        const afterIsPatch = !aFact.isReadOperation
        if (afterIsPatch && !isBenignFieldOnlyPatch(after, aFact, probeFact, roleField))
          return fail('after_read_patch_not_benign', 'after PATCH not benign', evRb)
        const hint = extractTargetHint(probe, probeFact)
        const samePath = samePathAndQuery(bFact, aFact) && sameDecodedQuery(bFact, aFact)
        if (enumReadPairMismatch(view, bFact, aFact))
          return fail('readback_operation_mismatch', 'enum readback target mismatch', evRb)
        const sameOpOrRest =
          bFact.operationKey === aFact.operationKey ||
          (bFact.transport === 'rest' && aFact.transport === 'rest')
        const boundSamePath =
          samePath &&
          sameOpOrRest &&
          Boolean(hint && collectSubjectIds(bJson).has(hint) && collectSubjectIds(aJson).has(hint))
        const beforeOnProbe =
          (samePathAndQuery(bFact, probeFact) && sameDecodedQuery(bFact, probeFact)) ||
          Boolean(hint && pathHasSegment(bFact.pathAndQuery, hint)) ||
          boundSamePath
        const sameSubj =
          !samePath &&
          bFact.isReadOperation &&
          afterIsPatch &&
          samePathAndQuery(probeFact, aFact) &&
          sameDecodedQuery(probeFact, aFact) &&
          beforeOnProbe &&
          [...collectSubjectIds(bJson)].some(id => collectSubjectIds(aJson).has(id))
        if (!beforeOnProbe || (!samePath && !sameSubj))
          return fail('readback_operation_mismatch', 'enum readback target mismatch', evRb)
        const bHit = extractBoundRole(bJson, roleField, hint),
          aHit = extractBoundRole(aJson, roleField, hint)
        if (!bHit || !aHit) return fail('enum_role_not_observed', 'unambiguous role required', evRb)
        const sharedId =
          bHit.ids.size > 0 && aHit.ids.size > 0 && [...bHit.ids].some(id => aHit.ids.has(id))
        if ((!hint && !sharedId) || (bHit.ids.size > 0 && aHit.ids.size > 0 && !sharedId)) {
          return fail('readback_operation_mismatch', 'role readback subject mismatch', evRb)
        }
        if (!editsObservedFields(before, bFact, [probeFact, aFact]))
          return fail('before_read_patch_not_benign', 'before PATCH adds an unobserved field', evRb)
        if (!editsObservedFields(after, aFact, [probeFact, bFact]))
          return fail('after_read_patch_not_benign', 'after PATCH adds an unobserved field', evRb)
        const bR = normStr(bHit.role),
          aR = normStr(aHit.role)
        // K3: superior-subject demotion to actor role (authoritative `roleOrder` enforces reverse-edge & overflow vetoes).
        // WRU-K4c r2: only from the subject's last observed pre-read role (a lattice edge ranking some role's holders
        // over the actor never turns an unattested `before.role` into a demotion).
        const demoted =
          bR !== actorRole &&
          aR === actorRole &&
          over(bR) &&
          roleOrder(bR) === 'below' &&
          !enumPriorRoleContradicted(graph, bFact, probeFact, roleField, hint, bR)
        // WRU-K4c: an escalation reads the proven order only: the subject moved from the actor's own role (wire-proved
        // below `requiredRole` by `validatePremise`) to exactly `requiredRole`; a pair no witness orders never escalates.
        const escalated = bR === actorRole && aR === requiredRole && aR !== bR
        if (!demoted && !escalated) {
          return fail(
            'enum_role_not_escalated',
            `role "${bHit.role}" -> "${aHit.role}" not escalated`,
            evRb,
          )
        }
        const requested = rpcBatchEnum
          ? rpcCallsRequestRole(probeFact, roleField, aHit.role)
          : probeRequestedRole(probeFact, roleField, aHit.role)
        if (!requested) return fail('enum_role_not_submitted', 'probe did not request role', evRb)
        if (serializedState(bFact) === serializedState(aFact))
          return fail('readback_no_state_delta', 'no durable delta', evRb)
        stillShown = later => {
          const hit = extractBoundRole(soleResponseJson(later), roleField, hint)
          const sameSubject =
            hit !== null &&
            (hit.ids.size === 0 || aHit.ids.size === 0 || [...hit.ids].some(i => aHit.ids.has(i)))
          return sameSubject && normStr(hit.role) === aR
        }
      } else if (!delEffect) {
        const unseen = verifyWriteMarkerReadback(c, { chain, before, bFact, after, aFact }, evRb)
        if (unseen) return unseen
        stillShown = later => {
          const ex = exOf(later)
          if (ex === undefined) return false
          const at = { ...c, input: { ...input, afterReadExchange: ex } }
          const pair = { chain, before, bFact, after: ex, aFact: later }
          return verifyWriteMarkerReadback(at, pair, evRb) === null
        }
      }
      // CRP D2: a write-side field-mask premise settles its privileged before / after `F` readback here too.
      if (isDynPremise || premiseKind === 'write_field_mask') {
        const dynRb = verifyDynamicReadback(
          input.premise as DynamicRolePremise,
          dynCtx(requiredRole),
          before,
          bFact,
          after,
          aFact,
          delEffect,
        )
        if (!dynRb.ok) return fail(dynRb.code, dynRb.reason, evRb)
      }
      const mutId = findInterveningMutationId(
        view,
        graph,
        transcript,
        [before],
        after,
        new Set([bKey, probeKey, aKey]),
      )
      if (mutId)
        return fail('intervening_role_mutation', `intervening ${mutId}`, evRb, cited(mutId))
    }
    const settled = settlePair(chain)
    if (
      'proofs' in settled &&
      stillShown !== null &&
      !transcriptWriteHeld({
        exchanges: graph.exchanges,
        probe: probeFact,
        before: bFact,
        readback: aFact,
        targetId: extractTargetHint(probe, probeFact),
        controls: allAnon.map(a => graph.exchangesById.get(oracleFactId(a))),
        stillShown,
      })
    )
      return fail('readback_no_state_delta', 'write did not hold over later reads', evRb)
    return settled
  }
}
/** Read probe (N3 + R3-05 K5): substantive data at exact parity, or within the validated premise's own `D_cal`. */
function settleReadParity(
  c: Extract<SettledClaim, { kind: 'read_controlled' }>,
): IntraTenantRbacVerdict | null {
  const { input, graph, probeFact, principals, fail, evBase, anonControlId } = c
  if (!isSubstantiveSuccess(probeFact) && !probeFact.isMasked)
    return fail('probe_empty_data', 'probe data not substantive', { ...evBase, anonControlId })
  // N3 + R3-05 K5: exact parity, or within the validated premise's own `D_cal` (P0 1accfb5fee7e); DJ-SDR S1: a
  // visibility premise's leaf `D_cal` is the one its record parity derived (one source for both gates).
  const privFact = graph.exchangesById.get(oracleFactId(input.privilegedControlExchange!))!
  const cal = validatedPremiseCalibration(
    input.premise,
    c.dynCtx(c.requiredRole),
    probeFact,
    privFact,
  )
  const parity =
    cal.diff === 'leaf'
      ? readVisibilityLeafParity(privFact, probeFact, graph.exchanges, cal)
      : readBflaReadbackParity(privFact, probeFact, graph.exchanges, cal.dcal, principals)
  if (probeFact.isMasked || !parity) {
    return fail(
      'read_only_response_mismatch',
      'probe differs from privileged control (redaction?)',
      { ...evBase, anonControlId },
    )
  }
  return null
}
/** Stage 3: the write readback or read parity, then the in-window share / grant veto, then the confirmed verdict. */
export function settleRbacVerdict(c: SettledClaim): IntraTenantRbacVerdict {
  const { input, view, graph, probeFact, tenant, actorRole, evBase, anonControlId } = c
  let verified: RbacReadbackPair | null = null
  switch (c.kind) {
    case 'write_controlled': {
      const res = settleWriteReadback(c)
      if (!('proofs' in res)) return res
      verified = res
      break
    }
    case 'read_controlled': {
      const res = settleReadParity(c)
      if (res) return res
      break
    }
    default:
      return assertNeverStage(c)
  }
  const grant = inWindowGrant(input, view, graph, probeFact, tenant)
  if (grant) return c.fail('intervening_share_or_grant', grant.msg, evBase, grant.typed)
  return rbacVerdict(
    true,
    null,
    `Confirmed intra-tenant RBAC/BFLA (${actorRole} < ${c.requiredRole} in ${tenant}) via ${c.premiseKind} on ${probeFact.operationKey}`,
    probeFact.transport,
    probeFact.operationKey,
    { ...evBase, readbackVerified: verified !== null, anonControlId },
  )
}
