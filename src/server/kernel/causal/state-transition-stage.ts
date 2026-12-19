/**
 * PGT-D: the causal evaluator's small-domain state-transition effect stage (`layer: kernel`; pure, sync, zero-I/O,
 * zero-LLM, zero-regex, zero-wordlist). It runs the custody bar of `./state-transition-types.ts` (picked by the owner
 * reads' `TransitionReadBinding`), the value layer (`./transition-value.ts` / `./linked-existence.ts` /
 * `./rehome-collection-value.ts`), then both write
 * controls. Gap 2A W1 (Move 5): the effect is judged first, so a witnessed PRG write (`302` / `303`) is accepted
 * through its follow-up `GET` (`mintPrgAcceptance`) and a bounce that changed nothing stays `no_transition`.
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
  type ProbeAcceptanceMode,
} from '../support/typed-outcome.ts'
import {
  evaluateSmallDomainTransition,
  htmlFormBindingMiss,
  type SmallDomainOwnerRead,
} from './transition-value.ts'
import { dischargeNegControl, mintPrgAcceptance } from './neg-control.ts'
import { judgeLinkedExistence } from './linked-existence.ts'
import { judgeRehomeMove } from './rehome-collection-value.ts'
import { calibrationCustodyMiss } from './calibrated-submitter-custody.ts'
import { ownerRead } from './sealed-owner-read.ts'
import {
  originEntityCustody,
  probeIntent,
  ROUND_REQUEST,
  type SmallDomainTransitionEffect,
} from './evaluator-helpers.ts'
import type { ProbeSubmission } from './small-domain-diff.ts'
import {
  boundaryMiss,
  fail,
  freshControls,
  primitiveMiss,
  smallDomainArmOrder,
  type Fail,
} from './evaluator-stage-kit.ts'
import {
  TRANSITION_AFTER_WHOLE,
  TRANSITION_CUSTODY,
  TRANSITION_RE_READ,
  type TransitionReadBinding,
} from './state-transition-types.ts'

/**
 * The custody bar, the value layer, then both write controls of one small-domain transition. Track 3: a
 * dependent-child existence binds its owner reads by origin only and its parent in the probe's form body.
 */
export function smallDomainStage(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
): Fail | { readonly entropyBits: number; readonly acceptance: ProbeAcceptanceMode } {
  const arms = {
    create: e.create.fact.exchangeId,
    baseline: e.ownerBefore.fact.exchangeId,
    write: probe.fact.exchangeId,
    readback: e.ownerAfter.fact.exchangeId,
    outsider: e.outsiderControl.fact.exchangeId,
  }
  const groups = { otherWrites: e.otherWrites }
  // Only a served `2xx` or a non-auth-sink redirect (a PRG candidate) reaches the effect; control order is custody.
  const o = foldSealedOutcome(p.view, probe.ref)
  if (!outcomeAdmits(o, 'ok', 'credit') && !(o.kind === 'other' && o.outcome.kind === 'redirect'))
    return boundaryMiss({ reason: 'probe_not_served' })
  const after = ownerRead(p, e.ownerAfter)
  const html = after.kind === 'served' && after.document.kind === 'html_form'
  const linked = e.target.kind === 'existence' && e.target.link !== undefined
  // CC-W1C: a collection removal's probe addresses the collection; the listing reads bind it (`judgeRehomeMove`).
  const removal = e.target.kind === 'rehome' && e.target.move.kind === 'collection_removal'
  const binding: TransitionReadBinding = html || linked || removal ? 'form_origin' : 'rest_resource'
  const custody = evaluateObligationTree(TRANSITION_CUSTODY[binding], p.view, { arms, groups })
  if (!custody.ok) return fail('causal_effect_unwitnessed', custody)
  if (e.target.kind === 'field') {
    const whole = evaluateObligationTree(TRANSITION_AFTER_WHOLE, p.view, { arms, groups: {} })
    if (!whole.ok) return fail('causal_effect_unwitnessed', whole)
  }
  if (e.stability.kind === 're_read') {
    const check = { ...arms, check: e.stability.arm.fact.exchangeId }
    const r = evaluateObligationTree(TRANSITION_RE_READ, p.view, { arms: check, groups: {} })
    if (!r.ok) return fail('causal_effect_unwitnessed', r)
  }
  // Gap 2A H2: both write controls precede the probe and the owner's re-read (a post-delete `404` never discharges).
  const order = smallDomainArmOrder(e, 'host_controls')
  const stale = freshControls(p, probe, [e.anonControl, e.outsiderControl], e, order)
  if (stale !== null) return stale
  const miss = (reason: string): Fail =>
    primitiveMiss('causal_effect_unwitnessed', 'small_domain_transition', reason)
  const readOp = p.view.decodedOperation(e.ownerAfter.ref)
  if (html && !(readOp.ok && readOp.value.isReadOperation))
    return miss('readback_not_read_operation')
  const reads = e.stability.kind === 're_read' ? [e.stability.arm] : []
  const submission = probeSubmission(probe)
  // Gap 2A W1: an HTML read binds the probe through its one form targeting the probe's line, before entity custody.
  const owner = [e.ownerBefore, ...reads].map(arm => ownerRead(p, arm))
  // Move 6: a calibrated action-button probe binds its own declared form (`judgeCalibratedTransition`), never the field's.
  const f = e.probeField
  const form =
    f.kind === 'calibrated_submitter'
      ? calibrationCustodyMiss(p, { ...e, write: probe }, f)
      : e.target.kind === 'field'
        ? htmlFormBindingMiss([...owner, after], e.target.fieldPath, submission)
        : null
  if (form !== null) return miss(form)
  const addressed = linked ? [] : [probe, e.ownerBefore, e.ownerAfter, ...reads]
  const { create, entityOrigin, entityPath, ownerBefore } = e
  const entity = originEntityCustody(p, create, entityOrigin, entityPath, addressed, ownerBefore)
  if (typeof entity === 'string') return miss(entity)
  if (!decodedWrite(p, probe)) return miss('probe_not_decoded_write')
  const r =
    judgeLinkedExistence(p, probe, e) ??
    judgeRehomeMove(p, probe, e) ??
    evaluateSmallDomainTransition({
      createResponse: entity.document,
      entityPath: e.entityPath,
      target: e.target,
      ownerBefore: owner[0]!,
      stability:
        owner[1] === undefined ? { kind: 'single_read' } : { kind: 're_read', read: owner[1] },
      ownerAfter: after,
      postReads: postOwnerReads(p, e.ownerAfter),
      intent: probeIntent(p, probe, e),
      submission,
    })
  if (!r.ok) return miss(r.reject)
  const acceptance = mintPrgAcceptance(p, probe, r)
  const anon = dischargeNegControl(
    p,
    { dimension: 'authn', probe },
    { kind: 'anon_denied', ctrl: e.anonControl },
    acceptance,
  )
  if (!anon.ok) return boundaryMiss(anon.reject)
  const outsider = dischargeNegControl(
    p,
    { dimension: 'cross_tenant', probe },
    { kind: 'peer_denied', ctrl: e.outsiderControl, tenancy: e.outsiderTenancy },
    acceptance,
  )
  if (!outsider.ok) return boundaryMiss(outsider.reject)
  return entity.slotted ? { entropyBits: 0, acceptance } : miss('entity_slot_unbound')
}

/**
 * Gap 2A W1: the probe's request line (origin, method, target, headers; its body binds only through `probeIntent`) and
 * its attested actor identity (`canonicalActor`; anonymous: none).
 */
function probeSubmission(probe: CustodyArm): ProbeSubmission {
  const actor = probe.fact.isAnonymous ? null : probe.fact.canonicalActor
  const { origin, method, pathAndQuery, requestHeaders } = probe.fact
  return Object.freeze({
    origin,
    method: method.trim().toUpperCase(),
    pathAndQuery,
    requestHeaders,
    actorIds: Object.freeze(actor === null ? [] : [actor]),
  })
}

const POST_READ = all(
  need({ kind: 'before', a: 'readback', b: 'later' }, 'unbound'),
  need({ kind: 'same', a: 'readback', b: 'later', axis: ROUND_REQUEST }, 'unbound'),
)

/**
 * Gap 2A W1 (`after === after'`): every sealed read of the readback's exact request (origin, object, operation,
 * principal, header plane) strictly after it in host order, folded like the readback (veto only: none is required).
 */
function postOwnerReads(
  p: FactEvidenceProjection,
  readback: CustodyArm,
): readonly SmallDomainOwnerRead[] {
  const later = p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    if (arm === null || arm === readback) return []
    const arms = { readback: readback.fact.exchangeId, later: fact.exchangeId }
    return evaluateObligationTree(POST_READ, p.view, { arms, groups: {} }).ok ? [arm] : []
  })
  return later.map(arm => ownerRead(p, arm))
}

/**
 * The probe is a decoded write (a repeated key is contradicted). Its served substantive `2xx` is already credited by
 * the boundary stage's `dischargeNegControl` (a `204` or `3xx` write never discharges a control, so never confirms).
 */
function decodedWrite(p: FactEvidenceProjection, probe: CustodyArm): boolean {
  const op = p.view.decodedOperation(probe.ref)
  return op.ok && !op.value.isReadOperation
}
