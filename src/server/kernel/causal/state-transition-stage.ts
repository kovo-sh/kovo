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
  type BodyKeySubtreeBinding,
  type SmallDomainOwnerRead,
  type SmallDomainTransitionReject,
  type SmallDomainTransitionResult,
} from './transition-value.ts'
import { dischargeNegControl, mintPrgAcceptance } from './neg-control.ts'
import { judgeLinkedExistence } from './linked-existence.ts'
import {
  birthChild,
  boundDocument,
  isBound,
  judgeRehomeMove,
  mayRelate,
  mayServe,
  memberHandles,
  namesHandle,
  rehomeAfterShown,
  sealedRelation,
  vetoOnRequest,
  wireDenied,
  type AfterSight,
  type SealedRelation,
} from './rehome-collection-value.ts'
import type { RehomeMove } from './rehome-move.ts'
import { calibrationCustodyMiss } from './calibrated-submitter-custody.ts'
import { codecDocumentOf, domTextRead, ownerRead } from './sealed-owner-read.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityBinding,
  type EntityBindResult,
} from './entity-binding.ts'
import { sameLeaf } from './delta-witness.ts'
import { restActionReadbackUnbound } from './rest-action-binding.ts'
import { readFormBodyField } from './form-request-body.ts'
import { jsonDocument, uniqueProbeValueLeaf } from './small-domain-diff.ts'
import { responseShows } from './effects/read-disclosure-effect.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { namesHandle as textNamesHandle } from '../support/first-sight.ts'
import { basePath, exactResourceKey, queryValues } from '../support/resource-identity.ts'
import { decodeComponentOrNull } from '../wire-leaves.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import {
  controlWitnessArms,
  addressedProbe,
  originEntityCustody,
  probeIntent,
  ROUND_REQUEST,
  type SmallDomainTransitionEffect,
} from './evaluator-helpers.ts'
import type { ProbeSubmission } from './small-domain-diff.ts'
import type { SealedBodyKeyAddressControl } from './entity-slot-codec.ts'
import {
  boundaryMiss,
  fail,
  freshControls,
  witnessOrderMiss,
  primitiveMiss,
  smallDomainArmOrder,
  type Fail,
} from './evaluator-stage-kit.ts'
import {
  TRANSITION_AFTER_WHOLE,
  TRANSITION_CUSTODY,
  TRANSITION_RE_READ,
  TRANSITION_REST_DELTA,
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
    outsider: e.outsider.ctrl.fact.exchangeId,
  }
  const groups = { otherWrites: e.otherWrites }
  // Only a served `2xx` or a non-auth-sink redirect (a PRG candidate) reaches the effect; control order is custody.
  const o = foldSealedOutcome(p.view, probe.ref)
  if (!outcomeAdmits(o, 'ok', 'credit') && !(o.kind === 'other' && o.outcome.kind === 'redirect'))
    return boundaryMiss({ reason: 'probe_not_served' })
  const after = ownerRead(p, e.ownerAfter)
  const html = after.kind === 'served' && after.document.kind === 'html_form'
  const linked = e.target.kind === 'existence' && e.target.link !== undefined
  // CC-W1C: a collection removal's (or birth's) probe addresses the collection; the listing reads bind it
  // (`judgeRehomeMove`). A birth's probe names the parent only at its JSON body FK, never at a path slot.
  const move = e.target.kind === 'rehome' ? e.target.move.kind : null
  const birth = move === 'collection_birth'
  const collectionMove = move === 'collection_removal' || birth
  // CC-R3: an opted-in DOM text target reads an HTML page whatever its form plane decodes to.
  const page = html || e.target.kind === 'html_dom_text'
  const binding: TransitionReadBinding =
    page || linked || collectionMove ? 'form_origin' : 'rest_resource'
  const custody = evaluateObligationTree(TRANSITION_CUSTODY[binding], p.view, { arms, groups })
  if (!custody.ok) return fail('causal_effect_unwitnessed', custody)
  // DJ-3: a REST read binds the probe's own resource key, or (a field target with the owner's re-read) the entity's
  // query command or single action segment under its server-minted handle; the exact JSON delta is owed by every exact
  // REST read with a JSON state (a self existence reads a `404`), an action's delta by the value layer.
  const minted = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  const handle = minted.ok ? String(minted.binding.handle.value) : ''
  const rest =
    binding === 'rest_resource' ? restActionReadbackUnbound(p, probe, e.ownerAfter, handle) : null
  // DJ-BHW F3: a body-keyed parent write binds the owner's child readback through its sealed key control, whose actor
  // readback reads the same child route with only the actor's own handle substituted by principal_b's.
  const keyed = rest !== null && !rest.bound ? e.bodyKeyControl : undefined
  const bodyKeyAction = keyed !== undefined && bodyKeyReadbackBound(keyed, e.ownerAfter, handle)
  const action = (rest?.bound === true && rest.kind !== 'exact') || bodyKeyAction
  if (
    (rest !== null && !rest.bound && !bodyKeyAction) ||
    (action && (e.target.kind !== 'field' || e.stability.kind !== 're_read'))
  )
    return primitiveMiss('causal_effect_unwitnessed', 'small_domain_transition', 'readback_unbound')
  // CC-R3: page text carries no form naming the probe's target, so a DOM text read binds the probe's own object by its
  // byte-exact resource key (a probe on a sub-resource or sibling route of the entity never binds its owner page).
  if (e.target.kind === 'html_dom_text' && pageObjectUnbound(probe, e.ownerAfter))
    return primitiveMiss('causal_effect_unwitnessed', 'small_domain_transition', 'readback_unbound')
  // A seizure's owner readback is a wire denial with no JSON state: `judgeSeizure` owes it `wireDenied` instead.
  const deniedAfter = e.target.kind === 'existence' || move === 'rehome_seizure'
  if (binding === 'rest_resource' && !action && !deniedAfter) {
    const delta = evaluateObligationTree(TRANSITION_REST_DELTA, p.view, { arms, groups: {} })
    if (!delta.ok) return fail('causal_effect_unwitnessed', delta)
  }
  if (e.target.kind === 'field' || e.target.kind === 'html_dom_text') {
    const whole = evaluateObligationTree(TRANSITION_AFTER_WHOLE, p.view, { arms, groups: {} })
    if (!whole.ok) return fail('causal_effect_unwitnessed', whole)
  }
  if (e.stability.kind === 're_read') {
    const check = { ...arms, check: e.stability.arm.fact.exchangeId }
    const r = evaluateObligationTree(TRANSITION_RE_READ, p.view, { arms: check, groups: {} })
    if (!r.ok) return fail('causal_effect_unwitnessed', r)
  }
  // Gap 2A H2: both write controls precede the probe and the owner's re-read (a post-delete `404` never discharges).
  // R3-05 (`9354c35004`): a rehome's prober-side denial is fresh the same way (after the create, write-quiet to the probe).
  const order = smallDomainArmOrder(e, 'host_controls')
  const denials = [e.anonControl, e.outsider.ctrl, ...proberDenials(e.target)]
  const stale = freshControls(p, probe, denials, e, order)
  if (stale !== null) return stale
  const miss = (reason: string): Fail =>
    primitiveMiss('causal_effect_unwitnessed', 'small_domain_transition', reason)
  const readOp = p.view.decodedOperation(e.ownerAfter.ref)
  if ((page || binding === 'rest_resource') && !(readOp.ok && readOp.value.isReadOperation))
    return miss('readback_not_read_operation')
  const reads = e.stability.kind === 're_read' ? [e.stability.arm] : []
  const submission = probeSubmission(probe)
  // Gap 2A W1: an HTML read binds the probe through its one form targeting the probe's line, before entity custody.
  const owner = [e.ownerBefore, ...reads].map(arm => ownerRead(p, arm))
  // Move 6: a calibrated action-button probe binds its own declared form (`judgeCalibratedTransition`), never the field's.
  const f = e.probeField
  // CC-R3: a `P_cal` / `P_cal2` command binds its calibration custody AND any HTML read's form (fail closed on both).
  const calibration =
    f.kind === 'calibrated_submitter' || f.kind === 'calibrated_command'
      ? calibrationCustodyMiss(p, { ...e, write: probe }, f)
      : null
  const form =
    calibration ??
    (f.kind !== 'calibrated_submitter' && e.target.kind === 'field'
      ? htmlFormBindingMiss([...owner, after], e.target.fieldPath, submission)
      : null)
  if (form !== null) return miss(form)
  const ownerReads = [e.ownerBefore, e.ownerAfter, ...reads]
  const addressed = linked
    ? []
    : birth
      ? ownerReads
      : [addressedProbe(probe, e.bodyKeyControl), ...ownerReads]
  const { create, entityOrigin, entityPath, ownerBefore } = e
  const entity = originEntityCustody(p, create, entityOrigin, entityPath, addressed, ownerBefore)
  if (typeof entity === 'string') return miss(entity)
  // DJ-3: an action binds through the handle the judged entity document mints (a PRG / planted anchor: the same one).
  const judged = bindCreatedEntity(entity.document, entityPath)
  if (action && !(judged.ok && String(judged.binding.handle.value) === handle))
    return miss('readback_unbound')
  if (!decodedWrite(p, probe)) return miss('probe_not_decoded_write')
  const r =
    judgeLinkedExistence(p, probe, e) ??
    judgeRehomeMove(p, probe, e) ??
    judgeDomText(p, probe, e) ??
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
      // DJ-BHW F3: only a readback bound through the key control owes the probe's intent inside its key subtree.
      ...(keyed !== undefined && bodyKeyAction
        ? { bodyKeySubtree: bodyKeySubtree(p, keyed, e.target, handle) }
        : {}),
    })
  if (!r.ok) return miss(r.reject)
  if (afterStateUnstable(p, probe, e, after, judged)) return miss('readback_unstable')
  if (afterServedBeforeProbe(p, probe, e, after, judged)) return miss('effect_precedes_probe')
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
    e.outsider,
    acceptance,
  )
  if (!outsider.ok) return boundaryMiss(outsider.reject)
  // CC-R3 K3: a discharged capability twin precedes the probe and the owner's re-read (cited, so never write-quiet).
  const twin = witnessOrderMiss(p, probe, controlWitnessArms(e.outsider), order)
  if (twin !== null) return twin
  return entity.slotted ? { entropyBits: 0, acceptance } : miss('entity_slot_unbound')
}

/**
 * R3-05 (`9354c35004`): the wire denials a rehome move credits as the prober's pre-probe lack of access (the seizure's
 * `proberBefore`, a collection's `proberListing`). Each one is a control: one recorded before the entity exists is a
 * pre-create miss, one before a write that may grant the prober access is stale (`controlQuietWrites`).
 */
function proberDenials(t: SmallDomainTransitionEffect['target']): readonly CustodyArm[] {
  if (t.kind !== 'rehome') return []
  const m = t.move
  switch (m.kind) {
    case 'rehome_attach':
      return []
    case 'rehome_seizure':
      return [m.proberBefore]
    case 'collection_removal':
    case 'collection_birth':
      return [m.proberListing]
    default:
      return assertNeverTarget(m)
  }
}

/**
 * DJ-BHW F3: the owner's readback is byte-for-byte the key control's actor readback target with its ONE path segment
 * spelling the actor's own handle substituted by principal_b's `handle` (same route template, static segments and
 * query); a sibling route, another segment or a handle inside a query never binds.
 */
function bodyKeyReadbackBound(
  c: SealedBodyKeyAddressControl,
  readback: CustodyArm,
  handle: string,
): boolean {
  const actor = String(c.actorHandle.value)
  const mine = c.actorReadback.fact.pathAndQuery.split('/')
  const theirs = readback.fact.pathAndQuery.split('/')
  const at = mine.indexOf(actor)
  // Fails closed on a shared spelling: principal_b's readback never spells the actor's handle anywhere.
  return (
    handle.length > 0 &&
    mine.filter(s => s === actor).length === 1 &&
    !theirs.includes(actor) &&
    theirs.length === mine.length &&
    mine.every((s, i) => theirs[i] === (i === at ? handle : s))
  )
}

/**
 * DJ-BHW F3: the probe's sealed key carrier and principal_b's handle, beside the leaf the control's actor readback read
 * at the target field (the key control witnessed it moved there across the actor's swapped-key write).
 */
function bodyKeySubtree(
  p: FactEvidenceProjection,
  c: SealedBodyKeyAddressControl,
  target: SmallDomainTransitionEffect['target'],
  handle: string,
): BodyKeySubtreeBinding {
  const field = target.kind === 'field' && sameCodecPath(c.fieldPath, target.fieldPath)
  const read = field ? readCodecPath(codecDocumentOf(p, c.actorReadback), c.fieldPath) : null
  return { carrier: c.carrier, handle, actorAfter: read?.ok === true ? read.leaf : null }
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
 * principal, header plane) strictly after it in host order (veto only: none is required).
 */
function postReadArms(p: FactEvidenceProjection, readback: CustodyArm): readonly CustodyArm[] {
  return p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    if (arm === null || arm === readback) return []
    const arms = { readback: readback.fact.exchangeId, later: fact.exchangeId }
    return evaluateObligationTree(POST_READ, p.view, { arms, groups: {} }).ok ? [arm] : []
  })
}

const SETTLED_BEFORE = need({ kind: 'before', a: 'later', b: 'readback' }, 'unbound')
/** The readback's exact request (origin, object, operation, principal, header plane). */
const SAME_ROUND = need({ kind: 'same', a: 'readback', b: 'later', axis: ROUND_REQUEST }, 'unbound')
const OBJECT_OWNER = ['origin', 'object', 'operation', 'principal'] as const
/** The readback's object and operation on its principal, on any header plane. */
const SAME_OBJECT_OWNER = need(
  { kind: 'same', a: 'readback', b: 'later', axis: OBJECT_OWNER },
  'unbound',
)
const PRINCIPAL_AXIS = ['origin', 'principal'] as const
/** Any exchange on the readback's principal (any route, operation or header plane). */
const ON_PRINCIPAL = need(
  { kind: 'same', a: 'readback', b: 'later', axis: PRINCIPAL_AXIS },
  'unbound',
)
/** Each relation and the axis it binds on (`[]`: host order only), so `sealedRelation` can read a lone contradiction. */
const RELATIONS = {
  settled_before: { spec: SETTLED_BEFORE, axis: [] },
  same_round: { spec: SAME_ROUND, axis: ROUND_REQUEST },
  same_object_owner: { spec: SAME_OBJECT_OWNER, axis: OBJECT_OWNER },
  on_principal: { spec: ON_PRINCIPAL, axis: PRINCIPAL_AXIS },
} as const

/**
 * a5a9 r5 (`c60-cc20b2bce6`): how `later` relates to the after-state read `read` as `rel`, three-state
 * (`sealedRelation`), never collapsed to `.ok`: an undecidable binding fails closed at every veto.
 */
function relates(
  p: FactEvidenceProjection,
  rel: keyof typeof RELATIONS,
  read: CustodyArm,
  later: CustodyArm,
): SealedRelation {
  const { spec, axis } = RELATIONS[rel]
  const arms = { readback: read.fact.exchangeId, later: later.fact.exchangeId }
  const r = evaluateObligationTree(spec, p.view, { arms, groups: {} })
  return sealedRelation(p, r, { a: read, b: later, axis })
}

/** One after-state read that must keep holding: `breaks` (an arm not surely before `read`) contradicts it. */
type AfterHold = {
  readonly read: CustodyArm
  readonly breaks: (arm: CustodyArm) => boolean
}

/**
 * R3-05 a5a9 r4 (`c60-f074eb07a1`): the confirmed transition's after state is the after state only while it holds. Every
 * target's after-state reads (`afterHolds`) owe it on every sealed exchange not surely before that read (later, or
 * unordered: fail closed); an exchange the seal did not admit (`p.arm(fact) === null`) can never be placed before any
 * read, so it may be a contradicting later read and vetoes (fail closed on undecidable binding).
 */
function afterStateUnstable(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  after: SmallDomainOwnerRead,
  judged: EntityBindResult,
): boolean {
  const holds = afterHolds(p, probe, e, after, judged)
  return p.facts.some(fact => {
    const arm = p.arm(fact)
    if (arm === null) return true
    // Only an arm surely before the read is settled; an unordered one (`undecidable`) may be later.
    return holds.some(
      h => arm !== h.read && !isBound(relates(p, 'settled_before', h.read, arm)) && h.breaks(arm),
    )
  })
}

/**
 * Per target, the after-state reads that must hold and what contradicts each (an unbindable after state: every exchange
 * not surely before the readback contradicts it, fail closed; the value layer never confirms one).
 * "A re-read" is a read of the same exact request (`ROUND_REQUEST`):
 *  - `field` / `html_dom_text`: a re-read of the readback no longer reads the flipped leaf / text;
 *  - `existence`: a re-read of the readback no longer reads a credited `404` (`ownerRead` `absent`);
 *  - `rehome_attach`: a re-read of the readback no longer binds the entity holding the prober's container;
 *  - `rehome_seizure`: an owner read of the readback's object on any header plane that is not `wireDenied`, any owner
 *    exchange on any route serving the bound entity, or a re-read of the prober's after read no longer binding it;
 *  - `collection_removal` / `collection_birth`: an owner read of the listing's object on any header plane whose member
 *    set is unreadable or again holds the removed entity / no longer holds the minted child, or a re-read of the
 *    readback no longer binding the entity / parent.
 * (`c60-9b94ed87dd`) The first three also break on a read of the readback's object on another header plane that serves
 * the state from before the probe again. One that decides no state there (`304`, `406`, another representation) is no
 * contradiction: the request differs, so the answer may too.
 * (a5a9 r5, `c60-cc20b2bce6`) A re-read is three-state (`relates`): only a wire contradiction rules an exchange out; one
 * whose binding is undecidable (a shared-value principal, an unrecorded header plane) contradicts outright.
 */
function afterHolds(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  after: SmallDomainOwnerRead,
  judged: EntityBindResult,
): readonly AfterHold[] {
  const readback = e.ownerAfter
  const vetoAll: readonly AfterHold[] = [{ read: readback, breaks: () => true }]
  const exact = (read: CustodyArm, holds: (arm: CustodyArm) => boolean): AfterHold => ({
    read,
    breaks: arm => vetoOnRequest(relates(p, 'same_round', read, arm), () => !holds(arm)),
  })
  /** The readback holds on its exact request, and no header plane serves the state from before the probe again. */
  const held = (
    holds: (arm: CustodyArm) => boolean,
    reverted: (arm: CustodyArm) => boolean,
  ): readonly AfterHold[] => [
    exact(readback, holds),
    {
      read: readback,
      breaks: arm => mayRelate(relates(p, 'same_object_owner', readback, arm)) && reverted(arm),
    },
  ]
  const t = e.target
  switch (t.kind) {
    case 'field': {
      if (!judged.ok) return vetoAll
      const { binding } = judged
      const leafOf = (arm: CustodyArm): CodecLeaf | null => {
        const doc = boundDocument(ownerRead(p, arm), binding)
        const read = doc === null ? null : readCodecPath(doc, t.fieldPath)
        return read?.ok === true ? read.leaf : null
      }
      const [old, flipped] = [leafOf(e.ownerBefore), leafOf(readback)]
      if (old === null || flipped === null) return vetoAll
      const reads = (arm: CustodyArm, want: CodecLeaf): boolean => {
        const leaf = leafOf(arm)
        return leaf !== null && sameLeaf(leaf, want)
      }
      return held(
        arm => reads(arm, flipped),
        arm => reads(arm, old),
      )
    }
    case 'html_dom_text': {
      const textOf = (arm: CustodyArm): string | null => {
        const read = domTextRead(p, arm, t.id)
        return read.kind === 'served' && read.reading.kind === 'text' ? read.reading.value : null
      }
      const [old, flipped] = [textOf(e.ownerBefore), textOf(readback)]
      if (old === null || flipped === null) return vetoAll
      return held(
        arm => textOf(arm) === flipped,
        arm => textOf(arm) === old,
      )
    }
    case 'existence': {
      const gone =
        t.link === undefined
          ? judged
          : bindCreatedEntity(codecDocumentOf(p, t.link.childCreate), t.link.childPath)
      if (after.kind !== 'absent' || !gone.ok) return vetoAll
      return held(
        arm => ownerRead(p, arm).kind === 'absent',
        arm => boundDocument(ownerRead(p, arm), gone.binding) !== null,
      )
    }
    case 'rehome':
      return rehomeHolds(p, probe, e, t.move, exact, held) ?? vetoAll
    default:
      return assertNeverTarget(t)
  }
}

/** A rehome move's after-state holds (`afterHolds`); `null`: an unbindable entity, container or child. */
function rehomeHolds(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: RehomeMove<CustodyArm>,
  exact: (read: CustodyArm, holds: (arm: CustodyArm) => boolean) => AfterHold,
  held: (
    holds: (arm: CustodyArm) => boolean,
    reverted: (arm: CustodyArm) => boolean,
  ) => readonly AfterHold[],
): readonly AfterHold[] | null {
  const bound = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  if (!bound.ok) return null
  const entity = bound.binding
  const serves = (arm: CustodyArm): boolean => boundDocument(ownerRead(p, arm), entity) !== null
  const readback = e.ownerAfter
  // A read of the after listing's object on its principal (any header plane) reads a decidable member set that holds.
  const listingHolds = (
    listing: CustodyArm,
    paths: { readonly membersPath: CodecPath; readonly memberHandlePath: CodecPath },
    holds: (members: ReadonlyMap<string, string>) => boolean,
  ): AfterHold => ({
    read: listing,
    breaks: arm =>
      vetoOnRequest(relates(p, 'same_object_owner', listing, arm), () => {
        const members = memberHandles(ownerRead(p, arm), paths)
        return members === null || !holds(members)
      }),
  })
  switch (m.kind) {
    case 'rehome_attach': {
      const container = bindCreatedEntity(
        codecDocumentOf(p, m.proberContainer),
        m.containerHandlePath,
      )
      if (!container.ok) return null
      const { handle } = container.binding
      const filedAt = (arm: CustodyArm): CodecLeaf | null => {
        const doc = boundDocument(ownerRead(p, arm), entity)
        const at = doc === null ? null : readCodecPath(doc, m.containerPath)
        return at?.ok === true ? at.leaf : null
      }
      const old = filedAt(e.ownerBefore)
      return held(
        arm => {
          const doc = boundDocument(ownerRead(p, arm), entity)
          return doc !== null && namesHandle(doc, m.containerPath, handle)
        },
        arm => {
          const leaf = filedAt(arm)
          return leaf !== null && old !== null && sameLeaf(leaf, old)
        },
      )
    }
    case 'rehome_seizure':
      return [
        {
          read: readback,
          // Any route on the principal: an undecidable principal still owes `serves` (it may be the owner's).
          breaks: arm =>
            vetoOnRequest(
              relates(p, 'same_object_owner', readback, arm),
              () => !wireDenied(p, arm),
            ) ||
            (mayRelate(relates(p, 'on_principal', readback, arm)) && serves(arm)),
        },
        exact(m.proberAfter, serves),
      ]
    case 'collection_removal': {
      const h = String(entity.handle.value)
      return [listingHolds(m.listingAfter, m, members => !members.has(h)), exact(readback, serves)]
    }
    case 'collection_birth': {
      const child = birthChild(p, probe, m)
      if (child === null) return null
      return [
        listingHolds(m.listingAfter, m, members => members.has(child)),
        exact(readback, serves),
      ]
    }
    default:
      return assertNeverTarget(m)
  }
}

const SERVED_EARLY = need({ kind: 'before', a: 'read', b: 'probe' }, 'unbound')
const SERVED_PRIOR = need({ kind: 'before', a: 'read', b: 'anchor' }, 'unbound')
const SAME_READ = need({ kind: 'same', a: 'read', b: 'readback', axis: ROUND_REQUEST }, 'unbound')

/**
 * R3-05 (`state-race-safe-get-served-flip-before-probe`): some sealed exchange already read the owner's after state,
 * wholly before the probe was sent and not provably before the owner's last pre-probe read (the re-read, else the
 * baseline). Any method counts (a "safe" `GET` may flip state), so the observed transition was on the wire before the
 * probe and nothing the probe did explains it. Per target: a `field` reads the after leaf in a whole document binding
 * the entity; (`c60-0702bc9c75`) an `html_dom_text` reads the after text at its one element `id` on a page that may
 * alias the readback's (`mayAliasPage`), or (fail closed) may be served there without a decidable reading; a self or
 * (a5a9) dependent `existence` reads a credited `404` on the readback's exact request (`ROUND_REQUEST`: another
 * principal's `404` is a denial, never an absence); (a5a9) a `rehome` reads its move's after state
 * (`rehomeAfterShown`: the prober's container at `containerPath`, the owner denied, a listing without the entity).
 * (a5a9 r2, `c60-b745401dd0`) each reader's window opens at its own old-value read: a listing at `listingBefore`, a
 * seizure's prober read also at `proberBefore` (an entity re-read never reads either).
 */
function afterServedBeforeProbe(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  after: SmallDomainOwnerRead,
  judged: EntityBindResult,
): boolean {
  const anchor = e.stability.kind === 're_read' ? e.stability.arm : e.ownerBefore
  const sights = earlyAfterRead(p, e, after, judged, anchor)
  if (sights === null) return false
  return sights.some(({ since, shows }) =>
    p.facts.some(fact => {
      const arm = p.arm(fact)
      if (arm === null || arm === probe) return false
      const arms = {
        read: fact.exchangeId,
        probe: probe.fact.exchangeId,
        anchor: since.fact.exchangeId,
      }
      const at = { arms, groups: {} }
      // Served wholly before the probe (an unordered arm may be: fail closed), and not surely before the sight's last
      // old-value read (only that order proves it reverted).
      const early = evaluateObligationTree(SERVED_EARLY, p.view, at)
      if (!mayRelate(sealedRelation(p, early, { a: arm, b: probe, axis: [] }))) return false
      if (evaluateObligationTree(SERVED_PRIOR, p.view, at).ok) return false
      return shows(arm)
    }),
  )
}

/**
 * The target's after-state readers for `afterServedBeforeProbe` (`null`: no after state this veto reads); every one
 * but a rehome's own (`rehomeAfterShown`: a listing or prober read opens at its own before read) opens at `anchor`.
 */
function earlyAfterRead(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  after: SmallDomainOwnerRead,
  judged: EntityBindResult,
  anchor: CustodyArm,
): readonly AfterSight[] | null {
  const t = e.target
  const at = (shows: AfterSight['shows']): readonly AfterSight[] => [{ since: anchor, shows }]
  switch (t.kind) {
    case 'field': {
      if (!judged.ok || after.kind !== 'served') return null
      const flipped = readCodecPath(after.document, t.fieldPath)
      if (!flipped.ok) return null
      const { binding } = judged
      const jsonAfter = after.document.kind === 'json'
      return at(arm => {
        const read = ownerRead(p, arm)
        const document = read.kind === 'served' ? read.document : serverErrorDocument(p, arm)
        // `c60-172660d814`: a read that may be served on the readback's exact request with no decidable document
        // (truncated, duplicate key) may already show the after leaf (fail closed, as `html_dom_text`). So may a whole
        // non-JSON `5xx` body before a JSON readback, whatever its markup, or one under a media type no codec decodes
        // before any readback (an HTML after page labelled `text/plain`), unless it never names the entity.
        const errorPage =
          document.kind === 'no_document' ||
          (jsonAfter && read.kind !== 'served' && document.kind !== 'unobserved')
        if (document.kind !== 'json' && (errorPage || document.kind !== 'html_form'))
          return (
            read.kind === 'unsettled' &&
            mayServe(p, arm) &&
            mayRelate(relates(p, 'same_round', e.ownerAfter, arm)) &&
            (!errorPage || errorPageMayName(p, arm, binding))
          )
        if (!entityBoundAt(binding, document).ok) return false
        const leaf = readCodecPath(document, t.fieldPath)
        return leaf.ok && sameLeaf(leaf.leaf, flipped.leaf)
      })
    }
    case 'html_dom_text': {
      const flipped = domTextRead(p, e.ownerAfter, t.id)
      // Fail closed: an unreadable after text vetoes every early read (the value layer never confirms one).
      if (flipped.kind !== 'served' || flipped.reading.kind !== 'text') return at(() => true)
      const text = flipped.reading.value
      const page = e.ownerAfter.fact.pathAndQuery
      return at(arm => {
        if (!mayAliasPage(page, arm.fact.pathAndQuery)) return false
        const read = domTextRead(p, arm, t.id)
        if (read.kind === 'served' && read.reading.kind === 'text')
          return read.reading.value === text
        // a5a9: a page that may be served there with no decidable reading (truncated, duplicate id) may show it.
        return !(read.kind === 'served' && read.reading.kind === 'absent') && mayServe(p, arm)
      })
    }
    case 'existence':
      // a5a9: a dependent child's absence is the same credited `404` on the readback's exact request.
      if (after.kind !== 'absent') return null
      return at(arm => {
        const arms = { read: arm.fact.exchangeId, readback: e.ownerAfter.fact.exchangeId }
        const r = evaluateObligationTree(SAME_READ, p.view, { arms, groups: {} })
        const rel = sealedRelation(p, r, { a: arm, b: e.ownerAfter, axis: ROUND_REQUEST })
        // `c60-172660d814`: an unsettled read that may be a `404` (unsealed, ambiguous, `gone`) may show it (fail closed).
        const mayBeAbsent = () =>
          ownerRead(p, arm).kind !== 'served' &&
          !wireServerError(p, arm) &&
          outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'not_found', 'veto')
        return vetoOnRequest(rel, mayBeAbsent)
      })
    case 'rehome':
      return rehomeAfterShown(p, e, t.move, anchor)
    default:
      return assertNeverTarget(t)
  }
}

/**
 * `recall-80c9cfb651`: a wire `5xx` credits no absence. An `envelope` error (a `2xx` body beside an error member) may
 * still sit on served data.
 */
function wireServerError(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind === 'other' && o.outcome.kind === 'error' && o.outcome.source === 'wire'
}

/**
 * R3-05 P0 (`kernel-r305-recall-80c9cfb65`): a wire `5xx` early read's body, read as a served one's: its whole codec
 * document (a `5xx` JSON body binding the entity at the after leaf still shows it); `no_document` for a whole body no
 * codec decodes (empty, or not JSON under one sealed media type neither HTML nor JSON (RFC 6839 `+json`): a bare `Bad
 * Gateway` page); else `unobserved` (not a wire `5xx`, or a cut, contradicted or undecided body: fail closed).
 */
function serverErrorDocument(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): CodecDocument | { readonly kind: 'no_document' } {
  if (!wireServerError(p, arm)) return { kind: 'unobserved' }
  const document = codecDocumentOf(p, arm)
  const v = p.view
  if (document.kind !== 'unobserved' || v.envelope(arm.ref).kind !== 'complete') return document
  // A whole uncontradicted body the codec read as no document: not JSON, nor a decided HTML form page.
  const walked = v.walkPayload(arm.ref, 'response', '')
  const text = v.rawBodyText(arm.ref, 'response')
  if ((walked.kind === 'unwalked' && walked.fact.kind === 'contradicted') || 'kind' in text)
    return document
  if (v.read(text).length === 0) return { kind: 'no_document' }
  const types = v.wireHeaders(arm.ref, 'response', 'content-type')
  if ('kind' in types || types.length !== 1) return document
  const essence = v.read(types[0]!).split(';')[0]!.trim().toLowerCase()
  const decodable =
    essence === 'text/html' || essence === 'application/json' || essence.endsWith('+json')
  return decodable ? document : { kind: 'no_document' }
}

/**
 * R3-05 P0 (`kernel-r305-recall-ef2aa2939`): a whole `5xx` body that is no JSON document may still spell the entity at
 * its after leaf (a JSON document followed by error markup, a page embedding it). Only a body that never names the
 * bound handle, raw or under its HTML or percent escapes, is ruled out (a bare gateway page). A backslash (raw or as a
 * character reference) opens an escape plane of undecided grammar and depth (`\u`, `\x`, `\-`): fail closed.
 */
function errorPageMayName(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  { handle }: EntityBinding,
): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return true
  const text = p.view.read(body)
  const id = String(handle.value)
  if (decodeHtmlCharRefs(text, 'text').includes('\\')) return true
  // No escape character: the raw text is the one reading, so a decimal id is a whole numeral (`5` is not in `502`).
  if (isDecimalIntKey(id) && !text.includes('&') && !text.includes('%'))
    return textNamesHandle(text.toLowerCase(), id)
  return responseShows(p, arm, id)
}

/** A base path percent-decoded once with a trailing slash folded (`null`: a malformed escape). */
function pagePath(pq: string): string | null {
  const path = decodeComponentOrNull(basePath(pq))
  return path !== null && path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path
}

/**
 * a5a9 (veto polarity): request target `b` may address the page `a` names: the byte-exact resource key, else the same
 * decoded base path whose query carries every key of `a`'s (alias-folded: case, `_`, `-`) with an intersecting decoded
 * value; an undecodable path or query matches (fail closed). Extra keys (a cache buster) never split the page.
 */
function mayAliasPage(a: string, b: string): boolean {
  if (exactResourceKey({ pathAndQuery: a }) === exactResourceKey({ pathAndQuery: b })) return true
  const [pa, pb] = [pagePath(a), pagePath(b)]
  if (pa !== null && pb !== null && pa !== pb) return false
  const [x, y] = [foldedQuery(a), foldedQuery(b)]
  if (x === null || y === null || pa === null || pb === null) return true
  for (const [k, vs] of x) if (!vs.some(v => (y.get(k) ?? []).includes(v))) return false
  return true
}

/** The decoded query values under alias-folded keys (`null`: an undecodable query). */
function foldedQuery(pq: string): ReadonlyMap<string, readonly string[]> | null {
  const q = queryValues(pq)
  if (q === null) return null
  const out = new Map<string, string[]>()
  for (const [k, vs] of q) {
    const key = k.toLowerCase().replaceAll('_', '').replaceAll('-', '')
    out.set(key, [...(out.get(key) ?? []), ...vs])
  }
  return out
}

function assertNeverTarget(t: never): never {
  throw new TypeError(`unknown small-domain target ${JSON.stringify(t)}`)
}

/** The later reads of the readback's request (`postReadArms`), folded like the readback. */
function postOwnerReads(
  p: FactEvidenceProjection,
  readback: CustodyArm,
): readonly SmallDomainOwnerRead[] {
  return postReadArms(p, readback).map(arm => ownerRead(p, arm))
}

/** CC-R3 `html_dom_text`: the probe and the owner readback address distinct resource keys (`exactResourceKey`). */
function pageObjectUnbound(probe: CustodyArm, readback: CustodyArm): boolean {
  const key = (arm: CustodyArm) => exactResourceKey({ pathAndQuery: arm.fact.pathAndQuery })
  return key(probe) !== key(readback)
}

type DomTextReject = readonly [
  SmallDomainTransitionReject,
  SmallDomainTransitionReject,
  SmallDomainTransitionReject,
]
const DOM_BEFORE = ['before_unserved', 'before_field_unread', 'before_outside_domain'] as const
const DOM_AFTER = ['after_unserved', 'after_field_unread', 'after_outside_domain'] as const
const DOM_DRIFT = ['stability_drift', 'stability_drift', 'stability_drift'] as const

/**
 * CC-R3 opt-in `html_dom_text`, the value layer on sealed arms: every owner read is a served whole HTML page whose ONE
 * element `id` (`htmlDomTextById`; page text elsewhere never has a position) reads a declared member; the cited re-read
 * and the baseline agree, the readback reads another member (every later read of its request the same: the stage's
 * `afterStateUnstable`). The probe's body writes exactly the after value at its declared request path (a JSON body: the
 * ONE leaf carrying it, `uniqueProbeValueLeaf`; a form body: its one entry of a top-level name). The page names the
 * entity only by its address (`entity.slotted`, owed by every addressed arm; the probe's own resource key,
 * `pageObjectUnbound`), so its text binds no handle (bodyless: H4, never).
 */
function judgeDomText(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
): SmallDomainTransitionResult | null {
  const t = e.target
  if (t.kind !== 'html_dom_text') return null
  const no = (reject: SmallDomainTransitionReject) => ({ ok: false, reject }) as const
  const { members } = t
  if (members.length < 2 || members.some((m, i) => m.length === 0 || members.indexOf(m) !== i))
    return no('degenerate_domain')
  const valueOf = (arm: CustodyArm, [unserved, unread, outside]: DomTextReject) => {
    const r = domTextRead(p, arm, t.id)
    if (r.kind !== 'served') return no(unserved)
    if (r.reading.kind !== 'text') return no(unread)
    return members.includes(r.reading.value) ? r.reading.value : no(outside)
  }
  const before = valueOf(e.ownerBefore, DOM_BEFORE)
  if (typeof before !== 'string') return before
  if (e.stability.kind === 're_read' && valueOf(e.stability.arm, DOM_DRIFT) !== before)
    return no('stability_drift')
  const after = valueOf(e.ownerAfter, DOM_AFTER)
  if (typeof after !== 'string') return after
  if (after === before) return no('no_transition')
  const intent = probeIntent(p, probe, e)
  if (intent.kind !== 'body_text') return no('probe_body_unbound')
  if (intent.codec.kind === 'json') {
    const read = readCodecPath(jsonDocument(intent.text), intent.path)
    if (!read.ok) return no('probe_value_unread')
    if (read.leaf.kind !== 'string' || read.leaf.value !== after) return no('probe_value_mismatch')
    const leaf = uniqueProbeValueLeaf(intent.text, read.leaf)
    if (leaf.kind !== 'unique' || !sameCodecPath(leaf.path, intent.path))
      return no('probe_value_ambiguous')
  } else {
    const [name, ...rest] = intent.path
    if (name?.kind !== 'key' || rest.length > 0) return no('probe_path_unbound')
    const read = readFormBodyField(intent.codec, intent.text, name.key)
    if (!read.ok)
      return no(read.reason === 'field_repeated' ? 'probe_key_repeated' : 'probe_value_unread')
    if (read.value !== after) return no('probe_value_mismatch')
  }
  return { ok: true, target: 'html_dom_text' }
}

/**
 * The probe is a decoded write (a repeated key is contradicted). Its served substantive `2xx` is already credited by
 * the boundary stage's `dischargeNegControl` (a `204` or `3xx` write never discharges a control, so never confirms).
 */
function decodedWrite(p: FactEvidenceProjection, probe: CustodyArm): boolean {
  const op = p.view.decodedOperation(probe.ref)
  return op.ok && !op.value.isReadOperation
}
