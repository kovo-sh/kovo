/**
 * PGT-D (`evaluateSmallDomainTransition`, `layer: kernel`; pure, sync, zero-I/O, zero-regex, zero-wordlist; split from
 * `./delta-witness.ts`, which keeps the 128-bit entropy ledger): the value layer of a host-attested small-domain
 * transition (boolean, enum, small integer, nullable reference, or existence -> absence). No entropy separates the probe's write from an organic
 * toggle, so the evaluator discharges the custody bar first (strict host order create < ownerBefore [< re-read] <
 * probe < ownerAfter, a write-quiet window from the create through ownerAfter, whole lossless reads, and BOTH an
 * anonymous and a third-tenant denial of the probe's own request, each write-quiet against the probe). This layer then
 * proves, on the decoded documents only: both owner reads bind the server-minted entity at its codec path, the field
 * reads a value of the declared domain in each, `beforeValue !== afterValue` (an optional owner re-read before the
 * probe saw the field unchanged), and the probe intended exactly `afterValue` (a body-bearing write's decoded value at
 * its request path, through the codec its sealed `content-type` names: JSON, or a urlencoded / multipart form body
 * whose one exact name binds an HTML form control or a top-level JSON key, `./form-request-body.ts`; or, a JSON body
 * that never names the field, the ONE request leaf holding the string / number `afterValue`: `uniqueProbeValueLeaf`);
 * a bodyless probe names no value and never binds a field (H4). Existence: the owner read the entity, then a
 * wire-credited `404` after a bodyless probe.
 */
import {
  bindCreatedEntity,
  entityBoundAt,
  formControlAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityBinding,
  type HtmlDomTextTarget,
} from './entity-binding.ts'
import { sameLeaf } from './delta-witness.ts'
import { readFormBodyField, type FormBodyCodec, type ProbeBodyCodec } from './form-request-body.ts'
import {
  formBindingMiss,
  judgeCalibratedSubmitter,
  judgeHtmlFormTransition,
  jsonDocument,
  jsonFieldDeltaMiss,
  judgeJsonCommandCalibration,
  namesFieldUnder,
  strippedEntityParent,
  underEntityParent,
  uniqueProbeValueLeaf,
  type CalibratedSubmitterReject,
  type JsonCommandCalibrationReject,
  type HtmlFormTransitionReject,
  type HtmlOwnerRead,
  type ProbeSubmission,
} from './small-domain-diff.ts'
import {
  independentCalibrationEntity,
  judgeTerminalCommandCalibration,
  ownerCalibrated,
  type CalibratedProbeIntent,
  type JsonCommandCycle,
  type TerminalCommandCalibrationReject,
} from './terminal-command-calibration.ts'
import type { RehomeMove } from './rehome-move.ts'
import type { KeyAddressCarrier } from '../support/key-address-planes.ts'

/** The declared typed domain of a small-domain field (host custody of the write's schema, never a model claim). */
export type SmallFieldDomain =
  | { readonly kind: 'boolean' }
  | { readonly kind: 'enum'; readonly members: readonly string[] }
  /** Inclusive safe-integer bounds. */
  | { readonly kind: 'small_integer'; readonly min: number; readonly max: number }
  /** A nullable foreign-key handle: `null`, a non-empty string or a safe integer. */
  | { readonly kind: 'reference' }

/**
 * Track 3: the owner's dependent child `C1` of the probed parent `P1` (its read holds `P1`'s handle at `linkPath`), and
 * the owner's older sibling twin `P2 -> C2` (`./linked-existence.ts`). `A`: a cited id, or a sealed arm.
 */
export interface DependentChildLink<A> {
  readonly childCreate: A
  /** Codec path of the child handle in `childCreate`'s response and in every child read. */
  readonly childPath: CodecPath
  readonly linkPath: CodecPath
  readonly twin: { readonly parentCreate: A; readonly childCreate: A; readonly childAfter: A }
}

/**
 * What the transition changes: one field of the entity, the entity's existence (present -> absent), (Track 3) the
 * existence of the owner's dependent child of the entity (`link`; `A`: `never` for a link-free target), or (CC-W1C)
 * its custody or collection membership (`./rehome-collection-value.ts`).
 */
export type SmallDomainTarget<A = never> =
  | { readonly kind: 'field'; readonly fieldPath: CodecPath; readonly domain: SmallFieldDomain }
  /** `link?: never`: a self existence never carries a dependent link (the two arms stay exclusive). */
  | { readonly kind: 'existence'; readonly link?: never }
  | { readonly kind: 'existence'; readonly link: DependentChildLink<A> }
  /** CC-W1C: the entity's custody moves (attach, seizure) or it leaves the owner's collection. */
  | { readonly kind: 'rehome'; readonly move: RehomeMove<A> }
  | HtmlDomTextTarget

/**
 * A sealed owner read, folded by the evaluator: a served whole document (with the request target it was read at, the
 * base an HTML form's `action` resolves against), a wire-credited `404`, or neither.
 */
export type SmallDomainOwnerRead =
  | { readonly kind: 'served'; readonly url: string; readonly document: CodecDocument }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unsettled' }

/**
 * The probe's intent: no request body, a sealed raw body read at a declared request path through the codec its sealed
 * `content-type` names (JSON: a repeated key has no paths; a form body: the control name a `html_form` path ends in),
 * a body bound to nothing, or an owner-calibrated intent (`judgeCalibratedTransition`, `judgeCalibratedCommand`).
 */
export type SmallDomainProbeIntent =
  | { readonly kind: 'bodyless' }
  | {
      readonly kind: 'body_text'
      readonly codec: ProbeBodyCodec
      readonly text: string
      readonly path: CodecPath
    }
  | { readonly kind: 'body_unbound' }
  /** Gap 2A W2 / CC-R3 / DJ-3: an owner-calibrated form submitter or REST/JSON command (`./terminal-command-calibration.ts`). */
  | CalibratedProbeIntent<SmallDomainOwnerRead>

export interface SmallDomainTransitionWitness {
  /** The host-observed (server-minted) create response of the principal_b entity. */
  readonly createResponse: CodecDocument
  readonly entityPath: CodecPath
  readonly target: SmallDomainTarget<unknown>
  readonly ownerBefore: SmallDomainOwnerRead
  /** An optional owner re-read between `ownerBefore` and the probe: the field must not drift on read. */
  readonly stability:
    | { readonly kind: 'single_read' }
    | { readonly kind: 're_read'; readonly read: SmallDomainOwnerRead }
  readonly ownerAfter: SmallDomainOwnerRead
  /** Gap 2A W1: every later owner read of the readback's request (`after === after'`: the flip must persist). */
  readonly postReads: readonly SmallDomainOwnerRead[]
  readonly intent: SmallDomainProbeIntent
  /** Gap 2A W1: the probe's request line (an HTML read binds only its one form targeting it) and acting principal. */
  readonly submission: ProbeSubmission
  /** DJ-BHW F3: a body-keyed probe's sealed key carrier (`isBodyKeySubtreeFieldPath`). */
  readonly bodyKeySubtree?: BodyKeySubtreeBinding
}

/**
 * DJ-BHW F3: a body-keyed probe's sealed key carrier and principal_b's handle, and the leaf the key control's actor
 * readback read at the field after the actor sent the probe's own body under its own key (`null`: another field).
 */
export interface BodyKeySubtreeBinding {
  readonly carrier: KeyAddressCarrier
  readonly handle: string
  readonly actorAfter: CodecLeaf | null
}

/**
 * DJ-BHW F3: `intentPath` names `fieldPath` strictly inside the map key `handle`'s own subtree (the form name
 * `containerKey[handle][field]`, or the JSON path `[...parentPointer, handle, ...fieldPath]`), never a sibling field.
 */
export function isBodyKeySubtreeFieldPath(
  { carrier: c, handle }: BodyKeySubtreeBinding,
  intentPath: CodecPath,
  fieldPath: CodecPath,
): boolean {
  const [field, ...rest] = fieldPath
  if (handle === '' || field === undefined) return false
  if (c.plane === 'form_key') {
    const ok = field.kind === 'key' && rest.length === 0
    const name = ok ? `${c.containerKey}[${handle}][${field.key}]` : null
    return name !== null && sameCodecPath(intentPath, [{ kind: 'key', key: name }])
  }
  // The key grammar never slots a key spelling `~` or `/`: each pointer component is a key, or an array index.
  const parent = c.parentPointer.split('/').slice(1)
  const prefix = intentPath.slice(0, parent.length)
  const tail = intentPath.slice(parent.length)
  return (
    prefix.every((s, i) => (s.kind === 'key' ? s.key : String(s.index)) === parent[i]) &&
    sameCodecPath(tail, [{ kind: 'key', key: handle }, ...fieldPath])
  )
}

export type SmallDomainTransitionReject =
  | 'entity_unbound'
  | 'field_is_entity_handle'
  | 'degenerate_domain'
  | 'before_unserved'
  | 'before_entity_unbound'
  | 'before_field_unread'
  | 'before_outside_domain'
  | 'stability_drift'
  | 'after_unserved'
  | 'after_entity_unbound'
  | 'after_field_unread'
  | 'after_outside_domain'
  | 'reference_kind_drift'
  | 'no_transition'
  | 'after_not_absent'
  | 'probe_body_unbound'
  | 'probe_path_unbound'
  | 'probe_value_unread'
  | 'probe_key_repeated'
  | 'probe_value_mismatch'
  | 'probe_value_absent'
  | 'probe_value_ambiguous'
  | 'readback_unstable'
  | 'post_control_re_read_missing'
  | 'probe_entity_unbound'
  | 'calibration_not_owner'
  | 'calibration_entity_unbound'
  | 'calibration_field_unread'
  | 'linked_existence_unsealed'
  | 'rehome_unsealed'
  | 'html_dom_text_unsealed'
  | 'probe_value_monotonic'
  | HtmlFormTransitionReject
  | CalibratedSubmitterReject
  | JsonCommandCalibrationReject
  | TerminalCommandCalibrationReject

export type SmallDomainTransitionResult =
  | { readonly ok: true; readonly target: SmallDomainTarget['kind'] }
  | { readonly ok: false; readonly reject: SmallDomainTransitionReject }

function assertNeverTarget(t: never): never {
  throw new TypeError(`unknown small-domain target ${JSON.stringify(t)}`)
}

/** The declared domain admits at least two distinct values (else no transition is observable). */
function domainAdmissible(d: SmallFieldDomain): boolean {
  switch (d.kind) {
    case 'boolean':
    case 'reference':
      return true
    case 'enum':
      return (
        d.members.length >= 2 &&
        d.members.every((m, i) => m.length > 0 && d.members.indexOf(m) === i)
      )
    case 'small_integer':
      return Number.isSafeInteger(d.min) && Number.isSafeInteger(d.max) && d.max > d.min
    default:
      return assertNeverField(d)
  }
}

function assertNeverField(d: never): never {
  throw new TypeError(`unknown small field domain ${JSON.stringify(d)}`)
}

function inDomain(d: SmallFieldDomain, leaf: CodecLeaf): boolean {
  switch (d.kind) {
    case 'boolean':
      return leaf.kind === 'boolean'
    case 'enum':
      return leaf.kind === 'string' && d.members.includes(leaf.value)
    case 'small_integer':
      return (
        leaf.kind === 'number' &&
        Number.isSafeInteger(leaf.value) &&
        leaf.value >= d.min &&
        leaf.value <= d.max
      )
    case 'reference':
      return (
        leaf.kind === 'null' ||
        (leaf.kind === 'string' && leaf.value.length > 0) ||
        (leaf.kind === 'number' && Number.isSafeInteger(leaf.value))
      )
    default:
      return assertNeverField(d)
  }
}

type FieldRead =
  | { readonly ok: true; readonly leaf: CodecLeaf }
  | { readonly ok: false; readonly reject: SmallDomainTransitionReject }

/** The served document binds the entity and reads an in-domain value at the field path. */
function readField(
  binding: EntityBinding,
  read: SmallDomainOwnerRead,
  fieldPath: CodecPath,
  domain: SmallFieldDomain,
  rejects: readonly [
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
    SmallDomainTransitionReject,
  ],
): FieldRead {
  const [unserved, unbound, unread, outside] = rejects
  if (read.kind !== 'served') return { ok: false, reject: unserved }
  if (!entityBoundAt(binding, read.document).ok) return { ok: false, reject: unbound }
  const r = readCodecPath(read.document, fieldPath)
  if (!r.ok) return { ok: false, reject: unread }
  if (!inDomain(domain, r.leaf)) return { ok: false, reject: outside }
  return { ok: true, leaf: r.leaf }
}

const BEFORE = [
  'before_unserved',
  'before_entity_unbound',
  'before_field_unread',
  'before_outside_domain',
] as const
const AFTER = [
  'after_unserved',
  'after_entity_unbound',
  'after_field_unread',
  'after_outside_domain',
] as const
const RE_READ = [
  'stability_drift',
  'stability_drift',
  'stability_drift',
  'stability_drift',
] as const

const no = (reject: SmallDomainTransitionReject): SmallDomainTransitionResult => ({
  ok: false,
  reject,
})

function judgeFieldTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
  target: Extract<SmallDomainTarget, { readonly kind: 'field' }>,
): SmallDomainTransitionResult {
  if (sameCodecPath(w.entityPath, target.fieldPath)) return no('field_is_entity_handle')
  if (!domainAdmissible(target.domain)) return no('degenerate_domain')
  const { intent } = w
  if (intent.kind === 'calibrated_form_submitter')
    return judgeCalibratedTransition(w, binding, target, intent)
  if (intent.kind === 'calibrated_json_command')
    return judgeCalibratedCommand(w, binding, target, intent)
  const stability = w.stability.kind === 're_read' ? [w.stability.read] : []
  const unbound = htmlFormBindingMiss(
    [w.ownerBefore, ...stability, w.ownerAfter],
    target.fieldPath,
    w.submission,
  )
  if (unbound !== null) return no(unbound)
  const before = readField(binding, w.ownerBefore, target.fieldPath, target.domain, BEFORE)
  if (!before.ok) return no(before.reject)
  if (w.stability.kind === 're_read') {
    const again = readField(binding, w.stability.read, target.fieldPath, target.domain, RE_READ)
    if (!again.ok || !sameLeaf(again.leaf, before.leaf)) return no('stability_drift')
  }
  const after = readField(binding, w.ownerAfter, target.fieldPath, target.domain, AFTER)
  if (!after.ok) return no(after.reject)
  // A nullable reference moves between `null` and a handle, never between kinds (`5` / `"5"` is a serializer).
  if (
    target.domain.kind === 'reference' &&
    before.leaf.kind !== 'null' &&
    after.leaf.kind !== 'null' &&
    before.leaf.kind !== after.leaf.kind
  )
    return no('reference_kind_drift')
  if (sameLeaf(before.leaf, after.leaf)) return no('no_transition')
  // Gap 4b / CC-R3: a JSON readback binds its sole changed scalar position, or a key-aligned persisted multi-field delta.
  const reRead = stability[0] === undefined ? null : docOf(stability[0])
  const request = intent.kind === 'body_text' && intent.codec.kind === 'json'
  const body: CodecDocument = request ? jsonDocument(intent.text) : { kind: 'unobserved' }
  const parent = strippedEntityParent(body, w.entityPath, target.fieldPath) // K8: read under `data`
  const json = jsonFieldDeltaMiss(
    docOf(w.ownerBefore),
    reRead,
    docOf(w.ownerAfter),
    target.fieldPath,
    { request: underEntityParent(body, parent), persisted: w.postReads.map(docOf) },
  )
  if (json !== null) return no(json)
  const bracketed = w.stability.kind === 're_read' || w.postReads.length > 0
  const leaves = [before.leaf, after.leaf] as const
  const bound = intentBinds(
    intent,
    w.ownerAfter,
    target,
    leaves,
    [bracketed, parent],
    w.bodyKeySubtree,
  )
  if (!bound.ok) return bound
  const html = htmlFormMiss(w, target.fieldPath)
  if (html !== null) return no(html)
  for (const read of w.postReads) {
    const again = readField(binding, read, target.fieldPath, target.domain, RE_READ)
    if (!again.ok || !sameLeaf(again.leaf, after.leaf)) return no('readback_unstable')
  }
  return bound
}

const docOf = (r: SmallDomainOwnerRead): CodecDocument =>
  r.kind === 'served' ? r.document : { kind: 'unobserved' }

type FieldTarget = Extract<SmallDomainTarget, { readonly kind: 'field' }>
type CalibratedIntent = Extract<
  SmallDomainProbeIntent,
  { readonly kind: 'calibrated_form_submitter' }
>
type CommandIntent = Extract<SmallDomainProbeIntent, { readonly kind: 'calibrated_json_command' }>

/** The probe's intent binds exactly the after value of the observed field (H4: a bodyless probe binds none). */
function intentBinds(
  intent: Exclude<SmallDomainProbeIntent, CalibratedIntent | CommandIntent>,
  ownerAfter: SmallDomainOwnerRead,
  target: FieldTarget,
  [before, after]: readonly [CodecLeaf, CodecLeaf],
  [bracketed, parent]: readonly [boolean, CodecPath | null],
  bodyKeySubtree: BodyKeySubtreeBinding | undefined,
): SmallDomainTransitionResult {
  switch (intent.kind) {
    // H4: a bodyless probe names no value, so a field flip (a rotating nonce, a clock string) never binds to it; only
    // `existence` (judged below) credits a bodyless probe.
    case 'bodyless':
    case 'body_unbound':
      return no('probe_body_unbound')
    case 'body_text': {
      // R3-05: the intent names the observed field itself, or (`crossKeyIntent`) the ONE JSON request leaf carrying
      // the after value; an unrelated body value of the same kind binds nothing.
      // DJ-BHW F3: a body-keyed probe names the field only inside principal_b's own map-key subtree.
      if (bodyKeySubtree !== undefined) {
        if (!isBodyKeySubtreeFieldPath(bodyKeySubtree, intent.path, target.fieldPath))
          return no('probe_path_unbound')
      } else if (!namesFieldUnder(parent, intent.path, target.fieldPath))
        return crossKeyIntent(intent, target.fieldPath, [before, after], [bracketed, parent])
      const intended = intendedLeaf(intent, ownerAfter)
      if (!intended.ok) return no(intended.reject)
      // The control's actor sent this body keyed by its own handle and read `actorAfter` (the server's own decoding),
      // which binds only a probe string spelling exactly that typed leaf: the control's move alone never names it.
      const calibrated = bodyKeySubtree?.actorAfter
      const spelled = calibrated != null && spellsLeaf(intended.leaf, calibrated)
      return sameLeaf(intended.leaf, after) || (spelled && sameLeaf(calibrated, after))
        ? { ok: true, target: 'field' }
        : no('probe_value_mismatch')
    }
    default:
      return assertNeverIntent(intent)
  }
}

const CALIBRATION = [
  'calibration_entity_unbound',
  'calibration_entity_unbound',
  'calibration_field_unread',
  'calibration_field_unread',
] as const
const AFTER_AGAIN = [
  'readback_unstable',
  'readback_unstable',
  'readback_unstable',
  'readback_unstable',
] as const

/** The reject of an unserved calibrated read, in `judgeCalibratedTransition`'s read order. */
const UNSERVED_CALIBRATED = [
  'before_unserved',
  'stability_drift',
  'after_unserved',
  'readback_unstable',
  'calibration_entity_unbound',
  'calibration_entity_unbound',
] as const

/**
 * Gap 2A W2 (Move 6): an HTML action-button write (`<button name value>`) whose body never names the field it flips.
 * The value layer binds the victim and calibration entities on every read, requires the owner's post-control re-read
 * (`post_control_re_read_missing`), an owner who is not the prober and created and submitted the calibration entity
 * (`calibration_not_owner`), and an independent calibration entity (another handle at the victim's `entityPath`,
 * `calibration_entity_unbound`). `./small-domain-diff.ts` `judgeCalibratedSubmitter` then settles the form, submitter
 * and directional calibration bar, and a form carrying the entity handle as a control must carry each cycle's own
 * handle in its body (`probe_entity_unbound` / `calibration_entity_unbound`). Every read is an HTML page (a JSON read
 * never carries a form submitter).
 */
function judgeCalibratedTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
  target: FieldTarget,
  intent: CalibratedIntent,
): SmallDomainTransitionResult {
  const cal = intent.calibration
  if (w.stability.kind !== 're_read') return no('post_control_re_read_missing')
  const reads = [
    w.ownerBefore,
    w.stability.read,
    w.ownerAfter,
    intent.afterAgain,
    cal.before,
    cal.after,
  ]
  // HTML-only scope: a JSON (or any non-form) body, or a served non-HTML read, never carries a form submitter.
  const nonHtml = reads.some(r => r.kind === 'served' && r.document.kind !== 'html_form')
  if (nonHtml || ![intent.body, cal.body].every(formBody)) return no('probe_form_unbound')
  if (!ownerCalibrated(cal.principals, w.submission.actorIds)) return no('calibration_not_owner')
  const calBound = independentCalibrationEntity(cal.createResponse, w.entityPath, binding)
  if (calBound === null) return no('calibration_entity_unbound')
  const pages = reads.map(htmlPage)
  const [tBefore, tReRead, tAfter, tAgain, cBefore, cAfter] = pages
  const unserved = pages.findIndex(p => p === null)
  if (unserved >= 0 || !tBefore || !tReRead || !tAfter || !tAgain || !cBefore || !cAfter)
    return no(UNSERVED_CALIBRATED[unserved] ?? 'probe_form_unbound')
  const { fieldPath, domain } = target
  const miss = judgeCalibratedSubmitter({
    formKey: intent.formKey,
    submitter: { name: intent.submitterName, value: intent.submitterValue },
    fieldPath,
    target: {
      before: tBefore,
      reRead: tReRead,
      after: tAfter,
      afterAgain: tAgain,
      submission: w.submission,
      body: intent.body,
      actorIds: w.submission.actorIds,
    },
    calibration: { before: cBefore, after: cAfter, submission: cal.submission, body: cal.body },
  })
  if (miss !== null) return no(miss)
  const before = readField(binding, w.ownerBefore, fieldPath, domain, BEFORE)
  if (!before.ok) return no(before.reject)
  const again = readField(binding, w.stability.read, fieldPath, domain, RE_READ)
  if (!again.ok || !sameLeaf(again.leaf, before.leaf)) return no('stability_drift')
  const after = readField(binding, w.ownerAfter, fieldPath, domain, AFTER)
  if (!after.ok) return no(after.reject)
  if (sameLeaf(before.leaf, after.leaf)) return no('no_transition')
  const afterAgain = readField(binding, intent.afterAgain, fieldPath, domain, AFTER_AGAIN)
  if (!afterAgain.ok || !sameLeaf(afterAgain.leaf, after.leaf)) return no('readback_unstable')
  for (const r of [cal.before, cal.after]) {
    const read = readField(calBound, r, fieldPath, domain, CALIBRATION)
    if (!read.ok) return no(read.reject)
  }
  if (!bodyNamesOwnHandle(binding, intent.formKey, intent.body)) return no('probe_entity_unbound')
  if (!bodyNamesOwnHandle(calBound, intent.formKey, cal.body))
    return no('calibration_entity_unbound')
  for (const read of w.postReads) {
    const later = readField(binding, read, fieldPath, domain, RE_READ)
    if (!later.ok || !sameLeaf(later.leaf, after.leaf)) return no('readback_unstable')
  }
  return { ok: true, target: 'field' }
}

/**
 * CC-R3 `P_cal` / `P_cal2`: a REST/JSON command whose body never names the value it sets. The value layer requires the
 * owner's post-control re-read, an owner-made calibration on an independent entity (another handle at `entityPath`),
 * and every read bound and in the field's declared domain; `./small-domain-diff.ts` `judgeJsonCommandCalibration`
 * then settles command congruence, the `P_cal` direction, the `P_cal2` terminal / toggle bar and calibrated side effects.
 * DJ-3 `P_term`: a state-refused `cmd2` adds `judgeTerminalCommandCalibration` beside the owner's untouched control `C0`
 * (a third independent owner entity, bound and read in the field's domain).
 */
function judgeCalibratedCommand(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
  { fieldPath, domain }: FieldTarget,
  intent: CommandIntent,
): SmallDomainTransitionResult {
  const cal = intent.calibration
  if (w.stability.kind !== 're_read') return no('post_control_re_read_missing')
  if (!ownerCalibrated(cal.principals, w.submission.actorIds)) return no('calibration_not_owner')
  const calBound = independentCalibrationEntity(cal.createResponse, w.entityPath, binding)
  if (calBound === null) return no('calibration_entity_unbound')
  const [first, second] = cal.cycles
  type Rejects = Parameters<typeof readField>[4]
  const reads: readonly (readonly [EntityBinding, SmallDomainOwnerRead, Rejects])[] = [
    [binding, w.ownerBefore, BEFORE],
    [binding, w.stability.read, RE_READ],
    [binding, w.ownerAfter, AFTER],
    [binding, intent.afterAgain, AFTER_AGAIN],
    ...[cal.before, first.after, second.after].map(r => [calBound, r, CALIBRATION] as const),
  ]
  for (const [b, read, rejects] of reads) {
    const r = readField(b, read, fieldPath, domain, rejects)
    if (!r.ok) return no(r.reject)
  }
  const handle = (b: EntityBinding): string => String(b.handle.value)
  const line = (c: JsonCommandCycle<SmallDomainOwnerRead>) => ({
    submission: c.submission,
    body: c.body,
    handle: handle(calBound),
  })
  const miss = judgeJsonCommandCalibration({
    fieldPath,
    actorIds: w.submission.actorIds,
    target: {
      submission: w.submission,
      body: intent.body,
      handle: handle(binding),
      before: docOf(w.ownerBefore),
      reRead: docOf(w.stability.read),
      after: docOf(w.ownerAfter),
      afterAgain: docOf(intent.afterAgain),
    },
    calibration: {
      before: docOf(cal.before),
      first: { ...line(first), after: docOf(first.after) },
      second: { ...line(second), after: docOf(second.after) },
    },
  })
  if (miss !== null) return no(miss)
  if (cal.settle.kind === 'terminal_refused') {
    const c0 = cal.settle.control
    // `C0` is a third entity: another handle than the victim's and the calibration's.
    const ctl = independentCalibrationEntity(c0.createResponse, w.entityPath, binding)
    if (
      ctl === null ||
      independentCalibrationEntity(c0.createResponse, w.entityPath, calBound) === null
    )
      return no('calibration_entity_unbound')
    for (const r of [c0.before, c0.after]) {
      const read = readField(ctl, r, fieldPath, domain, CALIBRATION)
      if (!read.ok) return no(read.reject)
    }
    const term = judgeTerminalCommandCalibration({
      domainKind: domain.kind,
      fieldPath,
      calBefore: docOf(cal.before),
      after1: docOf(first.after),
      after2: docOf(second.after),
      controlBefore: docOf(c0.before),
      controlAfter: docOf(c0.after),
    })
    if (!term.ok) return no(term.reason)
  }
  const after = readField(binding, w.ownerAfter, fieldPath, domain, AFTER)
  if (!after.ok) return no(after.reject)
  for (const read of w.postReads) {
    const later = readField(binding, read, fieldPath, domain, RE_READ)
    if (!later.ok || !sameLeaf(later.leaf, after.leaf)) return no('readback_unstable')
  }
  return { ok: true, target: 'field' }
}

const formBody = (b: { readonly codec: FormBodyCodec }): boolean =>
  b.codec.kind === 'form_urlencoded' || b.codec.kind === 'multipart_form'

const htmlPage = (r: SmallDomainOwnerRead): HtmlOwnerRead | null =>
  r.kind === 'served' && r.document.kind === 'html_form'
    ? { url: r.url, document: r.document }
    : null

/**
 * A submitted form that holds the entity handle as a control (`entityPath` under `formKey`) selects the entity by its
 * body: that body must name the control exactly once with this cycle's own handle (a form without it: vacuous).
 */
function bodyNamesOwnHandle(
  binding: EntityBinding,
  formKey: string,
  body: { readonly codec: FormBodyCodec; readonly text: string },
): boolean {
  const [form, name] = binding.path
  if (binding.path.length !== 2 || form?.kind !== 'key' || form.key !== formKey) return true
  if (name?.kind !== 'key') return false
  const read = readFormBodyField(body.codec, body.text, name.key)
  return read.ok && read.value === String(binding.handle.value)
}

/**
 * Gap 2A W1: the HTML owner reads of a field transition bind the probe only through their one form targeting its
 * request line (`./small-domain-diff.ts` `formBindingMiss`); a served JSON read beside an HTML one binds nothing.
 * `null`: no read is an HTML page, or every one binds.
 */
export function htmlFormBindingMiss(
  reads: readonly SmallDomainOwnerRead[],
  fieldPath: CodecPath,
  submission: ProbeSubmission,
): HtmlFormTransitionReject | null {
  const served = reads.flatMap(r => (r.kind === 'served' ? [r] : []))
  const pages = served.flatMap(r =>
    r.document.kind === 'html_form' ? [{ url: r.url, document: r.document }] : [],
  )
  if (pages.length === 0) return null
  if (pages.length !== served.length) return 'ambiguous_form_control'
  return formBindingMiss(pages, fieldPath, submission)
}

/**
 * Gap 2A W1: an HTML owner read is judged by `./small-domain-diff.ts` (form binding, per-read closed domain, the
 * multi-leaf delta); a form-encoded probe is its only intent. JSON reads keep the JSON bar alone.
 */
function htmlFormMiss(
  w: SmallDomainTransitionWitness,
  fieldPath: CodecPath,
): HtmlFormTransitionReject | null {
  const stability = w.stability.kind === 're_read' ? w.stability.read : null
  const reads = [w.ownerBefore, w.ownerAfter, ...(stability === null ? [] : [stability])]
  const pages = reads.map(htmlPage)
  if (pages.every(r => r === null)) return null
  const [before, after, reRead] = pages
  if (before == null || after == null || (stability !== null && reRead == null))
    return 'ambiguous_form_control'
  const { intent } = w
  if (intent.kind !== 'body_text' || intent.codec.kind === 'json') return 'probe_form_unbound'
  return judgeHtmlFormTransition({
    before,
    reRead: reRead ?? null,
    after,
    fieldPath,
    submission: w.submission,
    body: { codec: intent.codec, text: intent.text },
  })
}

/** A probe string spelling a typed readback leaf exactly (`"true"` for `true`, `"3"` for `3`; `null` has none). */
const spellsLeaf = (text: CodecLeaf, typed: CodecLeaf): boolean =>
  text.kind === 'string' &&
  typed.kind !== 'null' &&
  typed.kind !== 'string' &&
  text.value === String(typed.value)

/**
 * The value the probe's body writes at the intent path. JSON reads the decoded tree at the path; a form body writes
 * one flat name, so it binds only an `html_form` readback's control path (`[form key, name]`) or a JSON readback's
 * top-level key (`[name]`), read as a string (never coerced: `archived=true` is not JSON `true`) when the
 * body carries that exact name exactly once (a repeated or case-variant key fails closed). A checkbox control reads
 * `true` only for its exact `on` value (an unchecking body names nothing and never binds).
 */
function intendedLeaf(
  intent: Extract<SmallDomainProbeIntent, { readonly kind: 'body_text' }>,
  after: SmallDomainOwnerRead,
): FieldRead {
  const { codec, text, path } = intent
  const miss = (reject: SmallDomainTransitionReject): FieldRead => ({ ok: false, reject })
  if (codec.kind === 'json') {
    const read = readCodecPath(jsonDocument(text), path)
    return read.ok ? read : miss('probe_value_unread')
  }
  const name = path.at(-1)
  const doc = after.kind === 'served' ? after.document : null
  const flat =
    doc?.kind === 'html_form' ? path.length === 2 && path[0]?.kind === 'key' : path.length === 1
  if ((doc?.kind !== 'html_form' && doc?.kind !== 'json') || !flat || name?.kind !== 'key')
    return miss('probe_value_unread')
  const read = readFormBodyField(codec, text, name.key)
  if (!read.ok)
    return miss(read.reason === 'field_repeated' ? 'probe_key_repeated' : 'probe_value_unread')
  const reading = doc.kind === 'html_form' ? formControlAt(doc, path)?.control.reading : undefined
  if (reading?.kind === 'value' && reading.domain.kind === 'checkbox_boolean')
    return read.value === reading.domain.on
      ? { ok: true, leaf: { kind: 'boolean', value: true } }
      : miss('probe_value_mismatch')
  return { ok: true, leaf: { kind: 'string', value: read.value } }
}

/**
 * A probe body key other than the observed field: a JSON body that never holds the field's own path, carrying the
 * after value (a string or number: a boolean / null names no field) at exactly ONE leaf, that leaf at the intent path
 * (`uniqueProbeValueLeaf`). No copy: `probe_value_absent`; two or more readings: `probe_value_ambiguous`. CC-R3
 * non-monotonic narrowing: a number step a counted request explains (a unit tick, `|after - before| = 1`, or the request
 * value applied as a delta, `before = 0` or `before = 2 * after`) binds only when an owner read other than the
 * baseline / readback pair brackets the controls (`bracketed`: the pre-probe re-read or a later read, where a counter
 * ticking on every request shows), else `probe_value_monotonic`.
 */
function crossKeyIntent(
  intent: Extract<SmallDomainProbeIntent, { readonly kind: 'body_text' }>,
  fieldPath: CodecPath,
  [before, after]: readonly [CodecLeaf, CodecLeaf],
  [bracketed, parent]: readonly [boolean, CodecPath | null],
): SmallDomainTransitionResult {
  if (intent.codec.kind !== 'json' || (after.kind !== 'string' && after.kind !== 'number'))
    return no('probe_path_unbound')
  const step =
    after.kind === 'number' && before.kind === 'number' ? Math.abs(after.value - before.value) : 0
  if (!bracketed && (step === 1 || (step > 0 && step === Math.abs(Number(after.value)))))
    return no('probe_value_monotonic')
  const doc = jsonDocument(intent.text)
  if (doc.kind !== 'json') return no('probe_value_unread')
  // The body names the observed field itself (with another value): the intent is that field, never a sibling copy.
  // K8: a body re-rooted under the stripped entity parent names it at its relative path too.
  if (readCodecPath(underEntityParent(doc, parent), fieldPath).ok) return no('probe_path_unbound')
  const leaf = uniqueProbeValueLeaf(intent.text, after)
  switch (leaf.kind) {
    case 'unique':
      return sameCodecPath(leaf.path, intent.path)
        ? { ok: true, target: 'field' }
        : no('probe_path_unbound')
    case 'absent':
      return no('probe_value_absent')
    case 'ambiguous':
      return no('probe_value_ambiguous')
    case 'unread':
      return no('probe_value_unread')
    default: {
      const unreachable: never = leaf
      throw new TypeError(`unknown probe value leaf ${JSON.stringify(unreachable)}`)
    }
  }
}

function assertNeverIntent(i: never): never {
  throw new TypeError(`unknown probe intent ${JSON.stringify(i)}`)
}

/** Existence: the owner read the bound entity (twice, if re-read), and after the bodyless probe read a `404`. */
function judgeExistenceTransition(
  w: SmallDomainTransitionWitness,
  binding: EntityBinding,
): SmallDomainTransitionResult {
  const served = (r: SmallDomainOwnerRead): boolean =>
    r.kind === 'served' && entityBoundAt(binding, r.document).ok
  if (w.ownerBefore.kind !== 'served') return no('before_unserved')
  if (!served(w.ownerBefore)) return no('before_entity_unbound')
  if (w.stability.kind === 're_read' && !served(w.stability.read)) return no('stability_drift')
  if (w.ownerAfter.kind !== 'absent') return no('after_not_absent')
  return w.intent.kind === 'bodyless' ? { ok: true, target: 'existence' } : no('probe_body_unbound')
}

/**
 * Settles the value layer of one small-domain transition (module doc, PGT-D). Custody (host order, quiet window,
 * whole reads, both negative controls) is the evaluator's; this judges only the decoded documents it is handed.
 */
export function evaluateSmallDomainTransition(
  w: SmallDomainTransitionWitness,
): SmallDomainTransitionResult {
  const bound = bindCreatedEntity(w.createResponse, w.entityPath)
  if (!bound.ok) return no('entity_unbound')
  switch (w.target.kind) {
    case 'field':
      return judgeFieldTransition(w, bound.binding, w.target)
    case 'existence':
      // Track 3: a dependent child is judged on its sealed arms (`./linked-existence.ts`), never on this value layer.
      return w.target.link === undefined
        ? judgeExistenceTransition(w, bound.binding)
        : no('linked_existence_unsealed')
    case 'rehome':
    case 'html_dom_text':
      // CC-W1C / CC-R3: judged on sealed arms (`./rehome-collection-value.ts`, `./state-transition-stage.ts`).
      return no(w.target.kind === 'rehome' ? 'rehome_unsealed' : 'html_dom_text_unsealed')
    default:
      return assertNeverTarget(w.target)
  }
}
