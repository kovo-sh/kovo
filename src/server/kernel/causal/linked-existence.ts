/**
 * Track 3 (`PRIMITIVES-JAM: c`): the canary-less dependent cascade delete of a small-domain `existence` transition
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * A form write that names only the victim's parent `P1` (never its child `C1`) and makes the owner's dependent `C1`
 * vanish confirms through `./evaluator.ts` `smallDomainStage` (strict host order, the owner's post-control re-read,
 * anonymous and third-tenant denials of the probe's own request before that re-read, a write-quiet window, a PRG
 * acceptance through the probe's one follow-up `GET`), with `OWN_TARGET_DELTA` replaced by an origin binding (the probe
 * addresses `P1`, the owner reads `C1`) and the parent bound here instead of on a request path slot. This module judges
 * the dependent link on sealed arms only:
 *  - custody (`LINKED_CUSTODY`): the owner created `P2 < C2` strictly before `P1 < C1` (`C2` before `C1`, `P2` before
 *    `P1`), `C1`'s create precedes the owner's first read, every create and the owner's reads share the owner's origin
 *    and principal (an inbound child another principal filed is `linked_child_not_owner`), the probe's actor created
 *    no child, and the owner's later whole read of `C2` (strictly after the absence, on its origin, principal and
 *    header plane, write-quiet since it) closes the window;
 *  - twin lines (`twinLine`): each twin arm sends its target arm's request line with only the target's own handle
 *    swapped for the twin's (`P2`'s create is `P1`'s line, `C2`'s create is `C1`'s with `P1 -> P2`, the read of `C2`
 *    is the `C1` readback's with `C1 -> C2`), so the twin is the same entity class on the same collection route and
 *    is read the same way: another class a selective purge evicts, another read route or an owner write never stands
 *    in for the negative control;
 *  - minted entities (`./entity-request-custody.ts`): `C1`, `P2` and `C2` are server-minted, and every `C1` / `C2`
 *    read addresses its child at the create's path slot;
 *  - values: `P1 != P2`, `C1 != C2`, both owner reads of `C1` before the probe are served, bind `C1` and hold `P1`'s
 *    handle at `linkPath`; the readback after the probe and the later read of `C2` are read operations; the readback is
 *    a wire-credited `404` (`ownerRead` folds `absent`, as for a self existence: a redirect, even a non-auth-sink one
 *    back to the read target, never shows the child gone); the later read of `C2` is served, binds `C2` and holds
 *    `P2`'s handle (absence is no session expiry, TTL eviction or global wipe); the probe's form body
 *    (`application/x-www-form-urlencoded` /
 *    `multipart/form-data`) names `P1` exactly once at its declared field, and neither its target nor its body carries
 *    `C1`'s handle in any decoded view.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { ObligationResult } from '../primitives/obligation-types.ts'
import { requestPlanesWitnessAbsence } from '../support/decoded-request-plane.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import type {
  DependentChildLink,
  SmallDomainOwnerRead,
  SmallDomainTarget,
} from './delta-witness.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  sameCodecPath,
  type CodecLeaf,
  type CodecPath,
  type EntityBinding,
  type EntityHandle,
} from './entity-binding.ts'
import { assessEntityRequestCustody } from './entity-request-custody.ts'
import { probeIntent, type SmallDomainTransitionEffect } from './evaluator-helpers.ts'
import { readFormBodyField } from './form-request-body.ts'
import { codecDocumentOf, ownerRead } from './sealed-owner-read.ts'

const OWNER = ['origin', 'principal'] as const
/** The later twin read is the absence read's principal and header plane on its origin (its target is another child). */
const TWIN_READ = ['origin', 'principal', 'requestPlane'] as const

/**
 * Arms: `create` = `P1`, `child` = `C1`, `twinParent` = `P2`, `twinChild` = `C2`, `baseline` / `readback` = the owner's
 * reads of `C1` around the probe `write`, `twinAfter` = the owner's later read of `C2`.
 */
const LINKED_CUSTODY = all(
  need({ kind: 'before', a: 'twinParent', b: 'twinChild' }, 'linked_twin_child_precedes_parent'),
  need({ kind: 'before', a: 'twinParent', b: 'create' }, 'linked_twin_not_older'),
  need({ kind: 'before', a: 'twinChild', b: 'child' }, 'linked_twin_not_older'),
  need({ kind: 'before', a: 'create', b: 'child' }, 'linked_child_precedes_parent'),
  need({ kind: 'before', a: 'child', b: 'baseline' }, 'linked_read_precedes_child'),
  need({ kind: 'before', a: 'readback', b: 'twinAfter' }, 'linked_twin_read_precedes_absence'),
  need({ kind: 'same', a: 'create', b: 'child', axis: OWNER }, 'linked_child_not_owner'),
  need({ kind: 'same', a: 'create', b: 'twinParent', axis: OWNER }, 'linked_twin_not_owner'),
  need({ kind: 'same', a: 'create', b: 'twinChild', axis: OWNER }, 'linked_twin_not_owner'),
  need({ kind: 'same', a: 'create', b: 'baseline', axis: OWNER }, 'linked_reader_not_owner'),
  need(
    { kind: 'same', a: 'readback', b: 'twinAfter', axis: TWIN_READ },
    'linked_twin_read_unbound',
  ),
  need({ kind: 'whole', a: 'twinAfter' }, 'linked_twin_read_not_whole'),
  need(
    { kind: 'neg_control', a: 'write', ctrl: 'child', dimension: 'principal' },
    'linked_child_self_created',
  ),
  quiet('readback', 'twinAfter', 'otherWrites', 'linked_twin_window_intruded'),
)

type LinkedCustodyCode = Extract<ObligationResult<typeof LINKED_CUSTODY>, { ok: false }>['code']

export type LinkedExistenceReject =
  | LinkedCustodyCode
  | 'post_control_re_read_missing'
  | 'linked_read_not_read_operation'
  | 'linked_parent_not_served'
  | 'linked_entity_unbound'
  | 'linked_path_is_handle'
  | 'linked_twin_not_distinct'
  | 'linked_twin_class_unbound'
  | 'linked_child_not_server_minted'
  | 'linked_child_slot_unbound'
  | 'before_entity_unbound'
  | 'stability_drift'
  | 'after_not_absent'
  | 'linked_twin_not_intact'
  | 'probe_parent_unbound'
  | 'probe_names_child'

export type LinkedExistenceResult =
  | { readonly ok: true; readonly target: 'existence' }
  | { readonly ok: false; readonly reject: LinkedExistenceReject }

type LinkedMiss = Extract<LinkedExistenceResult, { readonly ok: false }>
const no = (reject: LinkedExistenceReject): LinkedMiss => ({ ok: false, reject })

/** The target with every dependent-link arm mapped by `f` (the sealer resolves cited ids to sealed arms). */
export function mapTargetArms<A, B>(
  t: SmallDomainTarget<A>,
  f: (arm: A) => B,
): SmallDomainTarget<B> {
  if (t.kind === 'field' || t.link === undefined) return t
  const { childCreate, twin } = t.link
  const mapped: DependentChildLink<B> = {
    ...t.link,
    childCreate: f(childCreate),
    twin: {
      parentCreate: f(twin.parentCreate),
      childCreate: f(twin.childCreate),
      childAfter: f(twin.childAfter),
    },
  }
  return { kind: 'existence', link: mapped }
}

/** Every dependent-link arm a target cites (none for a field or a self existence). */
export function targetLinkArms<A>(t: SmallDomainTarget<A>): readonly A[] {
  if (t.kind === 'field' || t.link === undefined) return []
  const { childCreate, twin } = t.link
  return [childCreate, twin.parentCreate, twin.childCreate, twin.childAfter]
}

/** The leaf names the handle (a JSON number or an HTML control's string reading of the same identifier). */
const namesHandle = (leaf: CodecLeaf, h: EntityHandle): boolean =>
  (leaf.kind === 'string' || leaf.kind === 'number') && String(leaf.value) === String(h.value)

const sameHandle = (a: EntityBinding, b: EntityBinding): boolean =>
  String(a.handle.value) === String(b.handle.value)

/** A served owner read that binds `child` and holds `parent`'s handle at `linkPath`. */
function linkedRead(
  read: SmallDomainOwnerRead,
  child: EntityBinding,
  linkPath: CodecPath,
  parent: EntityBinding,
): boolean {
  if (read.kind !== 'served' || !entityBoundAt(child, read.document).ok) return false
  const at = readCodecPath(read.document, linkPath)
  return at.ok && namesHandle(at.leaf, parent.handle)
}

/**
 * `twin`'s request line is `target`'s: the same method and query, and the same path but for each segment that is
 * `target`'s handle `from`, which reads `to` in `twin` (exact text on the raw wire: any other encoding fails closed).
 */
function twinLine(
  target: CustodyArm,
  twin: CustodyArm,
  from: EntityHandle,
  to: EntityHandle,
): boolean {
  const [a, b] = [target.fact, twin.fact]
  if (a.method.trim().toUpperCase() !== b.method.trim().toUpperCase()) return false
  const [pathA = '', ...queryA] = a.pathAndQuery.split('?')
  const [pathB = '', ...queryB] = b.pathAndQuery.split('?')
  if (queryA.join('?') !== queryB.join('?')) return false
  const [segsA, segsB] = [pathA.split('/'), pathB.split('/')]
  const [x, y] = [String(from.value), String(to.value)]
  return (
    segsA.length === segsB.length &&
    segsA.every((seg, i) => (seg === x ? segsB[i] === y : segsB[i] === seg))
  )
}

/** The arm decodes to a read operation (a write that answers with the child's document never reads it). */
function readsOperation(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

/** The create is a served server-minted entity at `path`, every `addressed` read naming it at its path slot. */
function minted(
  p: FactEvidenceProjection,
  create: CustodyArm,
  path: CodecPath,
  addressed: readonly CustodyArm[],
): { readonly ok: true; readonly binding: EntityBinding } | LinkedMiss {
  const doc = codecDocumentOf(p, create)
  const custody = assessEntityRequestCustody(p, create, doc, path, addressed)
  if (custody.kind !== 'minted') return no('linked_child_not_server_minted')
  if (!custody.slotted) return no('linked_child_slot_unbound')
  const bound = bindCreatedEntity(doc, path)
  return bound.ok ? bound : no('linked_entity_unbound')
}

/** The probe's form body names `parent` exactly once at its declared field, and no plane carries `child`. */
function probeNamesParentOnly(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  parent: EntityBinding,
  child: EntityBinding,
): LinkedExistenceReject | null {
  const intent = probeIntent(p, probe, e)
  if (intent.kind !== 'body_text' || intent.codec.kind === 'json') return 'probe_parent_unbound'
  const [name] = intent.path
  if (intent.path.length !== 1 || name?.kind !== 'key') return 'probe_parent_unbound'
  const read = readFormBodyField(intent.codec, intent.text, name.key)
  if (!read.ok || read.value !== String(parent.handle.value)) return 'probe_parent_unbound'
  const planes = [probe.fact.pathAndQuery, intent.text]
  return requestPlanesWitnessAbsence(planes, [String(child.handle.value)])
    ? null
    : 'probe_names_child'
}

function judgeLink(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  link: DependentChildLink<CustodyArm>,
  reRead: CustodyArm,
): LinkedExistenceResult {
  if (e.entityOrigin.kind !== 'served_create') return no('linked_parent_not_served')
  if (sameCodecPath(link.childPath, link.linkPath)) return no('linked_path_is_handle')
  const parent = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  if (!parent.ok) return no('linked_entity_unbound')
  const child = minted(p, link.childCreate, link.childPath, [e.ownerBefore, reRead, e.ownerAfter])
  if (!child.ok) return child
  const twinParent = minted(p, link.twin.parentCreate, e.entityPath, [])
  if (!twinParent.ok) return twinParent
  const twinChild = minted(p, link.twin.childCreate, link.childPath, [link.twin.childAfter])
  if (!twinChild.ok) return twinChild
  if (
    sameHandle(parent.binding, twinParent.binding) ||
    sameHandle(child.binding, twinChild.binding)
  )
    return no('linked_twin_not_distinct')
  const { linkPath } = link
  const [P1, C1, P2, C2] = [parent.binding, child.binding, twinParent.binding, twinChild.binding]
  if (
    !twinLine(e.create, link.twin.parentCreate, P1.handle, P2.handle) ||
    !twinLine(link.childCreate, link.twin.childCreate, P1.handle, P2.handle)
  )
    return no('linked_twin_class_unbound')
  if (!twinLine(e.ownerAfter, link.twin.childAfter, C1.handle, C2.handle))
    return no('linked_twin_read_unbound')
  if (!linkedRead(ownerRead(p, e.ownerBefore), C1, linkPath, P1)) return no('before_entity_unbound')
  if (!linkedRead(ownerRead(p, reRead), C1, linkPath, P1)) return no('stability_drift')
  if (ownerRead(p, e.ownerAfter).kind !== 'absent') return no('after_not_absent')
  if (!linkedRead(ownerRead(p, link.twin.childAfter), C2, linkPath, P2))
    return no('linked_twin_not_intact')
  const named = probeNamesParentOnly(p, probe, e, P1, C1)
  return named === null ? { ok: true, target: 'existence' } : no(named)
}

/**
 * Judges a dependent-child existence target (module doc); `null`: the target is no dependent link (the field or self
 * existence value layer judges it). Custody of the shared small-domain bar is the evaluator's.
 */
export function judgeLinkedExistence(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
): LinkedExistenceResult | null {
  const t = e.target
  if (t.kind === 'field' || t.link === undefined) return null
  if (e.stability.kind !== 're_read') return no('post_control_re_read_missing')
  const { link } = t
  const arms = {
    create: e.create.fact.exchangeId,
    child: link.childCreate.fact.exchangeId,
    twinParent: link.twin.parentCreate.fact.exchangeId,
    twinChild: link.twin.childCreate.fact.exchangeId,
    baseline: e.ownerBefore.fact.exchangeId,
    readback: e.ownerAfter.fact.exchangeId,
    twinAfter: link.twin.childAfter.fact.exchangeId,
    write: probe.fact.exchangeId,
  }
  const custody = evaluateObligationTree(LINKED_CUSTODY, p.view, {
    arms,
    groups: { otherWrites: e.otherWrites },
  })
  if (!custody.ok) return no(custody.code)
  if (!readsOperation(p, e.ownerAfter) || !readsOperation(p, link.twin.childAfter))
    return no('linked_read_not_read_operation')
  return judgeLink(p, probe, e, link, e.stability.arm)
}
