/**
 * DJ-DBDIFF S7: the DB row-diff stage's discharging control (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * route / table / column vocabulary). A cited control discharges only as the kernel's proven `canonical_op_denied`
 * cross-tenant control (`classifyCrossTenantControl`: `PRINCIPAL_CONTRAST` on the wire, the peer's own forgery-plane
 * custody `assessForgeryPlaneCustody`, the bound same-request denial and `PEER_CAPABILITY`), never on persona labels:
 *  - the peer is an authenticated principal of a third tenant (neither the owner's nor the actor's), cleanly refused the
 *    probe's own operation, ranked at least as the actor (`comparePrivilege`: a lower or unknown rank's denial may be a
 *    role or feature gate the actor passes legitimately);
 *  - the same peer (principal and tenant) was served the probe's exact request on a row of the judged table it owns in
 *    `s0` (`peerOwn`, on the round's counter strictly before `s0`): the request target and the whole raw request body are
 *    the probe's bytes with the judged row's key swapped for the peer row's key and nothing else (a body naming the
 *    actor, or carrying another session token, differs in bytes), on the denial's exact non-credential header plane.
 * The peer holds the operation's capability on its own object, so its refusal on the judged row is an object boundary.
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { comparePrivilege, normalizeRole } from '../invariants/oracle-invariants-1.ts'
import type { ActorIdentity } from '../ir/oracle-invariants-types.ts'
import { hostSpanOf } from '../support/host-order.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  SERVED_2XX_ONLY,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { bodyText, isCleanClientRejection } from './adapters/authz-causal-bridge-helpers.ts'
import { classifyCrossTenantControl } from './cross-tenant-control.ts'
import {
  armPlace,
  before,
  isDecodedWrite,
  norm,
  probeAddresses,
  probeRequestValues,
  sameOperation,
  type Owner,
} from './db-row-diff-run-vetoes.ts'
import type { DbRowDiffStageInput } from './db-row-diff-types.ts'

/** A discharging peer control: its denied replay, its served own-row run of the probe's request and that row's key. */
export interface PeerDischarge {
  readonly ctrl: CustodyArm
  readonly peerOwn: CustodyArm
  readonly peerOwnPk: string
}

/** Served: a sealed 2xx success, or a same-origin method-rewriting PRG (never a login bounce). */
export const isServed = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  foldSealedOutcome(p.view, arm.ref).kind === 'ok' || exchangeIsPostRedirectGet(arm.fact)

/** A tolerated denial: a clean client rejection of the probe's operation (it may cite, it never discharges alone). */
export const deniedSameOperation = (input: DbRowDiffStageInput, ctrl: CustodyArm): boolean =>
  sameOperation(ctrl, input.probe) && isCleanClientRejection(input.p, ctrl)

/** The sealed persona as the one privilege comparator's identity (role only: no attested tier rides a fact). */
const identityOf = (role: string): ActorIdentity => ({
  handle: null,
  role: normalizeRole(role),
  tenant: null,
  auth: 'unknown',
  sameSite: null,
})

/** The peer ranks at least as the actor on one ladder (`incomparable` or an unknown role fails closed). */
function rankFloor(ctrl: CustodyArm, probe: CustodyArm): boolean {
  const [peer, actor] = [ctrl.fact.role, probe.fact.role]
  if (peer === null || actor === null) return false
  const order = comparePrivilege(identityOf(peer), identityOf(actor))
  return order === 'above' || order === 'equal'
}

/** `who` is an attested third tenant's principal: neither the owner's nor the actor's principal or tenant. */
function thirdTenant(arm: CustodyArm, owner: Owner, actor: Owner): Owner | null {
  const { canonicalActor, tenant, isAnonymous } = arm.fact
  if (isAnonymous || canonicalActor === null || tenant === null) return null
  const who = { principal: norm(canonicalActor), tenant: norm(tenant) }
  const disjoint = [owner, actor].every(
    o => o.principal !== who.principal && o.tenant !== who.tenant,
  )
  return disjoint ? who : null
}

/** The high-entropy keys of the judged table's rows `who` owns (principal and tenant) present in `s0`. */
function ownedKeys(
  s0: HostDbRowSnapshotFact,
  table: string,
  targetPk: string,
  who: Owner,
): string[] {
  if (s0.capture.kind !== 'complete') return []
  const owns = (r: DbRowObservation): boolean =>
    r.owner.kind === 'owned' &&
    norm(r.owner.principal) === who.principal &&
    norm(r.owner.tenant) === who.tenant
  return s0.capture.rows
    .filter(r => r.table === table && r.presence === 'present' && owns(r) && r.pk !== targetPk)
    .map(r => r.pk)
    .filter(pk => isValidBaselineObjectId(pk))
}

/**
 * `own` carries the probe's exact request with `targetPk` swapped for `pk` alone: the bound operation (the one
 * evidence-binding layer) and, beside it, the request target and the whole raw request body byte-equal under the swap
 * (a lossy body is never parity), addressing `pk`, on `ctrl`'s header plane.
 */
function requestParity(
  p: FactEvidenceProjection,
  own: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  targetPk: string,
  pk: string,
): boolean {
  const sameTarget =
    sameOperation(own, probe) &&
    probe.fact.pathAndQuery.replaceAll(targetPk, pk) === own.fact.pathAndQuery
  if (!sameTarget) return false
  const [ownBody, probeBody] = [bodyText(p, own, 'request'), bodyText(p, probe, 'request')]
  if (ownBody === null || probeBody === null || probeBody.replaceAll(targetPk, pk) !== ownBody)
    return false
  const values = probeRequestValues(own)
  return values !== null && probeAddresses(values, pk) && nonCredHeadersMatch(own.fact, ctrl.fact)
}

/** The peer's served own-row run of the probe's exact request strictly before `s0` (module doc), or `null`. */
function peerOwnOf(input: DbRowDiffStageInput, ctrl: CustodyArm, who: Owner): PeerDischarge | null {
  const { p, probe, bracket: b } = input
  const s0 = { span: hostSpanOf(b.s0PreControl.span.startOrder, b.s0PreControl.span.endOrder) }
  const keys = ownedKeys(b.s0PreControl, b.targetTable, b.targetPk, who)
  for (const own of input.round) {
    const f = own.fact
    if (f.exchangeId === ctrl.fact.exchangeId || f.exchangeId === probe.fact.exchangeId) continue
    if (f.canonicalActor === null || f.tenant === null || f.isAnonymous) continue
    if (norm(f.canonicalActor) !== who.principal || norm(f.tenant) !== who.tenant) continue
    if (!before(armPlace(own), s0) || !isServed(p, own) || !isDecodedWrite(p, own)) continue
    const pk = keys.find(k => requestParity(p, own, probe, ctrl, b.targetPk, k))
    if (pk !== undefined) return { ctrl, peerOwn: own, peerOwnPk: pk }
  }
  return null
}

/**
 * Every cited control that discharges (module doc): a third-tenant peer of the actor's rank or above, cleanly refused
 * the probe's request, whose served own-row run of that request precedes `s0`, judged by the kernel's
 * `canonical_op_denied` classifier. Empty: no control discharges (`db_row_diff_control_not_denied`).
 */
export function peerDischarges(
  input: DbRowDiffStageInput,
  owner: Owner,
  actor: Owner,
): readonly PeerDischarge[] {
  const out: PeerDischarge[] = []
  for (const ctrl of input.controls) {
    const who = thirdTenant(ctrl, owner, actor)
    if (who === null || !deniedSameOperation(input, ctrl) || !rankFloor(ctrl, input.probe)) continue
    const d = peerOwnOf(input, ctrl, who)
    if (d === null) continue
    const control = {
      kind: 'canonical_op_denied',
      ctrl,
      peerOwn: d.peerOwn,
      tenancy: 'cross_tenant',
    } as const
    const verdict = classifyCrossTenantControl(input.p, control, input.probe, SERVED_2XX_ONLY)
    if (verdict.kind === 'discharged') out.push(d)
  }
  return out
}
