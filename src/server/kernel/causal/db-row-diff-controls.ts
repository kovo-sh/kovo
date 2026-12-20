/**
 * DJ-DBDIFF S7: the DB row-diff stage's discharging control (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * route / table / column vocabulary). A cited control discharges only as the kernel's proven `canonical_op_denied`
 * cross-tenant control (`classifyCrossTenantControl`: `PRINCIPAL_CONTRAST` on the wire, the peer's own forgery-plane
 * custody `assessForgeryPlaneCustody`, the bound same-request denial and `PEER_CAPABILITY`), never on persona labels:
 *  - the peer is an authenticated principal of a third tenant (neither the owner's nor the actor's), cleanly refused the
 *    probe's own operation, ranked at least as the actor (`comparePrivilege`: a lower or unknown rank's denial may be a
 *    role or feature gate the actor passes legitimately);
 *  - the same peer (principal and tenant) was served the probe's exact request on a row of the judged table it owns in
 *    both `s0` and `s3` (`peerOwn`, on the round's counter strictly AFTER `s3`: `ctrl ≺ s1 ≺ probe ≺ s2 ≺ s3 ≺ peerOwn`,
 *    so it consumes no one-shot capability before the denial, cannot leak into a bracket read, and proves the peer still
 *    held the capability after its refusal): the request target and the whole raw request body are the probe's bytes
 *    with the judged row's key swapped for the peer row's key and nothing else, addressing the peer row through the
 *    probe's own slot kind (`probeAddressSlot`: the request target, or the same body map-key carrier), on the denial's
 *    exact non-credential header plane;
 *  - DJ-BHW S2: a body-keyed probe's discharge is judged on a typed `body_swap` peer twin (`CrossTenantPeerTwin`): the
 *    request line is the probe's own and only the whole raw body swaps the key (`bodySwapCapability`,
 *    `principal-echo.ts`); every path-addressed probe keeps the `path` twin (one substituted path segment);
 *  - S9: `peerOwn`'s wire mentions no other party (`crossMentions`: the judged row's key, the owner's or the actor's id,
 *    handle or mailbox). Every other exchange of the peer is judged by the one run veto (`runQuietVeto`).
 * The peer holds the operation's capability on its own object, so its refusal on the judged row is an object boundary.
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { sameKeyCarrier } from '../support/key-address-planes.ts'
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
import { classifyCrossTenantControl, type CrossTenantPeerTwin } from './cross-tenant-control.ts'
import {
  crossMentions,
  norm,
  othersOf,
  partyIdentitiesOf,
  sameOperation,
  type Owner,
  type Party,
  type PartyIdentities,
  type PartyRole,
} from './db-row-diff-parties.ts'
import { probeAddressSlot, type ProbeAddressSlot } from './db-row-diff-request-values.ts'
import {
  armPlace,
  before,
  isDecodedWrite,
  probeRequestValues,
  rankAgainst,
  snapPlace,
} from './db-row-diff-run-vetoes.ts'
import type { DbRowDiffStageInput, PeerDischarge } from './db-row-diff-types.ts'

/** One discharge the run veto judges: its three parties and their identities on the sealed run. */
export interface DischargeCandidate {
  readonly d: PeerDischarge
  readonly parties: readonly Party[]
  readonly ids: ReadonlyMap<PartyRole, PartyIdentities>
}

/** Served: a sealed 2xx success, or a same-origin method-rewriting PRG (never a login bounce). */
export const isServed = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  foldSealedOutcome(p.view, arm.ref).kind === 'ok' || exchangeIsPostRedirectGet(arm.fact)

/** A tolerated denial: a clean client rejection of the probe's operation (it may cite, it never discharges alone). */
export const deniedSameOperation = (input: DbRowDiffStageInput, ctrl: CustodyArm): boolean =>
  sameOperation(ctrl, input.probe) && isCleanClientRejection(input.p, ctrl)

/** The peer ranks at least as the actor on one ladder (`incomparable` or an unknown role fails closed). */
function rankFloor(ctrl: CustodyArm, probe: CustodyArm): boolean {
  const order = rankAgainst(ctrl, probe)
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

/** The high-entropy keys of the judged table's rows `who` owns (principal and tenant), present in BOTH `s0` and `s3`. */
function ownedKeys(
  reads: readonly HostDbRowSnapshotFact[],
  table: string,
  targetPk: string,
  who: Owner,
): string[] {
  const owns = (r: DbRowObservation): boolean =>
    r.owner.kind === 'owned' &&
    norm(r.owner.principal) === who.principal &&
    norm(r.owner.tenant) === who.tenant
  const keysIn = (s: HostDbRowSnapshotFact): ReadonlySet<string> =>
    new Set(
      s.capture.kind !== 'complete'
        ? []
        : s.capture.rows
            .filter(r => r.table === table && r.presence === 'present' && owns(r))
            .map(r => r.pk),
    )
  const [first, ...rest] = reads.map(keysIn)
  return [...(first ?? [])].filter(
    pk => pk !== targetPk && isValidBaselineObjectId(pk) && rest.every(k => k.has(pk)),
  )
}

/** Two address slots are one position: both the request target, or both body map keys at the same carrier. */
function sameSlot(a: ProbeAddressSlot, b: ProbeAddressSlot): boolean {
  switch (a.kind) {
    case 'target':
      return b.kind === 'target'
    case 'body_key':
      return b.kind === 'body_key' && sameKeyCarrier(a.carrier, b.carrier)
    default: {
      const unreachable: never = a
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The peer twin a discharge of a probe addressing the judged row through `slot` is judged on (module doc). */
function peerTwinOf(slot: ProbeAddressSlot, targetPk: string, peerPk: string): CrossTenantPeerTwin {
  switch (slot.kind) {
    case 'target':
      return { kind: 'path' }
    case 'body_key':
      return { kind: 'body_swap', targetPk, peerPk }
    default: {
      const unreachable: never = slot
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * `own` carries the probe's exact request with `targetPk` swapped for `pk` alone: the bound operation (the one
 * evidence-binding layer) and, beside it, the request target and the whole raw request body byte-equal under the swap
 * (a lossy body is never parity), addressing `pk` through the probe's own `slot`, on `ctrl`'s header plane.
 */
function requestParity(
  p: FactEvidenceProjection,
  own: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  targets: { readonly targetPk: string; readonly pk: string; readonly slot: ProbeAddressSlot },
): boolean {
  const { targetPk, pk, slot } = targets
  const sameTarget =
    sameOperation(own, probe) &&
    probe.fact.pathAndQuery.replaceAll(targetPk, pk) === own.fact.pathAndQuery
  if (!sameTarget) return false
  const [ownBody, probeBody] = [bodyText(p, own, 'request'), bodyText(p, probe, 'request')]
  if (ownBody === null || probeBody === null || probeBody.replaceAll(targetPk, pk) !== ownBody)
    return false
  const values = probeRequestValues(own)
  const ownSlot = values === null ? null : probeAddressSlot(values, pk)
  return ownSlot !== null && sameSlot(slot, ownSlot) && nonCredHeadersMatch(own.fact, ctrl.fact)
}

/** The peer's served own-row run of the probe's exact request strictly after `s3` (module doc), or `null`. */
function peerOwnOf(
  input: DbRowDiffStageInput,
  ctrl: CustodyArm,
  who: Owner,
  slot: ProbeAddressSlot,
): PeerDischarge | null {
  const { p, probe, bracket: b } = input
  const s3 = snapPlace(b.s3Persist)
  const keys = ownedKeys([b.s0PreControl, b.s3Persist], b.targetTable, b.targetPk, who)
  for (const own of input.round) {
    const f = own.fact
    if (f.exchangeId === ctrl.fact.exchangeId || f.exchangeId === probe.fact.exchangeId) continue
    if (f.canonicalActor === null || f.tenant === null || f.isAnonymous) continue
    if (norm(f.canonicalActor) !== who.principal || norm(f.tenant) !== who.tenant) continue
    if (!before(s3, armPlace(own)) || !isServed(p, own) || !isDecodedWrite(p, own)) continue
    const pk = keys.find(k =>
      requestParity(p, own, probe, ctrl, { targetPk: b.targetPk, pk: k, slot }),
    )
    if (pk !== undefined) return { ctrl, peerOwn: own, peerOwnPk: pk }
  }
  return null
}

/**
 * Every cited control that discharges (module doc): a third-tenant peer of the actor's rank or above, cleanly refused
 * the probe's request, whose served own-row run of that request follows `s3` and mentions no other party, judged by the
 * kernel's `canonical_op_denied` classifier on the probe's `slot` twin, with its three parties' identities. Empty: no
 * control discharges (`db_row_diff_control_not_denied`).
 */
export function candidateDischarges(
  input: DbRowDiffStageInput,
  owner: Owner,
  actor: Owner,
  slot: ProbeAddressSlot,
): readonly DischargeCandidate[] {
  const out: DischargeCandidate[] = []
  for (const ctrl of input.controls) {
    const who = thirdTenant(ctrl, owner, actor)
    if (who === null || !deniedSameOperation(input, ctrl) || !rankFloor(ctrl, input.probe)) continue
    const d = peerOwnOf(input, ctrl, who, slot)
    if (d === null) continue
    const peer: Party = { role: 'peer', ...who, ownPk: d.peerOwnPk }
    const parties: readonly Party[] = [
      { role: 'owner', ...owner },
      { role: 'actor', ...actor },
      peer,
    ]
    const judged = new Set([input.probe.fact.exchangeId, d.peerOwn.fact.exchangeId])
    const ids = new Map<PartyRole, PartyIdentities>(
      parties.map(p => [p.role, partyIdentitiesOf(input, p, parties, judged)]),
    )
    const own = ids.get('peer')!
    if (crossMentions(d.peerOwn, othersOf(ids, { kind: 'party', party: peer }), own)) continue
    const control = {
      kind: 'canonical_op_denied',
      ctrl,
      peerOwn: d.peerOwn,
      tenancy: 'cross_tenant',
    } as const
    const twin = peerTwinOf(slot, input.bracket.targetPk, d.peerOwnPk)
    const verdict = classifyCrossTenantControl(input.p, control, input.probe, SERVED_2XX_ONLY, twin)
    if (verdict.kind === 'discharged') out.push({ d, parties, ids })
  }
  return out
}
