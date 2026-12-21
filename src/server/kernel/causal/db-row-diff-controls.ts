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
 *    held the capability after its refusal): the request is the probe's with the judged row's key swapped for the peer
 *    row's key and nothing else, addressing the peer row through the probe's own slot kind: a request-target key swaps
 *    on its decoded slot (`targetSlotSwap`, `object-address.ts`; a small integer key on exactly ONE slot, never a
 *    substring `replaceAll`), a body map key swaps exactly once in the whole raw body (`probeAddressSlot`: the same
 *    body map-key carrier), on the denial's exact non-credential header plane;
 *  - DJ-DB-OWNERSHIP-PLANE S1: the read stage judges the same discharge over its frame (`DbRowFrame`, `mode: 'read'`):
 *    `peerOwn` is a sealed 2xx decoded read of the peer's own row strictly after `sPost`;
 *  - DJ-BHW S2: a body-keyed probe's discharge is judged on a typed `body_swap` peer twin (`CrossTenantPeerTwin`): the
 *    request line is the probe's own and only the whole raw body swaps the key (`bodySwapCapability`,
 *    `principal-echo.ts`); every path-addressed probe keeps the `path` twin (one substituted path segment);
 *  - S9: `peerOwn`'s wire mentions no other party (`crossMentions`: the judged row's key, the owner's or the actor's id,
 *    handle or mailbox). Every other exchange of the peer is judged by the one run veto (`runQuietVeto`).
 * The peer holds the operation's capability on its own object, so its refusal on the judged row is an object boundary.
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { sameKeyCarrier } from '../support/key-address-planes.ts'
import {
  extractRequestAddressSurface,
  type RequestAddressSurface,
} from '../support/object-address.ts'
import { foldRequestHeaders } from '../support/object-address-planes.ts'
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
  foldedId,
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
  isDecodedRead,
  isDecodedWrite,
  probeRequestValues,
  rankAgainst,
  snapPlace,
  type DbRowFrame,
} from './db-row-diff-run-vetoes.ts'
import type { PeerDischarge } from './db-row-diff-types.ts'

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
export const deniedSameOperation = (
  frame: Pick<DbRowFrame, 'p' | 'probe'>,
  ctrl: CustodyArm,
): boolean => sameOperation(ctrl, frame.probe) && isCleanClientRejection(frame.p, ctrl)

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

/**
 * The keys of the judged table's rows `who` owns (principal and tenant), present in BOTH reads: high-entropy object ids,
 * or (a request-target slot only, whose swap `targetSlotSwap` proves on ONE decoded slot) any key.
 */
function ownedKeys(
  reads: readonly HostDbRowSnapshotFact[],
  table: string,
  targetPk: string,
  who: Owner,
  slot: ProbeAddressSlot,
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
  const addressable = (pk: string): boolean => slot.kind === 'target' || isValidBaselineObjectId(pk)
  return [...(first ?? [])].filter(
    pk => pk !== targetPk && addressable(pk) && rest.every(k => k.has(pk)),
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

/** `arm`'s decoded request address surface (`object-address.ts`; `null`: a plane is undecidable or the body lossy). */
export function addressSurfaceOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): Extract<RequestAddressSurface, { readonly kind: 'decoded' }> | null {
  const body = bodyText(p, arm, 'request')
  if (body === null) return null
  const surface = extractRequestAddressSurface({
    method: arm.fact.method,
    target: arm.fact.pathAndQuery,
    headers: foldRequestHeaders(arm.fact.requestHeaders),
    attestedAuthHeaders: arm.fact.attestedAuthHeaders,
    body: body === '' ? null : body,
  })
  return surface.kind === 'decoded' ? surface : null
}

/**
 * `text` with every occurrence of `from` swapped for `to` (`carriesToken`'s grammar: a high-entropy id literally, any
 * other key only as one whole letter / digit run), and how many it swapped.
 */
function swapToken(
  text: string,
  from: string,
  to: string,
): { readonly out: string; readonly n: number } {
  // A plain boolean (the guard's `token is string` would narrow `from` away in the bounded branch).
  const whole: boolean = !isValidBaselineObjectId(`${from}`)
  const edge = (i: number): boolean => i < 0 || i >= text.length || foldedId(text[i]!) === ''
  if (from === '') return { out: text, n: 0 }
  let out = ''
  let n = 0
  let i = 0
  while (i < text.length) {
    const at = text.indexOf(from, i)
    if (at < 0) break
    const bounded = !whole || (edge(at - 1) && edge(at + from.length))
    out += text.slice(i, at) + (bounded ? to : from)
    n += bounded ? 1 : 0
    i = at + from.length
  }
  return { out: out + text.slice(i), n }
}

/**
 * The request-target swap (DJ-DB-OWNERSHIP-PLANE S1): `own`'s decoded path / query / body slots are `probe`'s, carrier
 * by carrier and value type by value type, with each slot spelled exactly `targetPk` spelled exactly `pk` and every
 * other slot and incidental key unchanged; a low-entropy key swaps on exactly ONE slot (`/orgs/1/items/1` names two
 * objects). The raw request target and body agree under the same token swap (never a substring `replaceAll`: `1` in
 * `/v1/` is no key).
 */
function targetSlotSwap(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  own: CustodyArm,
  targetPk: string,
  pk: string,
): boolean {
  const [a, b] = [addressSurfaceOf(p, probe), addressSurfaceOf(p, own)]
  if (a === null || b === null) return false
  const valueSlots = (s: typeof a) => s.slots.filter(x => x.carrier.plane !== 'header')
  const [sa, sb] = [valueSlots(a), valueSlots(b)]
  if (sa.length !== sb.length || JSON.stringify(a.incidental) !== JSON.stringify(b.incidental))
    return false
  let swapped = 0
  for (const [i, x] of sa.entries()) {
    const y = sb[i]!
    if (JSON.stringify(x.carrier) !== JSON.stringify(y.carrier) || x.valueType !== y.valueType)
      return false
    if (x.exact === targetPk) {
      if (y.exact !== pk) return false
      swapped += 1
    } else if (x.exact !== y.exact) return false
  }
  if (swapped === 0 || (!isValidBaselineObjectId(targetPk) && swapped !== 1)) return false
  const [probeBody, ownBody] = [bodyText(p, probe, 'request'), bodyText(p, own, 'request')]
  if (probeBody === null || ownBody === null) return false
  return (
    sameOperation(own, probe) &&
    swapToken(probe.fact.pathAndQuery, targetPk, pk).out === own.fact.pathAndQuery &&
    swapToken(probeBody, targetPk, pk).out === ownBody
  )
}

/**
 * `own` carries the probe's exact request with `targetPk` swapped for `pk` alone: the bound operation (the one
 * evidence-binding layer) on `ctrl`'s header plane and, beside it, a request-target slot swapped on its decoded slot
 * (`targetSlotSwap`), or a body map key the whole raw body swaps exactly once under an unchanged request target,
 * addressing `pk` through the probe's own body-key carrier (a lossy body is never parity).
 */
function requestParity(
  p: FactEvidenceProjection,
  own: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  targets: { readonly targetPk: string; readonly pk: string; readonly slot: ProbeAddressSlot },
): boolean {
  const { targetPk, pk, slot } = targets
  if (!sameOperation(own, probe) || !nonCredHeadersMatch(own.fact, ctrl.fact)) return false
  switch (slot.kind) {
    case 'target':
      return targetSlotSwap(p, probe, own, targetPk, pk)
    case 'body_key': {
      const sameTarget =
        sameOperation(own, probe) && probe.fact.pathAndQuery === own.fact.pathAndQuery
      if (!sameTarget) return false
      const [ownBody, probeBody] = [bodyText(p, own, 'request'), bodyText(p, probe, 'request')]
      if (ownBody === null || probeBody === null) return false
      const swap = swapToken(probeBody, targetPk, pk)
      if (swap.n !== 1 || swap.out !== ownBody) return false
      const values = probeRequestValues(own)
      const ownSlot = values === null ? null : probeAddressSlot(values, pk)
      return ownSlot !== null && sameSlot(slot, ownSlot)
    }
    default: {
      const unreachable: never = slot
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The peer's served own-row run of the probe's exact request strictly after the bracket's last read, or `null`. */
function peerOwnOf(
  frame: DbRowFrame,
  ctrl: CustodyArm,
  who: Owner,
  slot: ProbeAddressSlot,
): PeerDischarge | null {
  const { p, probe } = frame
  const last = snapPlace(frame.last)
  const keys = ownedKeys([frame.first, frame.last], frame.targetTable, frame.targetPk, who, slot)
  // A read discharge is a sealed 2xx own-row read; a write discharge a served (2xx / PRG) own-row write.
  const runsOp = (own: CustodyArm): boolean =>
    frame.mode === 'read'
      ? isDecodedRead(p, own) && foldSealedOutcome(p.view, own.ref).kind === 'ok'
      : isDecodedWrite(p, own) && isServed(p, own)
  for (const own of frame.round) {
    const f = own.fact
    if (f.exchangeId === ctrl.fact.exchangeId || f.exchangeId === probe.fact.exchangeId) continue
    if (f.canonicalActor === null || f.tenant === null || f.isAnonymous) continue
    if (norm(f.canonicalActor) !== who.principal || norm(f.tenant) !== who.tenant) continue
    if (!before(last, armPlace(own)) || !runsOp(own)) continue
    const pk = keys.find(k =>
      requestParity(p, own, probe, ctrl, { targetPk: frame.targetPk, pk: k, slot }),
    )
    if (pk !== undefined) return { ctrl, peerOwn: own, peerOwnPk: pk }
  }
  return null
}

/**
 * Every cited control that discharges (module doc): a third-tenant peer of the actor's rank or above, cleanly refused
 * the probe's request, whose served own-row run of that request follows the bracket's last read and mentions no other
 * party, judged by the kernel's `canonical_op_denied` classifier on the probe's `slot` twin, with its three parties'
 * identities. Empty: no control discharges (`db_row_diff_control_not_denied`).
 */
export function candidateDischarges(
  frame: DbRowFrame,
  owner: Owner,
  actor: Owner,
  slot: ProbeAddressSlot,
): readonly DischargeCandidate[] {
  const out: DischargeCandidate[] = []
  for (const ctrl of frame.controls) {
    const who = thirdTenant(ctrl, owner, actor)
    if (who === null || !deniedSameOperation(frame, ctrl) || !rankFloor(ctrl, frame.probe)) continue
    const d = peerOwnOf(frame, ctrl, who, slot)
    if (d === null) continue
    const peer: Party = { role: 'peer', ...who, ownPk: d.peerOwnPk }
    const parties: readonly Party[] = [
      { role: 'owner', ...owner },
      { role: 'actor', ...actor },
      peer,
    ]
    const judged = new Set([frame.probe.fact.exchangeId, d.peerOwn.fact.exchangeId])
    const ids = new Map<PartyRole, PartyIdentities>(
      parties.map(p => [p.role, partyIdentitiesOf(frame, p, parties, judged)]),
    )
    const own = ids.get('peer')!
    if (crossMentions(d.peerOwn, othersOf(ids, { kind: 'party', party: peer }), own)) continue
    const control = {
      kind: 'canonical_op_denied',
      ctrl,
      peerOwn: d.peerOwn,
      tenancy: 'cross_tenant',
    } as const
    const twin = peerTwinOf(slot, frame.targetPk, d.peerOwnPk)
    const verdict = classifyCrossTenantControl(frame.p, control, frame.probe, SERVED_2XX_ONLY, twin)
    if (verdict.kind === 'discharged') out.push({ d, parties, ids })
  }
  return out
}
