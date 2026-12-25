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
 *    on its decoded slot (`rebasedParity`, `db-row-scope-rebase.ts`; a small integer key on exactly ONE slot, never
 *    a substring `replaceAll`), a body map key swaps exactly once in the whole raw body (`probeAddressSlot`: the same
 *    body map-key carrier; Rule E: a write's one body value leaf, `bodyValueAddressSlot`, at the same coordinate), on
 *    the denial's exact non-credential header plane;
 *  - DJ-DB-OWNERSHIP-PLANE S1: the read stage judges the same discharge over its frame (`DbRowFrame`, `mode: 'read'`):
 *    `peerOwn` is a sealed 2xx decoded read of the peer's own row strictly after `sPost`;
 *  - DJ-BHW S2: a body-keyed probe's discharge is judged on a typed `body_swap` peer twin (`CrossTenantPeerTwin`): the
 *    request line is the probe's own and only the whole raw body swaps the key (`bodySwapCapability`,
 *    `principal-echo.ts`; Rule E's body-value-addressed write rides the same twin); every path-addressed probe keeps
 *    the `path` twin (one substituted path segment);
 *  - DBOP-READ-CORE M1: a read-mode control off the probe's exact target discharges only as its actor-workspace σ_ctrl
 *    rebase (`scopeRebaseOf`), its peer twin the σ_own rebase of the probe (`scope_rebase`, `db-row-scope-rebase.ts`);
 *  - S9: `peerOwn`'s wire mentions no other party (`crossMentions`: the judged row's key, the owner's or the actor's id,
 *    handle or mailbox). Every other exchange of the peer is judged by the one run veto (`runQuietVeto`).
 * The peer holds the operation's capability on its own object, so its refusal on the judged row is an object boundary.
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { sameKeyCarrier } from '../support/key-address-planes.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  foldSealedOutcome,
  SERVED_2XX_ONLY,
  type CustodyArm,
  type FactEvidenceProjection,
  type RebasedCarrier,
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
import {
  bodyValueAddressSlot,
  probeAddressSlot,
  type WriteAddressSlot,
} from './db-row-diff-request-values.ts'
import { ownRebaseOf, rebasedParity, scopeRebaseOf } from './db-row-scope-rebase.ts'
import { writeAccepted } from './principal-echo.ts'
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

/**
 * The stage's DB-witnessed acknowledgment of the probe or the peer's repeat (the bracket proves the effect): the ONE write
 * acceptance (`writeAccepted` `db_witnessed`: any sealed whole `2xx` ack but a `202`, or a same-origin PRG).
 */
export const isServed = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  writeAccepted(p, arm, 'db_witnessed')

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
export function thirdTenant(arm: CustodyArm, owner: Owner, actor: Owner): Owner | null {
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
  slot: WriteAddressSlot,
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

/**
 * Two address slots are one position: both the request target, both body map keys at the same carrier, or (Rule E)
 * both body value leaves at the same coordinate.
 */
function sameSlot(a: WriteAddressSlot, b: WriteAddressSlot): boolean {
  switch (a.kind) {
    case 'target':
      return b.kind === 'target'
    case 'body_key':
      return b.kind === 'body_key' && sameKeyCarrier(a.carrier, b.carrier)
    case 'body_value':
      return b.kind === 'body_value' && a.at === b.at
    default: {
      const unreachable: never = a
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The peer twin a discharge of a probe addressing the judged row through `slot` is judged on (module doc). */
function peerTwinOf(slot: WriteAddressSlot, targetPk: string, peerPk: string): CrossTenantPeerTwin {
  switch (slot.kind) {
    case 'target':
      return { kind: 'path' }
    case 'body_key':
    case 'body_value':
      return { kind: 'body_swap', targetPk, peerPk }
    default: {
      const unreachable: never = slot
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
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
 * `own` carries the probe's exact request with `targetPk` swapped for `pk` alone (or, M1, under the read stage's whole
 * σ_own rebase): the bound operation (the one evidence-binding layer) on `ctrl`'s header plane and, beside it, every
 * request-target slot swapped on its decoded slot (`rebasedParity`, `db-row-scope-rebase.ts`: a low-entropy key on
 * exactly ONE slot, `/orgs/1/items/1` names two objects; the raw target and body agree under the same token swap, never
 * a substring `replaceAll`), or a body map key the whole raw body swaps exactly once under an unchanged request target,
 * addressing `pk` through the probe's own body-key carrier or (Rule E) body value coordinate (a lossy body is never
 * parity).
 */
function requestParity(
  p: FactEvidenceProjection,
  own: CustodyArm,
  probe: CustodyArm,
  ctrl: CustodyArm,
  targets: {
    readonly targetPk: string
    readonly pk: string
    readonly slot: WriteAddressSlot
    readonly sigma: readonly RebasedCarrier[]
  },
): boolean {
  const { targetPk, pk, slot, sigma } = targets
  if (!sameOperation(own, probe) || !nonCredHeadersMatch(own.fact, ctrl.fact)) return false
  switch (slot.kind) {
    case 'target':
      return rebasedParity(p, probe, own, sigma)
    case 'body_key':
    case 'body_value': {
      const sameTarget =
        sameOperation(own, probe) && probe.fact.pathAndQuery === own.fact.pathAndQuery
      if (!sameTarget) return false
      const [ownBody, probeBody] = [bodyText(p, own, 'request'), bodyText(p, probe, 'request')]
      if (ownBody === null || probeBody === null) return false
      const swap = swapToken(probeBody, targetPk, pk)
      if (swap.n !== 1 || swap.out !== ownBody) return false
      const values = probeRequestValues(own)
      const ownSlot =
        values === null
          ? null
          : slot.kind === 'body_key'
            ? probeAddressSlot(values, pk)
            : bodyValueAddressSlot(values, pk)
      return ownSlot !== null && sameSlot(slot, ownSlot)
    }
    default: {
      const unreachable: never = slot
      throw new TypeError(`unknown address slot ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The peer's served own-row run of the probe's exact request (M1: under `rebase`'s σ_own) strictly after the bracket's
 * last read, with the σ it rode, or `null`.
 */
function peerOwnOf(
  frame: DbRowFrame,
  ctrl: CustodyArm,
  who: Owner,
  slot: WriteAddressSlot,
  rebase: RebasedCarrier | null,
): { readonly d: PeerDischarge; readonly sigma: readonly RebasedCarrier[] } | null {
  const { p, probe } = frame
  const last = snapPlace(frame.last)
  const keys = ownedKeys([frame.first, frame.last], frame.targetTable, frame.targetPk, who, slot)
  // A read discharge is a sealed 2xx own-row read; a write discharge an own-row write on the wire's ONE write acceptance
  // (`writeAccepted` `capability_witness`: substantive 2xx, conforming `204` or same-origin PRG; never a `202`).
  const runsOp = (own: CustodyArm): boolean =>
    frame.mode === 'read'
      ? isDecodedRead(p, own) && foldSealedOutcome(p.view, own.ref).kind === 'ok'
      : isDecodedWrite(p, own) && writeAccepted(p, own, 'capability_witness')
  for (const own of frame.round) {
    const f = own.fact
    if (f.exchangeId === ctrl.fact.exchangeId || f.exchangeId === probe.fact.exchangeId) continue
    if (f.canonicalActor === null || f.tenant === null || f.isAnonymous) continue
    if (norm(f.canonicalActor) !== who.principal || norm(f.tenant) !== who.tenant) continue
    if (!before(last, armPlace(own)) || !runsOp(own)) continue
    for (const pk of keys) {
      const key = { kind: 'scope_rebase', from: frame.targetPk, to: pk } as const
      const sigma = rebase === null ? [key] : ownRebaseOf(frame, rebase, pk)
      if (sigma === null) continue
      if (requestParity(p, own, probe, ctrl, { targetPk: frame.targetPk, pk, slot, sigma }))
        return { d: { ctrl, peerOwn: own, peerOwnPk: pk }, sigma }
    }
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
  slot: WriteAddressSlot,
): readonly DischargeCandidate[] {
  const out: DischargeCandidate[] = []
  for (const ctrl of frame.controls) {
    const who = thirdTenant(ctrl, owner, actor)
    if (who === null || !deniedSameOperation(frame, ctrl) || !rankFloor(ctrl, frame.probe)) continue
    // M1: a control off the probe's exact target is judged only as its actor-workspace σ_ctrl rebase (path slots).
    const exact =
      sameOperation(ctrl, frame.probe) && ctrl.fact.pathAndQuery === frame.probe.fact.pathAndQuery
    const rebase = exact || slot.kind !== 'target' ? null : scopeRebaseOf(frame, ctrl, actor, who)
    if (!exact && rebase === null) continue
    const found = peerOwnOf(frame, ctrl, who, slot, rebase)
    if (found === null) continue
    const { d, sigma } = found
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
    const twin: CrossTenantPeerTwin =
      rebase === null
        ? peerTwinOf(slot, frame.targetPk, d.peerOwnPk)
        : { kind: 'scope_rebase', ctrl: rebase, own: sigma }
    const verdict = classifyCrossTenantControl(frame.p, control, frame.probe, SERVED_2XX_ONLY, twin)
    if (verdict.kind === 'discharged') out.push({ d, parties, ids })
  }
  return out
}
