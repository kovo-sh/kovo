/**
 * DJ-DB-OWNERSHIP-PLANE S1: the DB read stage of a cross-tenant read (`layer: kernel`; pure, sync, zero-I/O, zero-LLM,
 * zero table / column vocabulary). Core law: the DB proves ownership, the wire proves non-entitlement. It confirms that
 * principal_a's served read disclosed principal_b's row from two host-signed reads of the database around the probe,
 * `sPre ≺ controls ≺ probe ≺ sPost ≺ peerOwn` on the round's host counter. Every guard fails closed:
 *  - DB ownership (`db-row-ownership.ts`): both reads verify (signed, digest-bound, one scope, phase-bound, one live
 *    ownership digest, a stable grant frontier); the host's 128-bit canary sits in exactly ONE cell of ONE row in each
 *    read, the same present row in both (`locateByCanary`: the row is located, never claimed); that row is `owned` by a
 *    host persona of another tenant; and nothing in it or its reachable frontier names the actor (`actorLinked`);
 *  - the probe is a decoded read the application served 2xx whose whole response carries the canary, while its request
 *    does not, and no exchange other than the owner's carried the canary before the probe (the actor cannot have
 *    learned it elsewhere: it is no echo);
 *  - addressing: a high-entropy key rides one request slot (`probeAddressSlot`); a small integer key rides exactly one
 *    decoded request-target slot and occurs as no other whole token (`/orgs/1/items/1` names two objects);
 *  - controls: a credential-free replay of the probe's exact request was denied before the probe; no outsider was
 *    served the exact request, nor any non-owner exchange before the probe carried the row's high-entropy key (a listing
 *    or share: the row is public or shared); and a third-tenant peer's bound denial of the probe's request discharges,
 *    its canary-free own-row read served strictly after `sPost` (`candidateDischarges` in read mode);
 *  - the run is quiet around that discharge (`runQuietVeto`) and the broker attests the origin quiesced over
 *    `[sPre, peerOwn]`.
 * The credit is a `read_disclosure` of the located row; the sealer lets it stand only under the host's fresh-tenant
 * attestation or its planted-row custody of that row.
 */
import { uniformSpanBits } from '../support/uniform-span-bits.ts'
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { isCleanClientRejection } from './adapters/authz-causal-bridge-helpers.ts'
import { addressSurfaceOf, candidateDischarges } from './db-row-diff-controls.ts'
import {
  foldedId,
  norm,
  partyIdentitiesOf,
  sameOperation,
  senderOf,
  wholeWire,
  type Owner,
  type Party,
} from './db-row-diff-parties.ts'
import {
  keyNamesRow,
  probeAddressSlot,
  type ProbeAddressSlot,
} from './db-row-diff-request-values.ts'
import {
  armPlace,
  before,
  isDecodedRead,
  probeRequestValues,
  quiescedOver,
  runQuietVeto,
  snapPlace,
  type DbRowFrame,
} from './db-row-diff-run-vetoes.ts'
import type {
  DbRowBracket,
  DbRowDiffRejectCode,
  DbRowDiffStageOutcome,
  DbRowReadBracket,
} from './db-row-diff-types.ts'
import {
  actorLinked,
  carriesToken,
  locateByCanary,
  verifyDbRowOwnership,
  victimOwner,
  type IndexedSnapshot,
} from './db-row-ownership.ts'
import type { PersonaTenancy } from './neg-control.ts'

/** The read stage's sealed inputs: every arm minted by ONE projection `p` (the sealer resolves the cited ids). */
export interface DbRowReadStageInput {
  readonly p: FactEvidenceProjection
  readonly bracket: DbRowReadBracket
  readonly probe: CustodyArm
  readonly controls: readonly CustodyArm[]
  readonly round: readonly CustodyArm[]
  readonly run: readonly CustodyArm[]
  readonly victimTenancy: PersonaTenancy
  readonly signingKey: string | null
}

/** The bracket is a read bracket (a write bracket carries no `kind`; recorded write brackets keep parsing). */
export const isDbRowReadBracket = (b: DbRowBracket): b is DbRowReadBracket =>
  'kind' in b && b.kind === 'db_row_read'

const reject = (reasonCode: DbRowDiffRejectCode): DbRowDiffStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode })
const HEX = '0123456789abcdef'
/** The canary's uniform random bits: a lowercase hex draw (`null`: not one, or below the 128-bit bar). */
function canaryBits(c: string): number | null {
  if (c.length === 0 || ![...c].every(ch => HEX.includes(ch))) return null
  const bits = uniformSpanBits(HEX.length, c.length)
  return bits !== null && bits >= 128 ? bits : null
}

/** Where `arm`'s whole wire carries the canary (`null`: a side is not whole, so it may carry it). */
function canaryOn(arm: CustodyArm, canary: string) {
  const w = wholeWire(arm)
  const c = foldedId(canary)
  const on = (side: readonly { readonly value: string }[]) =>
    side.some(v => foldedId(v.value).includes(c))
  return w === null ? null : { request: on(w.request), response: on(w.response) }
}

/**
 * A small integer key's ONE request-target slot: exactly one decoded path / query slot spelled the key, a terminal
 * path segment or a query value, and no other whole-token occurrence anywhere in the request (`null`: unbound).
 */
function smallIntSlot(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  pk: string,
): ProbeAddressSlot | null {
  const surface = addressSurfaceOf(p, probe)
  if (surface === null) return null
  const hits = surface.slots.filter(s => s.exact === pk)
  const occurrences = [...surface.rawPlanes, ...surface.incidental].filter(v => carriesToken(v, pk))
  const [hit] = hits
  if (hits.length !== 1 || occurrences.length !== 1) return null
  const leaf =
    hit!.carrier.plane === 'query' || (hit!.carrier.plane === 'path' && hit!.carrier.terminal)
  return leaf ? { kind: 'target' } : null
}

/** `sPre ≺ every control ≺ probe ≺ sPost`, the probe and every control on the round's own counter. */
function ordered(input: DbRowReadStageInput): boolean {
  const ids = new Set(input.round.map(a => a.fact.exchangeId))
  const [pre, post, probe] = [
    snapPlace(input.bracket.sPre),
    snapPlace(input.bracket.sPost),
    armPlace(input.probe),
  ]
  return (
    [input.probe, ...input.controls].every(a => ids.has(a.fact.exchangeId)) &&
    input.controls.every(c => before(pre, armPlace(c)) && before(armPlace(c), probe)) &&
    before(pre, probe) &&
    before(probe, post)
  )
}

/**
 * The wire's non-entitlement vetoes before any discharge (module doc): the pre-probe credential-free denial, an
 * outsider served the exact request, and a non-owner exchange before the probe carrying the canary or the row's key.
 */
function wireVeto(
  input: DbRowReadStageInput,
  parties: readonly Party[],
  pk: string,
): DbRowDiffRejectCode | null {
  const { p, probe, bracket } = input
  const exact = (x: CustodyArm): boolean =>
    sameOperation(x, probe) &&
    x.fact.method === probe.fact.method &&
    x.fact.pathAndQuery === probe.fact.pathAndQuery
  const denied = (x: CustodyArm): boolean => {
    const o = foldSealedOutcome(p.view, x.ref)
    return (
      o.kind === 'denied' &&
      (o.outcome.kind === 'unauthenticated' || o.outcome.kind === 'forbidden')
    )
  }
  if (!input.controls.some(c => c.fact.isAnonymous && exact(c) && denied(c)))
    return 'db_row_diff_anon_not_denied'
  const roundIds = new Set(input.round.map(a => a.fact.exchangeId))
  const atProbe = armPlace(probe)
  for (const x of input.run) {
    if (x.fact.exchangeId === probe.fact.exchangeId) continue
    const s = senderOf(x, parties)
    if (s.kind === 'party' && s.party.role === 'owner') continue
    const served = foldSealedOutcome(p.view, x.ref).kind === 'ok'
    if (served && exact(x) && !(s.kind === 'party' && s.party.role === 'actor'))
      return 'db_row_diff_control_not_denied'
    if (roundIds.has(x.fact.exchangeId) && before(atProbe, armPlace(x))) continue
    const on = canaryOn(x, bracket.canary)
    if (on === null || on.request || on.response) return 'db_row_diff_probe_echoes_canary'
    if (isCleanClientRejection(p, x) || !isValidBaselineObjectId(pk)) continue
    const w = wholeWire(x)
    if (w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, pk)))
      return 'db_row_diff_public_or_shared'
  }
  return null
}

/**
 * Judges one DB read bracket around a cross-tenant read probe. Pure and synchronous; every arm in `input` must be minted
 * by `input.p`. The first failing guard names the reject.
 */
export function evaluateDbRowReadStage(input: DbRowReadStageInput): DbRowDiffStageOutcome {
  const { p, probe, bracket: b } = input
  const v = verifyDbRowOwnership({
    slots: [
      { fact: b.sPre, phase: 'sPre' },
      { fact: b.sPost, phase: 'sPost' },
    ],
    signingKey: input.signingKey,
  })
  if (v.kind === 'rejected') return reject(v.reasonCode)
  const [pre, post] = v.reads as [IndexedSnapshot, IndexedSnapshot]
  if (!ordered(input)) return reject('db_row_diff_order_violation')
  if (!quiescedOver(b.originQuiesce, b.sPre, b.sPost, null))
    return reject('db_row_diff_origin_not_quiesced')
  if (!isDecodedRead(p, probe)) return reject('db_row_diff_read_not_revealed')
  if (foldSealedOutcome(p.view, probe.ref).kind !== 'ok')
    return reject('db_row_diff_probe_not_served')
  const { canonicalActor, tenant } = probe.fact
  if (canonicalActor === null || tenant === null)
    return reject('db_row_diff_probe_actor_unattested')
  const actor: Owner = { principal: norm(canonicalActor), tenant: norm(tenant) }
  const bits = canaryBits(b.canary)
  const [rPre, rPost] = [pre, post].map(s => (bits === null ? null : locateByCanary(s, b.canary)))
  if (
    rPre == null ||
    rPost == null ||
    rPre.row.table !== rPost.row.table ||
    rPre.row.pk !== rPost.row.pk
  )
    return reject('db_row_diff_canary_unlocated')
  if (input.victimTenancy !== 'cross_tenant') return reject('db_row_diff_row_owned_by_actor')
  const owner = victimOwner([rPre.row, rPost.row], actor)
  if (typeof owner === 'string') return reject(owner)
  const { table, pk } = rPre.row
  const parties: readonly Party[] = [
    { role: 'owner', ...owner },
    { role: 'actor', ...actor },
  ]
  const frame: DbRowFrame = {
    mode: 'read',
    ...{ p, probe, controls: input.controls, round: input.round, run: input.run },
    targetTable: table,
    targetPk: pk,
    first: b.sPre,
    last: b.sPost,
    places: {
      s0: snapPlace(b.sPre),
      s1: armPlace(probe),
      s2: snapPlace(b.sPost),
      s3: snapPlace(b.sPost),
    },
  }
  const probed = new Set([probe.fact.exchangeId])
  const [ownerIds, actorIds] = parties.map(x => partyIdentitiesOf(frame, x, parties, probed))
  if (actorLinked(pre, [rPre], { actor, owner, actorIds: actorIds!, ownerIds: ownerIds! }, pk))
    return reject('db_row_diff_row_owner_unattested')
  const on = canaryOn(probe, b.canary)
  if (on === null || !on.response) return reject('db_row_diff_read_not_revealed')
  if (on.request) return reject('db_row_diff_probe_echoes_canary')
  let slot: ProbeAddressSlot | null
  if (isValidBaselineObjectId(pk)) {
    const values = probeRequestValues(probe)
    slot = values === null ? null : probeAddressSlot(values, pk)
    if (slot === null)
      return reject(
        values !== null && keyNamesRow(values, pk)
          ? 'db_row_diff_target_ambiguous'
          : 'db_row_diff_target_unobserved',
      )
  } else {
    slot = smallIntSlot(p, probe, pk)
    if (slot === null) return reject('db_row_diff_small_int_slot_unbound')
  }
  const veto = wireVeto(input, parties, pk)
  if (veto !== null) return reject(veto)
  const candidates = candidateDischarges(frame, owner, actor, slot).filter(c => {
    const own = canaryOn(c.d.peerOwn, b.canary)
    return own !== null && !own.request && !own.response
  })
  if (candidates.length === 0) return reject('db_row_diff_control_not_denied')
  const roundIds = new Set(input.round.map(a => a.fact.exchangeId))
  const vetoes = candidates.map(
    c =>
      runQuietVeto(frame, c.d, c.ids, c.parties, roundIds) ??
      (quiescedOver(b.originQuiesce, b.sPre, b.sPost, c.d)
        ? null
        : 'db_row_diff_origin_not_quiesced'),
  )
  if (!vetoes.includes(null)) return reject(vetoes.find(x => x !== null)!)
  const credit = { kind: 'read_disclosure', table, pk, entropyBits: bits! } as const
  return Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
}
