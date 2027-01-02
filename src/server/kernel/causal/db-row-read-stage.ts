/**
 * DJ-DB-OWNERSHIP-PLANE S1: the DB read stage of a cross-tenant read (`layer: kernel`; pure, sync, zero-I/O, zero-LLM,
 * zero table / column vocabulary). Core law: the DB proves ownership, the wire proves non-entitlement. It confirms that
 * principal_a's served read disclosed principal_b's row from two host-signed reads of the database around the probe,
 * `sPre ≺ controls ≺ probe ≺ sPost ≺ peerOwn` on the round's host counter. Every guard fails closed:
 *  - DB ownership (`db-row-ownership.ts`): both reads verify (signed, digest-bound, one scope, phase-bound, one live
 *    ownership digest, a stable grant frontier); the host's canary (an honest >= 127-bit draw, `uniformCanaryBits`: 32+ hex
 *    or 22+ base64url chars) sits in exactly ONE cell of ONE row in each
 *    read, the same present row in both (`locateByCanary`: the row is located, never claimed); that row is `owned` by a
 *    host persona of another tenant; and nothing in it or its reachable frontier links the actor (`evaluateActorLink`),
 *    nor does another row standing under its key grant the actor anything (`sharedKeyGrantsActor`);
 *  - the probe is a decoded read the application served 2xx whose whole response carries the canary, while its request
 *    does not, and no exchange other than the owner's carried the canary before the probe (the actor cannot have
 *    learned it elsewhere: it is no echo) but a prior round's byte-exact run of this very probe by the actor (G1), or
 *    the same round's strictly before `sPre` (G5a);
 *  - addressing: a high-entropy key rides one request slot (`probeAddressSlot`); a small integer key rides exactly one
 *    decoded request-target slot and occurs as no other whole token (`/orgs/1/items/1` names two objects);
 *  - controls: a credential-free replay of the probe's exact request was denied before the probe (`isCreditedAnonDenial`:
 *    a clean `401` / `403` or `302 /login` auth-sink bounce); no outsider was
 *    served the exact request or its actor-workspace σ_ctrl rebase (DBOP-READ-CORE M1, `db-row-scope-rebase.ts`: a
 *    third-tenant one served the canary there is the advisory `db_row_diff_read_universal` lead, judged first), nor
 *    any non-owner exchange before the probe carried the row's high-entropy key (a listing or share: the row is public
 *    or shared); and a third-tenant peer's bound denial of the probe's request discharges,
 *    its canary-free own-row read served strictly after `sPost` (`candidateDischarges` in read mode; on a
 *    tenant-prefixed route the denial rides σ_ctrl and the own-row read σ_own, owner ancestors verbatim on σ_ctrl);
 *  - P2-2A4 (`P1-03`): a discharging peer shares every mailbox domain the actor and the owner share
 *    (`controlSharesPartyDomains`, write stage too): a domain-scoped grant admits a co-domain actor, so only a co-domain
 *    peer's denial rules it out;
 *  - the run is quiet around that discharge (`runQuietVeto`; the owner's one fresh canary-carrying create of the row is
 *    no grant) and the broker attests the origin quiesced over
 *    `[sPre, peerOwn]`.
 * The credit is a `read_disclosure` of the located row; the sealer lets it stand only under the host's fresh-tenant
 * attestation or its planted-row custody of that row.
 */
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { sealedMayHaveLanded } from '../fact-graph/predicates.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { isCreditedAnonDenial } from './cross-tenant-control.ts'
import { extractMailboxes } from '../support/wire-identity-floor.ts'
import {
  candidateDischarges,
  thirdTenant,
  type DischargeCandidate,
} from './db-row-diff-controls.ts'
import type { DbRowStageOutcome, DbRowStageRejectCode } from './db-row-diff-evaluation.ts'
import { evaluateActorLink, partyCellJudge, type LinkParties } from './db-row-actor-link.ts'
import { scopeRebaseOf } from './db-row-scope-rebase.ts'
import {
  byteReplay,
  foldedId,
  holds,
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
  refusedUnchanged,
  runQuietVeto,
  snapPlace,
  type DbRowFrame,
  type OwnerCreateExemption,
} from './db-row-diff-run-vetoes.ts'
import type { ActorLinkWitness, DbRowBracket, DbRowReadBracket } from './db-row-diff-types.ts'
import {
  canaryTokensOf,
  carriesToken,
  locateByCanary,
  smallIntAddressSlot,
  textOf,
  uniformCanaryBits,
  verifyDbRowOwnership,
  victimOwner,
  type IndexedRow,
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

const reject = (reasonCode: DbRowStageRejectCode): DbRowStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode })
const rejectLinked = (actorLink: ActorLinkWitness): DbRowStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode: 'db_row_diff_actor_linked', actorLink })
/** Where `arm`'s whole wire carries the canary (`null`: a side is not whole, so it may carry it). */
function canaryOn(arm: CustodyArm, canary: string) {
  const w = wholeWire(arm)
  const c = foldedId(canary)
  const on = (side: readonly { readonly value: string }[]) =>
    side.some(v => foldedId(v.value).includes(c))
  return w === null ? null : { request: on(w.request), response: on(w.response) }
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
 * outsider served the exact request (or, M1, its actor-workspace σ_ctrl rebase), and a non-owner exchange before the
 * probe carrying the canary or the row's key. M1 (seam E4), right after the credential-free denial and before every
 * other veto: a signed-in third-tenant outsider served the canary on the exact or rebased request is the advisory
 * `db_row_diff_read_universal` lead, never a confirm.
 */
function wireVeto(
  input: DbRowReadStageInput,
  frame: DbRowFrame,
  parties: readonly Party[],
  pk: string,
): DbRowStageRejectCode | null {
  const { p, probe, bracket } = input
  const [owner, actor] = [parties[0]!, parties[1]!]
  const exact = (x: CustodyArm): boolean =>
    sameOperation(x, probe) &&
    x.fact.method === probe.fact.method &&
    x.fact.pathAndQuery === probe.fact.pathAndQuery
  const outsider = (x: CustodyArm) => {
    const who = thirdTenant(x, owner, actor)
    const rebased = who !== null && !exact(x) && scopeRebaseOf(frame, x, actor, who) !== null
    return { third: who !== null, addressed: exact(x) || rebased }
  }
  const universal = input.run.some(x => {
    const o = outsider(x)
    return (
      x.fact.exchangeId !== probe.fact.exchangeId &&
      o.third &&
      o.addressed &&
      sealedMayHaveLanded(p, x) &&
      canaryOn(x, bracket.canary)?.response === true
    )
  })
  const denied = (x: CustodyArm): boolean => {
    const o = foldSealedOutcome(p.view, x.ref)
    return (
      o.kind === 'denied' &&
      (o.outcome.kind === 'unauthenticated' || o.outcome.kind === 'forbidden')
    )
  }
  // 4D-03: the ONE credited anonymous denial (a clean `401` / `403`, or a clean `302 /login` auth-sink bounce).
  if (!input.controls.some(c => exact(c) && isCreditedAnonDenial(p, c)))
    return 'db_row_diff_anon_not_denied'
  if (universal) return 'db_row_diff_read_universal'
  const roundIds = new Set(input.round.map(a => a.fact.exchangeId))
  const atProbe = armPlace(probe)
  for (const x of input.run) {
    if (x.fact.exchangeId === probe.fact.exchangeId) continue
    const s = senderOf(x, parties)
    if (s.kind === 'party' && s.party.role === 'owner') continue
    // QA-7D42-A veto polarity: served, served beside a refusal, or unknown; a typed denial this stage credits is not.
    const served = sealedMayHaveLanded(p, x) && !denied(x)
    if (served && outsider(x).addressed && !(s.kind === 'party' && s.party.role === 'actor'))
      return 'db_row_diff_control_not_denied'
    const inRound = roundIds.has(x.fact.exchangeId)
    if (inRound && before(atProbe, armPlace(x))) continue
    const on = canaryOn(x, bracket.canary)
    // A non-owner request never carries the canary, and a side that is not whole may (fail closed).
    if (on === null || on.request) return 'db_row_diff_probe_echoes_canary'
    if (on.response) {
      // G1: only a prior round's byte-exact run of this very probe by the actor (the judged claim, re-run) may have
      // disclosed it; any other sender, or the actor on any other request (a listing, a share link), is an echo.
      // G5a: so may the same round's byte-exact run strictly before `sPre` (a `kovo.bind` probe the host replays inside
      // the bracket); one inside or after `sPre` still vetoes.
      const actor = s.kind === 'party' && s.party.role === 'actor'
      const beforeBracket = !inRound || before(armPlace(x), snapPlace(bracket.sPre))
      if (beforeBracket && actor && exact(x) && byteReplay(p, x, probe)) continue
      return 'db_row_diff_probe_echoes_canary'
    }
    if (refusedUnchanged(p, x, input.controls) || !isValidBaselineObjectId(pk)) continue
    const w = wholeWire(x)
    if (w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, pk)))
      return 'db_row_diff_public_or_shared'
  }
  return null
}

/** The mailbox domains `ids` and the frontier identity rows `who` holds attest (host `s0` cells only, never the wire). */
function attestedDomains(s0: IndexedSnapshot, who: Owner, mail: ReadonlySet<string>): Set<string> {
  const held = [...s0.links.values()].filter(r => holds(r.row, who)).flatMap(textOf)
  const boxes = [...mail, ...held].flatMap(extractMailboxes)
  return new Set(boxes.map(m => norm(m.slice(m.lastIndexOf('@') + 1))).filter(d => d !== ''))
}

/**
 * P2-2A4 (`P1-03`): the discharging peer shares EVERY mailbox domain the actor and the owner share (`domainsOf(actor) ∩
 * domainsOf(owner) ⊆ domainsOf(peer)`). A domain-scoped grant (an org joined by mailbox domain) admits a co-domain
 * actor legitimately; an out-of-domain peer's refusal never rules that grant out. Shared by the read and write stages.
 */
export function controlSharesPartyDomains(s0: IndexedSnapshot, c: DischargeCandidate): boolean {
  const domains = (role: Party['role']): Set<string> | null => {
    const [who, ids] = [c.parties.find(x => x.role === role), c.ids.get(role)]
    return who === undefined || ids === undefined
      ? null
      : attestedDomains(s0, who, ids.ownMailboxes)
  }
  const [actor, owner, peer] = [domains('actor'), domains('owner'), domains('peer')]
  if (actor === null || owner === null || peer === null) return false
  return [...actor].every(d => !owner.has(d) || peer.has(d))
}

/**
 * Whether a row of another table standing under `target`'s own key grants the actor anything. The catalog says an engine
 * can draw a key, never that it did: a 1:1 access row the app keyed by the judged row's id reads as two counters that met
 * by coincidence, so the link walk never enters it. Here such a row is judged as if it named the judged row (fail closed):
 *  - one the actor does not hold: anything it reaches links the actor (its grantee cell, a group the actor is in);
 *  - one the actor holds (its 1:1 facet, or its own data row): a foreign key of it names another row the actor holds. The
 *    actor's bare identity row (`users` 4 beside `records` 4) names no one else and is no grant.
 * A key that is itself a foreign key is declared to name its parent alone, which the link walk already judged.
 */
function sharedKeyGrantsActor(s0: IndexedSnapshot, target: IndexedRow, who: LinkParties): boolean {
  const key = foldedId(target.row.pk)
  const namesActor = partyCellJudge(s0, who.actor, who.actorIds)
  return [...s0.links.values(), ...s0.rows.values()].some(r => {
    if (r === target || foldedId(r.row.pk) !== key) return false
    const { table, cells } = r.row
    const t = s0.fact.linkCatalog?.tables.find(x => x.table === table)
    const references = new Set(t?.foreignKeys.flatMap(fk => fk.columns))
    if (t?.primaryKey.some(column => references.has(column))) return false
    return holds(r.row, who.actor)
      ? cells.some(c => references.has(c.column) && namesActor(table, c))
      : evaluateActorLink(s0, [r], who).kind === 'linked'
  })
}

/**
 * Judges one DB read bracket around a cross-tenant read probe. Pure and synchronous; every arm in `input` must be minted
 * by `input.p`. The first failing guard names the reject.
 */
export function evaluateDbRowReadStage(input: DbRowReadStageInput): DbRowStageOutcome {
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
  const bits = uniformCanaryBits(b.canary)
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
  const link = { actor, owner, actorIds: actorIds!, ownerIds: ownerIds! }
  const linked = evaluateActorLink(pre, [rPre], link)
  if (linked.kind === 'linked') return rejectLinked(linked.witness)
  if (sharedKeyGrantsActor(pre, rPre, link)) return reject('db_row_diff_target_ambiguous')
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
    slot = smallIntAddressSlot(p, probe, pk)
    if (slot === null) return reject('db_row_diff_small_int_slot_unbound')
  }
  const veto = wireVeto(input, frame, parties, pk)
  if (veto !== null) return reject(veto)
  const candidates = candidateDischarges(frame, owner, actor, slot).filter(c => {
    const own = canaryOn(c.d.peerOwn, b.canary)
    return own !== null && !own.request && !own.response && controlSharesPartyDomains(pre, c)
  })
  if (candidates.length === 0) return reject('db_row_diff_control_not_denied')
  const roundIds = new Set(input.round.map(a => a.fact.exchangeId))
  const exemption: OwnerCreateExemption = {
    targetCanaries: [b.canary, ...textOf(rPre).flatMap(canaryTokensOf)],
    targetPk: pk,
  }
  const vetoes = candidates.map(
    c =>
      runQuietVeto(frame, c.d, c.ids, c.parties, roundIds, exemption) ??
      (quiescedOver(b.originQuiesce, b.sPre, b.sPost, c.d)
        ? null
        : 'db_row_diff_origin_not_quiesced'),
  )
  if (!vetoes.includes(null)) return reject(vetoes.find(x => x !== null)!)
  const credit = { kind: 'read_disclosure', table, pk, entropyBits: bits! } as const
  return Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
}
