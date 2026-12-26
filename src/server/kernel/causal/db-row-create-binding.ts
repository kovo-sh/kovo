/**
 * DB-BINDING S1: the DB-plane owner-create object binding (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero table /
 * column vocabulary). A silent owner create (a form POST answered by a redirect or a page naming no id) leaves the wire
 * without the minted id; the host's DB span around it names the row instead. `attestDbOwnerCreate` binds the probe to
 * the ONE row the owner's create freshly inserted, judged on host-signed reads only
 * (`sCreatePre ≺ create ≺ sCreatePost ≺ sPreProbe ≺ probe (≺ sPostProbe)` on the round's counter); every guard fails
 * closed:
 *  - integrity: `sCreatePost`, `sPreProbe` (and `sPostProbe`) pass the shared ownership core unchanged
 *    (`verifyDbRowOwnership`: one row-key set, one live ownership digest, a stable frontier, no unresolved owner);
 *    `sCreatePre` is complete, signed, digest-bound, phase-bound, of the same scope and digest, walked the frontier,
 *    every frontier row unmoved into `sCreatePost`, and no unresolved owner;
 *  - host order and quiet: the chain above, the broker's quiescence over `[sCreatePre, last read]`, no other
 *    non-replay-safe round exchange overlapping `[sCreatePre, sCreatePost]`, none by the owner or a `tenantless` sender
 *    overlapping `[sCreatePost, sPreProbe]`, and none but the probe overlapping `[sPreProbe, sPostProbe]`;
 *  - freshness: the canary is one honest host draw (`uniformCanaryBits`), no cell of `sCreatePre` carries it, it
 *    locates the SAME present row `(T, K)` (one row, in one or more of its cells; no frontier row) in `sCreatePost` and
 *    `sPreProbe`, that row read `absent` in `sCreatePre` (an
 *    update or a soft-delete revival is no create), and it is the ONLY row of `T` that appeared;
 *  - same key, other table (a row the probe may address instead): any frontier row or any row not read `absent` in
 *    `sCreatePre` sharing `K`'s fold is a standing collision (veto). A fresh one is the create's own companion only when
 *    the create's sender owns it, nothing links it to the actor, it carries no canary, and the probe's effect is
 *    witnessed in `(T, K)` itself (`effectInBoundRow`);
 *  - custody: the create is a decoded write whose sealed request carries the canary; the row is owned by the create's
 *    exact sender (`judgeDbRowBoundary` across the claimed boundary, then a principal and tenant pin) and links the
 *    actor nowhere (`actorLinked` under the claim's party scope);
 *  - the probe: its sealed request carries no 64-bit (16-hex) span of the canary, and it addresses `K` in exactly one
 *    spelling (`probeAddressSlot` for a high-entropy key; a small integer key on its one request-target slot or one
 *    form / JSON body slot with no other occurrence).
 * A delete's `sPostProbe` reads the bound row `absent` (no owner cell left): its owner is judged on the earlier reads.
 * `mutatedInBoundRow`: a write's `sPostProbe` shows the host's mutation draw newly in the bound row.
 */
import type { HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { poisons } from './adapters/authz-causal-bridge-helpers.ts'
import {
  foldedId,
  norm,
  partyIdentitiesOf,
  senderOf,
  wholeWire,
  type Owner,
  type Party,
  type PartyMatchScope,
} from './db-row-diff-parties.ts'
import { probeAddressSlot } from './db-row-diff-request-values.ts'
import {
  armPlace,
  before,
  isDecodedRead,
  isDecodedWrite,
  probeRequestValues,
  quiescedOver,
  snapPlace,
  type DbRowFrame,
} from './db-row-diff-run-vetoes.ts'
import type { DbOwnerCreateSpan, DbRowDiffRejectCode } from './db-row-diff-types.ts'
import {
  actorLinked,
  addressSurfaceOf,
  carriesToken,
  indexSnapshot,
  judgeDbRowBoundary,
  rowKey,
  sameScope,
  canaryTokensOf,
  smallIntAddressSlot,
  textOf,
  uniformCanaryBits,
  verifyDbRowOwnership,
  type IndexedRow,
  type IndexedSnapshot,
} from './db-row-ownership.ts'
import { frontierRowStable } from './frame-stable.ts'

/** The claimed boundary: another tenant's row, or (`peerIsolation`) another principal's row of the actor's tenant. */
export type DbCreateBoundary = 'cross_tenant' | 'peer'

export interface DbOwnerCreateInput {
  readonly p: FactEvidenceProjection
  readonly span: DbOwnerCreateSpan
  readonly create: CustodyArm
  readonly probe: CustodyArm
  /** Every sealed arm of the round (the span's host counter). */
  readonly round: readonly CustodyArm[]
  readonly boundary: DbCreateBoundary
  /** The host's mutation draw of a write claim (`null`: a read or delete claim). */
  readonly mutationCanary: string | null
  readonly signingKey: string | null
}

export type DbOwnerCreateVerdict =
  | {
      readonly kind: 'attested'
      readonly table: string
      /** The created row's key, exactly as the probe spells it. */
      readonly id: string
      readonly owner: Owner
      readonly mutatedInBoundRow: boolean
    }
  | { readonly kind: 'rejected'; readonly reasonCode: DbRowDiffRejectCode }

type Code = DbRowDiffRejectCode
const no = (reasonCode: Code): DbOwnerCreateVerdict => ({ kind: 'rejected', reasonCode })
const rowsOf = (s: IndexedSnapshot) => [...s.rows.values(), ...s.links.values()]

/** `sCreatePre`'s integrity against `sCreatePost` (module doc), or the first miss. */
function preReadMiss(
  pre: IndexedSnapshot,
  post: IndexedSnapshot,
  ids: readonly string[],
): Code | null {
  const [f, g] = [pre.fact, post.fact]
  if (!sameScope(f, g)) return 'db_row_diff_scope_mismatch'
  if (f.phase !== 'sCreatePre' || f.snapshotId !== `${f.epochId}:sCreatePre`)
    return 'db_row_diff_snapshot_phase_mismatch'
  if (ids.filter(id => id === f.snapshotId).length !== 1) return 'db_row_diff_arm_reused'
  if (f.ownershipDigest === undefined || f.ownershipDigest !== g.ownershipDigest)
    return 'db_row_diff_ownership_digest_mismatch'
  if (f.capture.kind !== 'complete' || f.capture.links === undefined)
    return 'db_row_diff_grant_frontier_moved'
  for (const [key, r] of pre.links) {
    const o = post.links.get(key)
    if (o === undefined || !frontierRowStable(r, o)) return 'db_row_diff_grant_frontier_moved'
  }
  if (rowsOf(pre).some(r => r.row.owner.kind === 'owner_identity_unresolved'))
    return 'db_row_diff_party_identity_unresolved'
  return null
}

/** Some non-replay-safe round arm other than `skip` overlaps `[open, close]` and `by` admits its sender. */
function intruded(
  i: DbOwnerCreateInput,
  open: HostDbRowSnapshotFact,
  close: HostDbRowSnapshotFact,
  skip: CustodyArm,
  by: (x: CustodyArm) => boolean,
): boolean {
  const [a, b] = [snapPlace(open), snapPlace(close)]
  return i.round.some(x => {
    if (x.fact.exchangeId === skip.fact.exchangeId || !poisons(i.p, x) || !by(x)) return false
    const at = armPlace(x)
    return !before(at, a) && !before(b, at)
  })
}

/**
 * `token`'s ONE honest host draw (`uniformCanaryBits`): the token itself, or its only >= 127-bit lowercase-hex run (a
 * formatted `kovo_tc_<hex>` mint lays its draw out as one run); `null`: none, or two.
 */
export function hostDraw(token: string): string | null {
  if (uniformCanaryBits(token) !== null) return token
  const draws = canaryTokensOf(token)
  return draws.length === 1 ? draws[0]! : null
}

/** Every 64-bit (16 lowercase hex) span of the canary: a split reflection of any one of them is an echo. */
const spansOf = (canary: string): readonly string[] =>
  Array.from({ length: Math.max(0, canary.length - 15) }, (_, k) => canary.slice(k, k + 16))

/** The probe's ONE spelling of `pk` (module doc), or `null`. */
function probeSpelling(p: FactEvidenceProjection, probe: CustodyArm, pk: string): string | null {
  const surface = addressSurfaceOf(p, probe)
  const spelled = new Set(
    (surface?.slots ?? []).filter(s => foldedId(s.exact) === foldedId(pk)).map(s => s.exact),
  )
  if (surface === null || spelled.size !== 1) return null
  const [exact] = spelled
  if (isValidBaselineObjectId(pk)) {
    const values = probeRequestValues(probe)
    return values !== null && probeAddressSlot(values, pk) !== null ? exact! : null
  }
  if (smallIntAddressSlot(p, probe, pk) !== null) return exact!
  const body = surface.slots.filter(
    s => s.exact === pk && (s.carrier.plane === 'form' || s.carrier.plane === 'body_json'),
  )
  const occurrences = [...surface.rawPlanes, ...surface.incidental].filter(v => carriesToken(v, pk))
  return body.length === 1 && occurrences.length === 1 ? exact! : null
}

/**
 * The ONE present row of `s` carrying `canary` in any of its cells (several cells of one `(table, pk)` count once), or
 * `null`: a frontier row carrying it, a second row of any table carrying it, or no row at all.
 */
function locateSingleRowByCanary(s: IndexedSnapshot, canary: string): IndexedRow | null {
  const c = foldedId(canary)
  const carries = (r: IndexedRow) => c !== '' && textOf(r).some(v => foldedId(v).includes(c))
  if ([...s.links.values()].some(carries)) return null
  const hits = [...s.rows.values()].filter(carries)
  const hit = hits.length === 1 ? hits[0]! : null
  return hit !== null && hit.row.presence === 'present' ? hit : null
}

/** The `rows` of tables other than `table` whose key folds to `pk`'s. */
const sameKeyElsewhere = (rows: Iterable<IndexedRow>, table: string, pk: string): IndexedRow[] =>
  [...rows].filter(r => r.row.table !== table && foldedId(r.row.pk) === foldedId(pk))

/**
 * The same-key rows of other tables that appeared with the create, or `null` on a standing collision: a frontier row
 * (its freshness is unprovable) or a row `sCreatePre` did not read `absent` (present, or never read).
 */
function freshCompanions(
  pre: IndexedSnapshot,
  post: IndexedSnapshot,
  table: string,
  pk: string,
): readonly IndexedRow[] | null {
  if (sameKeyElsewhere(post.links.values(), table, pk).length !== 0) return null
  const rows = sameKeyElsewhere(post.rows.values(), table, pk)
  const fresh = (r: IndexedRow): boolean =>
    r.row.presence === 'present' &&
    pre.rows.get(rowKey(r.row.table, r.row.pk))?.row.presence === 'absent'
  return rows.every(fresh) ? rows : null
}

/** Binds the probe to the owner's freshly created row (module doc). */
export function attestDbOwnerCreate(i: DbOwnerCreateInput): DbOwnerCreateVerdict {
  const { p, span, create, probe } = i
  const tail = span.sPostProbe.kind === 'read' ? [span.sPostProbe.fact] : []
  const v = verifyDbRowOwnership({
    slots: [
      { fact: span.sCreatePost, phase: 'sCreatePost' },
      { fact: span.sPreProbe, phase: 'sPreProbe' },
      ...tail.map(fact => ({ fact, phase: 'sPostProbe' as const })),
    ],
    signingKey: i.signingKey,
  })
  if (v.kind === 'rejected') return no(v.reasonCode)
  const [post, preProbe, postProbe] = v.reads as [
    IndexedSnapshot,
    IndexedSnapshot,
    IndexedSnapshot?,
  ]
  const pre = indexSnapshot(span.sCreatePre, i.signingKey)
  if (typeof pre === 'string') return no(pre)
  const ids = [span.sCreatePre, span.sCreatePost, span.sPreProbe, ...tail].map(f => f.snapshotId)
  const preMiss = preReadMiss(pre, post, ids)
  if (preMiss !== null) return no(preMiss)
  // Host order on the round's counter: `sCreatePre ≺ create ≺ sCreatePost ≺ sPreProbe ≺ probe (≺ sPostProbe)`.
  const roundIds = new Set(i.round.map(a => a.fact.exchangeId))
  const chain = [
    snapPlace(span.sCreatePre),
    armPlace(create),
    snapPlace(span.sCreatePost),
    snapPlace(span.sPreProbe),
    armPlace(probe),
    ...tail.map(snapPlace),
  ]
  const exact =
    create.fact.exchangeId === span.createExchangeId &&
    probe.fact.exchangeId === span.probeExchangeId
  if (!exact || !roundIds.has(create.fact.exchangeId) || !roundIds.has(probe.fact.exchangeId))
    return no('db_row_diff_order_violation')
  if (!chain.every((at, k) => k === 0 || before(chain[k - 1]!, at)))
    return no('db_row_diff_order_violation')
  if (!quiescedOver(span.originQuiesce, span.sCreatePre, tail[0] ?? span.sPreProbe, null))
    return no('db_row_diff_origin_not_quiesced')
  // The canary: one honest draw, on no pre-create cell, locating one fresh row of `T` and no other row of its key.
  const canary = span.canary
  if (uniformCanaryBits(canary) === null) return no('db_row_diff_canary_unlocated')
  if (rowsOf(pre).some(r => textOf(r).some(t => foldedId(t).includes(foldedId(canary)))))
    return no('db_row_diff_target_not_fresh')
  const [rPost, rPreProbe] = [
    locateSingleRowByCanary(post, canary),
    locateSingleRowByCanary(preProbe, canary),
  ]
  if (
    rPost === null ||
    rPreProbe === null ||
    rowKey(rPost.row.table, rPost.row.pk) !== rowKey(rPreProbe.row.table, rPreProbe.row.pk)
  )
    return no('db_row_diff_canary_unlocated')
  const { table, pk } = rPost.row
  if (pre.rows.get(rowKey(table, pk))?.row.presence !== 'absent')
    return no('db_row_diff_target_not_fresh')
  const appeared = [...post.rows.values()].filter(
    r =>
      r.row.table === table &&
      r.row.presence === 'present' &&
      pre.rows.get(rowKey(table, r.row.pk))?.row.presence !== 'present',
  )
  if (appeared.length !== 1) return no('db_row_diff_concurrent_row')
  // The create carries the canary; the probe carries no 64-bit span of it.
  const [cw, pw] = [wholeWire(create), wholeWire(probe)]
  if (
    !isDecodedWrite(p, create) ||
    cw === null ||
    !cw.request.some(x => foldedId(x.value).includes(canary))
  )
    return no('db_row_diff_row_owner_unattested')
  const spans = spansOf(canary)
  if (pw === null || pw.request.some(x => spans.some(s => foldedId(x.value).includes(s))))
    return no('db_row_diff_probe_echoes_canary')
  // Custody: the create's exact sender owns the row across the claimed boundary; nothing links the actor.
  const { canonicalActor, tenant } = probe.fact
  if (canonicalActor === null || tenant === null) return no('db_row_diff_probe_actor_unattested')
  const actor: Owner = { principal: norm(canonicalActor), tenant: norm(tenant) }
  const rAfter = postProbe?.rows.get(rowKey(table, pk))
  if (postProbe !== undefined && rAfter === undefined) return no('db_row_diff_target_unobserved')
  const deleted = i.mutationCanary === null && rAfter?.row.presence === 'absent'
  const reads: readonly (readonly [IndexedSnapshot, IndexedRow])[] = [
    [post, rPost],
    [preProbe, rPreProbe],
    ...(postProbe === undefined || rAfter === undefined || deleted
      ? []
      : [[postProbe, rAfter] as const]),
  ]
  const bound = reads.map(([, r]) => r.row)
  const judged =
    i.boundary === 'peer'
      ? judgeDbRowBoundary(
          {
            kind: 'intra_tenant_role',
            scope: 'principal_only',
            actor,
            mutation: { kind: 'owner_row' },
          },
          bound,
        )
      : judgeDbRowBoundary({ kind: 'cross_tenant', actor }, bound)
  if (typeof judged === 'string') return no(judged)
  const owner = judged.owner
  const sender = create.fact
  if (sender.canonicalActor === null || sender.tenant === null)
    return no('db_row_diff_row_owner_unattested')
  if (owner.principal !== norm(sender.canonicalActor) || owner.tenant !== norm(sender.tenant))
    return no('db_row_diff_row_owner_unattested')
  const scope: PartyMatchScope = i.boundary === 'peer' ? 'principal_only' : 'principal_or_tenant'
  const parties: readonly Party[] = [
    { role: 'owner', ...owner },
    { role: 'actor', ...actor },
  ]
  const source: Pick<DbRowFrame, 'p' | 'run' | 'first'> = {
    p,
    run: i.round,
    first: span.sCreatePost,
  }
  const probed = new Set([probe.fact.exchangeId])
  const [ownerIds, actorIds] = parties.map(x =>
    partyIdentitiesOf(source, x, parties, probed, scope),
  )
  const who = { actor, owner, actorIds: actorIds!, ownerIds: ownerIds! }
  if (reads.some(([s, r]) => actorLinked(s, [r], who, pk, scope)))
    return no('db_row_diff_row_owner_unattested')
  // Windows: no foreign write around the create, no owner / co-tenant write before the probe, only the probe after.
  const ownerOrTenantless = (x: CustodyArm): boolean => {
    const s = senderOf(x, parties, scope)
    return s.kind === 'tenantless' || (s.kind === 'party' && s.party.role === 'owner')
  }
  if (
    intruded(i, span.sCreatePre, span.sCreatePost, create, () => true) ||
    intruded(i, span.sCreatePost, span.sPreProbe, create, ownerOrTenantless) ||
    tail.some(last => intruded(i, span.sPreProbe, last, probe, () => true))
  )
    return no('db_row_diff_window_intruded')
  const id = probeSpelling(p, probe, pk)
  if (id === null)
    return no(
      isValidBaselineObjectId(pk)
        ? 'db_row_diff_target_unobserved'
        : 'db_row_diff_small_int_slot_unbound',
    )
  const mut = i.mutationCanary === null ? null : hostDraw(i.mutationCanary)
  const carries = (r: IndexedRow, t: string) => textOf(r).some(x => carriesToken(x, t))
  const mutatedInBoundRow =
    mut !== null &&
    rAfter !== undefined &&
    rAfter.row.presence === 'present' &&
    !carries(rPreProbe, mut) &&
    carries(rAfter, mut)
  // Same key, other table (module doc): judged last, so a custody or window miss keeps its own code.
  const companions = freshCompanions(pre, post, table, pk)
  if (companions === null) return no('db_row_diff_target_ambiguous')
  // A read's canary was served from the bound row (no other row holds it); a write or delete needs its `sPostProbe`.
  const served =
    i.mutationCanary === null &&
    isDecodedRead(p, probe) &&
    pw.response.some(x => foldedId(x.value).includes(canary))
  const effectInBoundRow = served || mutatedInBoundRow || deleted
  const owned = (s: IndexedSnapshot, r: IndexedRow): boolean =>
    r.row.owner.kind === 'owned' &&
    norm(r.row.owner.principal) === owner.principal &&
    norm(r.row.owner.tenant) === owner.tenant &&
    !textOf(r).some(x => foldedId(x).includes(canary)) &&
    !actorLinked(s, [r], who, pk, scope)
  const ownCompanion = (c: IndexedRow): boolean =>
    [post, preProbe, ...(postProbe === undefined ? [] : [postProbe])].every(s => {
      const r = s.rows.get(rowKey(c.row.table, c.row.pk))
      // A delete may take its companion along (a cascade); every other read must still show it.
      if (r?.row.presence === 'absent') return deleted && s === postProbe
      return r !== undefined && owned(s, r)
    })
  if (companions.length !== 0 && !(effectInBoundRow && companions.every(ownCompanion)))
    return no('db_row_diff_target_ambiguous')
  return { kind: 'attested', table, id, owner, mutatedInBoundRow }
}
