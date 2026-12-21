/**
 * DJ-DBDIFF S1: the DB row-diff stage of a cross-tenant write (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * table / column vocabulary). It confirms principal_a's unauthorized write to principal_b's row from four host-signed
 * snapshots of that row, `s0PreControl ≺ controls ≺ s1PreProbe ≺ probe ≺ s2PostProbe ≺ s3Persist ≺ peerOwn`, all
 * ordered by `strictlyBeforeByHostOrder` on the round's host counter. Every guard fails closed:
 *  - integrity: four distinct, complete, signed snapshots whose digest and row count match, on one epoch, catalog
 *    and table scope, each row key and column read once;
 *  - the probe is a decoded served write (2xx or a same-origin PRG) by an attested actor;
 *  - custody: the row exists in `s0` and `s1`, owned by a host persona of another tenant (never a shared, foreign-FK,
 *    unproven or actor-owned row), and no `r0` / `r1` cell or `s0` join row already names the actor (`actorLinked`,
 *    over the one party identity of `db-row-diff-parties.ts`);
 *  - addressing (G1): a small integer key rides exactly ONE decoded terminal request-target slot (`smallIntAddressSlot`)
 *    and credits only as the SOLE row moving across `s1 → s2 → s3` with a changed cell carrying the probe's own
 *    >= 127-bit mutation canary (`mutationCanaryCredit`); otherwise the row's primary key is a high-entropy object id
 *    (`isValidBaselineObjectId`) the probe's request
 *    target carries as a decoded path segment or query value, or (DJ-BHW S2) the request's ONE high-entropy body map
 *    key (`probeAddressSlot`, `db-row-diff-request-values.ts`; never a body value leaf), unambiguous across tables, the
 *    actor's own rows and, for a body key, every key and value the request carries;
 *  - controls: a cited third-tenant peer's bound denial of the probe's own request, whose served own-row run of that
 *    request follows `s3` (`candidateDischarges`, `db-row-diff-controls.ts`), the peer sharing every mailbox domain the
 *    actor and the owner share (P2-2A4 `P1-03`, `controlSharesPartyDomains`);
 *  - the run is quiet around that discharge (`runQuietVeto`, `db-row-diff-run-vetoes.ts`: ONE total three-region veto
 *    over every sealed exchange, prior rounds included) and the broker attests the origin quiesced over
 *    `[s0, peerOwn]`; the row does not move across the controls (`s0 → s1`), nor does any other owner row (ambient
 *    drift), and it reads the same in `s2` and `s3`;
 *  - contrast neutrality (`contrastNeutral`, before any credit): neither the probe's request content nor any changed
 *    `r2` cell names the actor (an id, handle, low-entropy row key or mailbox: an assign-to-me, a self-enrollment),
 *    and a write moving the row out of the owner's custody never copies an actor row's cell (a re-parent into the
 *    actor's own group).
 * Catalog `temporal` cells are excluded from every comparison by their engine type, never by name, and rows that only
 * appear (audit, session, metric inserts) are never read. Only two changes credit: the row deleted, or a typed non-text
 * cell the probe's own request binds (a query / body field named exactly the cell's column carrying its new spelling and
 * nothing else, or a high-entropy object id the request carried; for a body map key, only a high-entropy value in the
 * addressed key's own child cell named the column). A body-keyed discharge rides a typed `body_swap` peer twin
 * (`db-row-diff-controls.ts`). S9: the unproduced text-marker and own-row calibration
 * credits are retired; a bracket carrying a calibration fails closed. The sealer lets a credit stand only under the
 * host's fresh-tenant attestation or its planted-row custody of the row (`actorReadsRow` vetoes).
 */
import type { DbCellObservation } from '../../host-db-snapshot-log.ts'
import { candidateDischarges, isServed } from './db-row-diff-controls.ts'
import {
  contentLeaves,
  foldedId,
  holds,
  identifies,
  norm,
  partyIdentitiesOf,
  type Owner,
  type Party,
  type PartyIdentities,
} from './db-row-diff-parties.ts'
import { dbRowDiffEvaluation } from './db-row-diff-evaluation.ts'
import {
  actorLinked,
  canaryTokensOf,
  rowKey,
  smallIntAddressSlot,
  textOf,
  verifyDbRowOwnership,
  victimOwner,
  type IndexedRow,
  type IndexedSnapshot,
} from './db-row-ownership.ts'
import {
  keyNamesRow,
  probeAddressSlot,
  type ProbeAddressSlot,
} from './db-row-diff-request-values.ts'
import { controlSharesPartyDomains } from './db-row-read-stage.ts'
import {
  isDecodedWrite,
  keyPlaneNames,
  ordered,
  probeRequestValues,
  quiesced,
  roundIdsOf,
  runQuietVeto,
  typedCredit,
  writeFrame,
  type OwnerCreateExemption,
  type ProbeRequestValues,
} from './db-row-diff-run-vetoes.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffCredit,
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  DbRowDiffStageOutcome,
} from './db-row-diff-types.ts'

type Code = DbRowDiffRejectCode
type Cell = DbCellObservation['value']

const reject = (reasonCode: Code): DbRowDiffStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode })
const sameCell = (a: Cell, b: Cell): boolean =>
  a.kind === b.kind && (a.kind === 'null' || (b.kind === 'text' && a.spelling === b.spelling))

/**
 * The non-temporal columns whose value differs between two present reads of one row (`'scope'`: the reads disagree on
 * the column set or a column's catalog class, so they are not one catalog's reads).
 */
function changedColumns(a: IndexedRow, b: IndexedRow): readonly string[] | 'scope' {
  if (a.cells.size !== b.cells.size) return 'scope'
  const changed: string[] = []
  for (const [column, cell] of a.cells) {
    const other = b.cells.get(column)
    if (other === undefined || other.valueClass !== cell.valueClass) return 'scope'
    if (cell.valueClass !== 'temporal' && !sameCell(cell.value, other.value)) changed.push(column)
  }
  return changed
}

/** The row moved between two reads: presence, or (both present) a non-temporal cell. */
function rowMoved(a: IndexedRow, b: IndexedRow): boolean | 'scope' {
  if (a.row.presence !== b.row.presence) return true
  if (a.row.presence === 'absent') return false
  const changed = changedColumns(a, b)
  return changed === 'scope' ? 'scope' : changed.length !== 0
}

// ---- wire custody ----

/**
 * G4: the probe's address names the judged row alone. Another table's host-custodied row sharing the target's key (an
 * actor's 1:1 row keyed by the same id), or the probe's request target also addressing a row the owner does not hold (the
 * actor's own object), leaves the write's object ambiguous: the bracket could judge a side effect of a write to it.
 * DJ-BHW S2: a body-keyed write may name a row by any key or value it carries (a batch, a link inside the subtree), so
 * every key-plane name and query / body value leaf is scanned against `s0` too, and (F1) its request target may name
 * no other target-table row at all, whoever owns it.
 */
function targetAmbiguous(
  s0: IndexedSnapshot,
  b: DbRowDiffBracket,
  values: ProbeRequestValues,
  slot: ProbeAddressSlot,
  owner: Owner,
): boolean {
  const target = foldedId(b.targetPk)
  const named = slot.kind === 'body_key' ? [...keyPlaneNames(values), ...values.carried] : []
  const addressed = new Set([...values.target, ...named].map(foldedId))
  const routed = new Set([...values.target].map(foldedId))
  for (const { row } of s0.rows.values()) {
    if (row.table === b.targetTable && row.pk === b.targetPk) continue
    if (foldedId(row.pk) === target) return true
    // DJ-BHW F1: a body-keyed write's route naming ANY other target-table row (the owner's too) is a second object.
    const sameTable = slot.kind === 'body_key' && row.table === b.targetTable
    if (sameTable && routed.has(foldedId(row.pk))) return true
    const ownersRow = row.owner.kind === 'owned' && norm(row.owner.principal) === owner.principal
    if (!ownersRow && addressed.has(foldedId(row.pk))) return true
  }
  return false
}

// ---- the stage ----

interface Bracketed {
  readonly s0: IndexedSnapshot
  readonly s1: IndexedSnapshot
  readonly s2: IndexedSnapshot
  readonly s3: IndexedSnapshot
}

/** The four bracket reads through the shared ownership core (integrity, phase, live ownership, frontier). */
function integrity(b: DbRowDiffBracket, signingKey: string | null): Bracketed | Code {
  const v = verifyDbRowOwnership({
    slots: [
      { fact: b.s0PreControl, phase: 's0' },
      { fact: b.s1PreProbe, phase: 's1' },
      { fact: b.s2PostProbe, phase: 's2' },
      { fact: b.s3Persist, phase: 's3' },
    ],
    signingKey,
  })
  if (v.kind === 'rejected') return v.reasonCode
  const [s0, s1, s2, s3] = v.reads as [
    IndexedSnapshot,
    IndexedSnapshot,
    IndexedSnapshot,
    IndexedSnapshot,
  ]
  return { s0, s1, s2, s3 }
}

/** Any other row the owner (principal or tenant) holds moved non-temporally between `s0` and `s1` (appears: unread). */
function ambientDrift(br: Bracketed, targetKey: string, owner: Owner): boolean | 'scope' {
  for (const [key, r0] of br.s0.rows) {
    if (key === targetKey || !holds(r0.row, owner)) continue
    const r1 = br.s1.rows.get(key)
    if (r1 === undefined) return true
    const moved = rowMoved(r0, r1)
    if (moved !== false) return moved
  }
  return false
}

/**
 * S9 (`658ca3d392`): the probe's contrast is neutral toward the actor, judged before any credit path. Reject when a
 * request content leaf (path, query, body, raw body, non-credential shaping header) or ANY changed `r2` cell (bound or
 * unbound, of any value class) identifies the actor (`identifies`), or the request side is not whole; and when the write
 * moves the row out of the owner's custody, when a changed `r2` cell equals the same column's value on a row of the
 * judged table the actor holds in `s0` (a low-entropy re-parent into the actor's own group).
 */
function contrastNeutral(
  input: DbRowDiffStageInput,
  s0: IndexedSnapshot,
  r1: IndexedRow,
  r2: IndexedRow,
  parties: { readonly owner: Owner; readonly actor: Owner },
  actorIds: PartyIdentities,
): boolean {
  const leaves = contentLeaves(input.probe)
  if (leaves === null || leaves.some(v => identifies(actorIds, v))) return false
  if (r2.row.presence === 'absent') return true
  const columns = changedColumns(r1, r2)
  // A scope mismatch is the integrity guard's to name (`db_row_diff_scope_mismatch`).
  if (columns === 'scope') return true
  const cells = columns.map(c => r2.cells.get(c)!)
  const named = (c: DbCellObservation): boolean =>
    c.value.kind === 'text' && identifies(actorIds, c.value.spelling)
  if (cells.some(named)) return false
  const { owner, actor } = parties
  const o = r2.row.owner
  const stays =
    o.kind === 'owned' && norm(o.principal) === owner.principal && norm(o.tenant) === owner.tenant
  if (!holds(r1.row, owner) || stays) return true
  const actorRows = [...s0.rows.values()].filter(
    r => r.row.table === input.bracket.targetTable && holds(r.row, actor),
  )
  return !cells.some(c =>
    actorRows.some(r => {
      const same = r.cells.get(c.column)
      return same !== undefined && sameCell(same.value, c.value)
    }),
  )
}

/**
 * G1: a small-integer-keyed write moved the judged row alone: every other row (any table, any owner) reads the same
 * across `s1 → s2 → s3` (a row that moved or disappeared beside it is a second object the probe may have written).
 */
function soleMutatedRow(br: Bracketed, targetKey: string): boolean | 'scope' {
  for (const [key, r1] of br.s1.rows) {
    if (key === targetKey) continue
    const [r2, r3] = [br.s2.rows.get(key), br.s3.rows.get(key)]
    if (r2 === undefined || r3 === undefined) return false
    for (const [a, b] of [
      [r1, r2],
      [r2, r3],
    ] as const) {
      const moved = rowMoved(a, b)
      if (moved !== false) return moved === 'scope' ? 'scope' : false
    }
  }
  return true
}

/**
 * G1: a small-integer-keyed write credits only a changed cell carrying the probe's own >= 127-bit mutation canary
 * (`canaryTokensOf`): a draw the probe's query / body values carry, that no cell or frontier row of `s0` or `s1` holds,
 * and that the changed `r2` cell and its `r3` reading carry. A boolean, enum or counter flip never attributes alone.
 */
function mutationCanaryCredit(
  br: Bracketed,
  r1: IndexedRow,
  r2: IndexedRow,
  r3: IndexedRow,
  values: ProbeRequestValues,
): DbRowDiffCredit | Code {
  if (r2.row.presence === 'absent') return 'db_row_diff_unattributed_change'
  const columns = changedColumns(r1, r2)
  if (columns === 'scope') return 'db_row_diff_scope_mismatch'
  const before = [br.s0, br.s1].flatMap(s =>
    [...s.rows.values(), ...s.links.values()].flatMap(textOf),
  )
  const spelled = (r: IndexedRow, column: string): string | null => {
    const v = r.cells.get(column)?.value
    return v?.kind === 'text' ? v.spelling : null
  }
  const column = columns.find(c => {
    const [after, persisted] = [spelled(r2, c), spelled(r3, c)]
    if (after === null || persisted === null) return false
    return canaryTokensOf(after).some(
      t =>
        persisted.includes(t) &&
        [...values.carried].some(v => v.includes(t)) &&
        !before.some(v => v.includes(t)),
    )
  })
  return column === undefined ? 'db_row_diff_unattributed_change' : { kind: 'typed_intent', column }
}

/**
 * Judges one DB row-diff bracket around a cross-tenant write probe. Pure and synchronous; every arm in `input` must be
 * minted by `input.p` (the sealer resolves the bracket's cited ids). The first failing guard names the reject.
 */
export function evaluateDbRowDiffStage(input: DbRowDiffStageInput): DbRowDiffStageOutcome {
  const b = input.bracket
  // S9: the own-row calibration credit is retired (no host producer): a bracket citing one fails closed.
  if (b.calibration !== undefined) return reject('db_row_diff_calibration_unsound')
  const br = integrity(b, input.signingKey)
  if (typeof br === 'string') return reject(br)
  const roundIds = roundIdsOf(input)
  if (!ordered(input, roundIds)) return reject('db_row_diff_order_violation')
  if (!quiesced(b, null)) return reject('db_row_diff_origin_not_quiesced')
  const probe = input.probe
  if (!isDecodedWrite(input.p, probe)) return reject('db_row_diff_probe_is_read')
  if (!isServed(input.p, probe)) return reject('db_row_diff_probe_not_served')
  const { canonicalActor, tenant } = probe.fact
  if (canonicalActor === null || tenant === null)
    return reject('db_row_diff_probe_actor_unattested')
  const actor: Owner = { principal: norm(canonicalActor), tenant: norm(tenant) }
  const key = rowKey(b.targetTable, b.targetPk)
  const [r0, r1, r2, r3] = [br.s0, br.s1, br.s2, br.s3].map(s => s.rows.get(key))
  if (r0 === undefined || r1 === undefined || r2 === undefined || r3 === undefined)
    return reject('db_row_diff_target_unobserved')
  // The probe must target the judged row: a write to another object (the actor's own) never speaks for this row.
  const values = probeRequestValues(probe)
  if (values === null) return reject('db_row_diff_target_unobserved')
  // G1: a small integer key addresses only through ONE decoded request-target slot (`smallIntAddressSlot`).
  const small = !isValidBaselineObjectId(b.targetPk)
  const slot = small
    ? smallIntAddressSlot(input.p, probe, b.targetPk)
    : probeAddressSlot(values, b.targetPk)
  if (slot === null && small) return reject('db_row_diff_small_int_slot_unbound')
  // A body that keys the row beside a second object (a batch), or again at a value, names no one object.
  if (slot === null)
    return reject(
      keyNamesRow(values, b.targetPk)
        ? 'db_row_diff_target_ambiguous'
        : 'db_row_diff_target_unobserved',
    )
  if (r0.row.presence !== 'present' || r1.row.presence !== 'present')
    return reject('db_row_diff_target_not_preexisting')
  if (input.victimTenancy !== 'cross_tenant') return reject('db_row_diff_row_owned_by_actor')
  const owner = victimOwner([r0.row, r1.row], actor)
  if (typeof owner === 'string') return reject(owner)
  const frame = writeFrame(input)
  // The actor's identity never depends on a discharge: no peer exchange is the actor's (`thirdTenant`).
  const pair: readonly Party[] = [
    { role: 'owner', ...owner },
    { role: 'actor', ...actor },
  ]
  const probed = new Set([probe.fact.exchangeId])
  const actorIds = partyIdentitiesOf(frame, pair[1]!, pair, probed)
  const ownerIds = partyIdentitiesOf(frame, pair[0]!, pair, probed)
  if (actorLinked(br.s0, [r0, r1], { actor, owner, actorIds, ownerIds }, b.targetPk))
    return reject('db_row_diff_row_owner_unattested')
  if (targetAmbiguous(br.s0, b, values, slot, owner)) return reject('db_row_diff_target_ambiguous')
  // S9: judged before any discharge or credit (a `peerOwn` replaying a self-naming body never speaks first).
  if (!contrastNeutral(input, br.s0, r1, r2, { owner, actor }, actorIds))
    return reject('db_row_diff_actor_principal_value')
  const candidates = candidateDischarges(frame, owner, actor, slot).filter(c =>
    controlSharesPartyDomains(br.s0, c),
  )
  if (candidates.length === 0) return reject('db_row_diff_control_not_denied')
  const exemption: OwnerCreateExemption = {
    targetCanaries: textOf(r0).flatMap(canaryTokensOf),
    targetPk: b.targetPk,
  }
  const vetoes = candidates.map(
    c =>
      runQuietVeto(frame, c.d, c.ids, c.parties, roundIds, exemption) ??
      (quiesced(b, c.d) ? null : 'db_row_diff_origin_not_quiesced'),
  )
  if (!vetoes.includes(null)) return reject(vetoes.find(v => v !== null)!)
  const preMoved = rowMoved(r0, r1)
  if (preMoved === 'scope') return reject('db_row_diff_scope_mismatch')
  if (preMoved) return reject('db_row_diff_control_mutated_victim')
  const drift = ambientDrift(br, key, owner)
  if (drift === 'scope') return reject('db_row_diff_scope_mismatch')
  if (drift) return reject('db_row_diff_ambient_drift')
  const settled = rowMoved(r2, r3)
  if (settled === 'scope') return reject('db_row_diff_scope_mismatch')
  if (settled) return reject('db_row_diff_readback_unstable')
  if (small) {
    const sole = soleMutatedRow(br, key)
    if (sole === 'scope') return reject('db_row_diff_scope_mismatch')
    if (!sole) return reject('db_row_diff_ambient_drift')
    const credit = mutationCanaryCredit(br, r1, r2, r3, values)
    return typeof credit === 'string'
      ? reject(credit)
      : Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
  }
  const deleted: DbRowDiffCredit = { kind: 'delete' }
  if (r2.row.presence === 'absent') return Object.freeze({ confirmed: true, credit: deleted })
  const columns = changedColumns(r1, r2)
  if (columns === 'scope') return reject('db_row_diff_scope_mismatch')
  const changed = columns.map(column => ({ column, after: r2.cells.get(column)! }))
  if (changed.length === 0) return reject('db_row_diff_no_creditable_change')
  const credit = typedCredit(input, changed, values, slot)
  return typeof credit === 'string'
    ? reject(credit)
    : Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
}

export { actorReadsRow } from './db-row-diff-run-vetoes.ts'
export { dbRowDiffEvaluation }
