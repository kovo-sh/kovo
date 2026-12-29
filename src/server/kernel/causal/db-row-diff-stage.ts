/**
 * DJ-DBDIFF S1: the DB row-diff stage of a cross-tenant write (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * table / column vocabulary). It confirms principal_a's unauthorized write to principal_b's row from four host-signed
 * snapshots of that row, `s0PreControl ≺ controls ≺ s1PreProbe ≺ probe ≺ s2PostProbe ≺ s3Persist ≺ peerOwn`, all
 * ordered by `strictlyBeforeByHostOrder` on the round's host counter. Every guard fails closed:
 *  - integrity: four distinct, complete, signed snapshots whose digest and row count match, on one epoch, catalog
 *    and table scope, each row key and column read once;
 *  - the probe is a decoded served write (2xx or a same-origin PRG) by an attested actor;
 *  - custody: the row exists in `s0` and `s1`, owned by a host persona of another tenant (never a shared, foreign-FK,
 *    unproven or actor-owned row), and no `r0` / `r1` cell or `s0` join row already links the actor
 *    (`evaluateActorLink`, `db-row-actor-link.ts`);
 *  - addressing (G1): a small integer key rides exactly ONE decoded terminal request-target slot (`smallIntAddressSlot`)
 *    and credits only as the SOLE row moving across `s1 → s2 → s3` with a changed cell carrying the probe's own
 *    >= 127-bit mutation canary (`mutationCanaryCredit`); otherwise the row's primary key is a high-entropy object id
 *    (`isValidBaselineObjectId`) the probe's request
 *    target carries as a decoded path segment or query value, or (DJ-BHW S2) the request's ONE high-entropy body map
 *    key (`probeAddressSlot`, `db-row-diff-request-values.ts`; never a body value leaf), unambiguous across tables, the
 *    actor's own rows and, for a body key, every key and value the request carries; Cycle2 L3 PR-4 Rule E: else the
 *    write's ONE whole body value leaf spelling the high-entropy key beside no other object (`bodyValueAddressSlot`),
 *    credited only as a delete or a fresh mutation canary of the judged row moving alone (`s1 → s2 → s3`) that the
 *    discharging peer's body-swapped twin repeats inside the quiesced host window `s3 ≺ peerOwn ≺ s4` (the KU-1
 *    window's first read), moving ONLY the peer row: deleted too, or the same column carrying the same draw
 *    (`bodyValueCredit`; never a typed-intent or peer command-transition credit);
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
 * AUDIT20 PR3: a composite-primary-key row is one more keyed row of every diff (its `compositeRowPk`); each of its key
 * components is a key another row may share (`targetAmbiguous`). A read naming a table it could not cover (its
 * host-signed `omittedTables`) leaves every absence claim above (no actor link, no drift, a sole mover) unproven, so a
 * bracket with any such read fails closed (`db_row_diff_snapshot_truncated`, in the shared `indexSnapshot`).
 * Catalog `temporal` cells are excluded from every comparison by their engine type, never by name, and rows that only
 * appear (audit, session, metric inserts) are never read. Only two changes credit: the row deleted, or a typed non-text
 * cell the probe's own request binds (a query / body field named exactly the cell's column carrying its new spelling and
 * nothing else, or a high-entropy object id the request carried; for a body map key, only a high-entropy value in the
 * addressed key's own child cell named the column). A body-keyed discharge rides a typed `body_swap` peer twin
 * (`db-row-diff-controls.ts`). S9: the unproduced text-marker and own-row calibration
 * credits are retired; a bracket carrying a calibration fails closed. The sealer lets a credit stand only under the
 * host's fresh-tenant attestation or its planted-row custody of the row (`actorReadsRow` vetoes).
 * KU-1: when those credits do not stand, a bracket carrying the host's peer command-transition window
 * (`s3 ≺ peerOwn ≺ s4 ≺ s5 ≺ peerOwnRepeat ≺ s6`) credits a canary-less scalar / enum state transition
 * (`peer_command_transition`): both windows move their row alone, the judged row's changed columns are the peer row's
 * (each an identical `boolean` / `enum` / integer transition naming no party, or a symmetric caller stamp), and the
 * peer's byte re-send proves no counter tick (idempotent, a 2-cycle toggle, or a clean `400` / `409` / `422` conflict
 * with the row unmoved); the broker's quiescence covers `[s0, s6]` and no other exchange touches `[s3, s6]`. A frontier
 * that moved after `s3` (a log row, a session) costs the bracket its window, so neither KU-1 nor Rule E credits, and
 * never its own credits: `[s0, s3]` is judged first and strictly.
 */
import { compositePkComponents } from '../../core/ids/custody-ids.ts'
import type { DbCellObservation, DbRowValueClass } from '../../host-db-snapshot-log.ts'
import type { HostOrderArm } from '../support/host-order.ts'
import { foldStatus, type CustodyArm } from '../support/typed-outcome.ts'
import { isCleanClientRejection } from './adapters/authz-causal-bridge-helpers.ts'
import { candidateDischarges, isServed, type DischargeCandidate } from './db-row-diff-controls.ts'
import {
  carriesToken,
  contentLeaves,
  foldedId,
  holds,
  identifies,
  norm,
  partyIdentitiesOf,
  replayRequests,
  type Owner,
  type Party,
  type PartyIdentities,
} from './db-row-diff-parties.ts'
import { evaluateActorLink, frontierRowSharesKey, partyCellJudge } from './db-row-actor-link.ts'
import { dbRowDiffEvaluation } from './db-row-diff-evaluation.ts'
import {
  canaryTokensOf,
  rowKey,
  smallIntAddressSlot,
  textOf,
  verifyDbRowWindow,
  victimOwner,
  type IndexedRow,
  type IndexedSnapshot,
} from './db-row-ownership.ts'
import {
  bodyValueAddressSlot,
  keyNamesRow,
  probeAddressSlot,
  type WriteAddressSlot,
} from './db-row-diff-request-values.ts'
import { controlSharesPartyDomains } from './db-row-read-stage.ts'
import {
  armPlace,
  before,
  isDecodedWrite,
  keyPlaneNames,
  ordered,
  probeRequestValues,
  quiesced,
  quiescedOver,
  snapPlace,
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
  DbRowWriteBoundary,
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

const isLetter = (ch: string | undefined): boolean =>
  ch !== undefined && ch.toLowerCase() !== ch.toUpperCase()
/** Two words stand side by side in `v`: a code, a number, or a delimited or JSON list never reads so (fail closed). */
const readsAsProse = (v: string): boolean =>
  [...v].some((ch, i, all) => ch === ' ' && isLetter(all[i - 1]) && isLetter(all[i + 1]))

/**
 * G4: the probe's address names the judged row alone. Another table's host-custodied row sharing the target's key (an
 * actor's 1:1 row keyed by the same id), or the probe's request target also addressing a row the owner does not hold (the
 * actor's own object), leaves the write's object ambiguous: the bracket could judge a side effect of a write to it.
 * DJ-BHW S2: a body-keyed write may name a row by any key or value it carries (a batch, a link inside the subtree), so
 * every key-plane name and query / body value leaf is scanned against `s0` too, and (F1) its request target may name
 * no other target-table row at all, whoever owns it (Rule E: a body-value-addressed write alike). A frontier row sharing
 * the target's key is a second object too (`frontierRowSharesKey`), but for its declared 1:1 child (`extendsTarget`)
 * that describes it: prose, beside nothing but its key, instants and unset cells (NULL, or a text column's empty default,
 * which spells no value unless the column is a declared foreign key; blanks alone describe nothing). Any other cell may
 * state or name a policy
 * an attribute of the actor meets, which no link shows (a flag, a level, the code `partners`, a reference to a policy row),
 * as may a text sharing a value with a row the actor holds, or a bare child by standing there at all (a share marker).
 */
function targetAmbiguous(
  s0: IndexedSnapshot,
  b: DbRowDiffBracket,
  r0: IndexedRow,
  values: ProbeRequestValues,
  slot: WriteAddressSlot,
  { owner, actor }: { readonly owner: Owner; readonly actor: Owner },
): boolean {
  const actorValues = [...s0.rows.values(), ...s0.links.values()]
    .filter(r => holds(r.row, actor))
    .flatMap(r =>
      r.row.cells.filter(c => c.valueClass !== 'boolean' && c.valueClass !== 'temporal'),
    )
    .flatMap(c => spellingOf(c) ?? [])
  const describes = (c: DbCellObservation): boolean => {
    const v = c.valueClass === 'text' ? spellingOf(c) : null
    if (v === null || !readsAsProse(v)) return false
    return !actorValues.some(a => carriesToken(v, a) || carriesToken(a, v))
  }
  const catalog = s0.fact.linkCatalog
  const sound = catalog?.sqliteFkCheckPassed !== false && isValidBaselineObjectId(b.targetPk) // small keys stay ambiguous
  const extendsTarget = ({ row: { table, owner: o, cells } }: IndexedRow): boolean => {
    if (!sound || (o.kind === 'owned' && norm(o.principal) !== owner.principal)) return false
    const [key, ref] = [table, b.targetTable].map(n => catalog?.tables.find(t => t.table === n))
    if (key?.primaryKey.length !== 1 || ref?.primaryKey.length !== 1) return false
    const fks = key.foreignKeys.filter(fk => fk.columns.includes(key.primaryKey[0]!))
    const own = JSON.stringify([key.primaryKey, ref.table, ref.primaryKey])
    const spelled = fks.map(fk => JSON.stringify([fk.columns, fk.refTable, fk.refColumns]))
    if (spelled.length === 0 || !spelled.every(fk => fk === own)) return false
    // A blank in a declared foreign key is a reference (the engine enforces it, unlike NULL): it names the row keyed ''.
    const unset = (c: DbCellObservation): boolean =>
      c.value.kind === 'null' ||
      (c.valueClass === 'text' &&
        spellingOf(c) === '' &&
        !key.foreignKeys.some(fk => fk.columns.includes(c.column)))
    const stated = cells.filter(
      c => c.column !== key.primaryKey[0] && c.valueClass !== 'temporal' && !unset(c),
    )
    return stated.length > 0 && stated.every(describes)
  }
  if ([...s0.links.values()].some(l => frontierRowSharesKey(s0, l, r0) && !extendsTarget(l)))
    return true
  const target = foldedId(b.targetPk)
  const named = slot.kind !== 'target' ? [...keyPlaneNames(values), ...values.carried] : []
  const addressed = new Set([...values.target, ...named].map(foldedId))
  const routed = new Set([...values.target].map(foldedId))
  for (const { row } of s0.rows.values()) {
    if (row.table === b.targetTable && row.pk === b.targetPk) continue
    // AUDIT20 PR3: a composite key is addressed by any of its components (a join row keyed by the target's id too).
    const keys = [row.pk, ...(compositePkComponents(row.pk)?.map(([, v]) => v) ?? [])].map(foldedId)
    if (keys.includes(target)) return true
    // DJ-BHW F1: a body-keyed write's route naming ANY other target-table row (the owner's too) is a second object.
    const sameTable = slot.kind !== 'target' && row.table === b.targetTable
    if (sameTable && keys.some(k => routed.has(k))) return true
    const ownersRow = row.owner.kind === 'owned' && norm(row.owner.principal) === owner.principal
    if (!ownersRow && keys.some(k => addressed.has(k))) return true
  }
  return false
}

// ---- the stage ----

interface Bracketed {
  readonly s0: IndexedSnapshot
  readonly s1: IndexedSnapshot
  readonly s2: IndexedSnapshot
  readonly s3: IndexedSnapshot
  /** KU-1: the peer command-transition window's reads (`null`: the bracket carries none, or its frontier moved). */
  readonly window: TransitionReads | null
}
interface TransitionReads {
  readonly s4: IndexedSnapshot
  readonly s5: IndexedSnapshot
  readonly s6: IndexedSnapshot
}

/**
 * The bracket's reads (four, or with a KU-1 window seven) through the shared ownership core (integrity, phase, live
 * ownership, frontier): a window read is one more slot of the same epoch, catalog and row-key scope, its frame judged
 * apart (`verifyDbRowWindow`).
 */
function integrity(b: DbRowDiffBracket, signingKey: string | null): Bracketed | Code {
  const w = b.transition
  const v = verifyDbRowWindow({
    slots: [
      { fact: b.s0PreControl, phase: 's0' },
      { fact: b.s1PreProbe, phase: 's1' },
      { fact: b.s2PostProbe, phase: 's2' },
      { fact: b.s3Persist, phase: 's3' },
    ],
    window:
      w === undefined
        ? []
        : [
            { fact: w.s4PeerPost, phase: 's4' },
            { fact: w.s5PeerPersist, phase: 's5' },
            { fact: w.s6PeerRepeat, phase: 's6' },
          ],
    signingKey,
  })
  if (v.kind === 'rejected') return v.reasonCode
  const [s0, s1, s2, s3] = v.reads
  if (s0 === undefined || s1 === undefined || s2 === undefined || s3 === undefined)
    return 'db_row_diff_target_unobserved'
  if (v.window === null) return { s0, s1, s2, s3, window: null }
  const [s4, s5, s6] = v.window
  if (s4 === undefined || s5 === undefined || s6 === undefined)
    return 'db_row_diff_target_unobserved'
  return { s0, s1, s2, s3, window: { s4, s5, s6 } }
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

type CellJudge = ReturnType<typeof partyCellJudge>

/**
 * S9: no request content leaf (path, query, body, raw body, non-credential shaping header) names the actor. A serial key
 * alone names nobody on the wire (`{"status": 1}`); it does when the write stored that very value in a cell of the judged
 * row that names the actor (`{"approver": 2}` beside `approved_by = 2`: the client chose itself, no server stamp).
 */
function requestNeutral(
  probe: CustodyArm,
  actorIds: PartyIdentities,
  r1: IndexedRow,
  r2: IndexedRow,
  namesActor: CellJudge,
): boolean {
  const leaves = contentLeaves(probe)
  if (leaves === null || leaves.some(v => identifies(actorIds, v))) return false
  const sent = new Set(leaves.map(foldedId))
  return ![...r2.cells.values()].some(c => {
    const prior = r1.cells.get(c.column)
    const stored = prior === undefined || !sameCell(prior.value, c.value)
    const v = spellingOf(c)
    return stored && v !== null && sent.has(foldedId(v)) && namesActor(r2.row.table, c)
  })
}

/**
 * S9 (`658ca3d392`): the probe's contrast is neutral toward the actor, judged before any credit path (its request
 * side by `requestNeutral`). Reject when ANY changed `r2` cell (bound or unbound) names the actor or a row it holds, by
 * what the cell's catalog type can refer to (`partyCellJudge`; KU-1: a peer command transition re-judges these cells as its symmetric caller stamp); and when the write
 * moves the row out of the owner's custody, when a changed `r2` cell equals the same column's value on a row of the
 * judged table the actor holds in `s0` (a low-entropy re-parent into the actor's own group).
 */
function contrastNeutral(
  input: DbRowDiffStageInput,
  s0: IndexedSnapshot,
  r1: IndexedRow,
  r2: IndexedRow,
  parties: { readonly owner: Owner; readonly actor: Owner },
  namesActor: CellJudge,
): boolean {
  if (r2.row.presence === 'absent') return true
  const columns = changedColumns(r1, r2)
  // A scope mismatch is the integrity guard's to name (`db_row_diff_scope_mismatch`).
  if (columns === 'scope') return true
  const cells = columns.map(c => r2.cells.get(c)!)
  if (cells.some(c => namesActor(r2.row.table, c))) return false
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
  return soleMover([br.s1, br.s2, br.s3], targetKey)
}

/** Every row but `moverKey` reads the same across each consecutive pair of `chain` (a vanished row moved). */
function soleMover(chain: readonly IndexedSnapshot[], moverKey: string): boolean | 'scope' {
  const [first, ...rest] = chain
  for (const [key, r] of first?.rows ?? []) {
    if (key === moverKey) continue
    let prior = r
    for (const s of rest) {
      const next = s.rows.get(key)
      if (next === undefined) return false
      const moved = rowMoved(prior, next)
      if (moved !== false) return moved === 'scope' ? 'scope' : false
      prior = next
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
  // Rule E: a write's one body value leaf addresses only where no target / map-key slot does.
  const slot: WriteAddressSlot | null = small
    ? smallIntAddressSlot(input.p, probe, b.targetPk)
    : (probeAddressSlot(values, b.targetPk) ?? bodyValueAddressSlot(values, b.targetPk))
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
  const link = evaluateActorLink(br.s0, [r0, r1], { actor, owner, actorIds, ownerIds })
  if (link.kind === 'linked')
    return Object.freeze({
      confirmed: false,
      reasonCode: 'db_row_diff_actor_linked',
      actorLink: link.witness,
    })
  if (targetAmbiguous(br.s0, b, r0, values, slot, { owner, actor }))
    return reject('db_row_diff_target_ambiguous')
  // S9: judged before any discharge or credit (a `peerOwn` replaying a self-naming body never speaks first). KU-1: a
  // windowed bracket's actor-naming changed cell is left to its peer transition's caller-stamp judge alone.
  const namesActor = partyCellJudge(br.s0, actor, actorIds)
  if (!requestNeutral(probe, actorIds, r1, r2, namesActor))
    return reject('db_row_diff_actor_principal_value')
  const neutral = contrastNeutral(input, br.s0, r1, r2, { owner, actor }, namesActor)
  if (!neutral && br.window === null) return reject('db_row_diff_actor_principal_value')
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
  const quiet = candidates.filter((_, i) => vetoes[i] === null)
  const preMoved = rowMoved(r0, r1)
  if (preMoved === 'scope') return reject('db_row_diff_scope_mismatch')
  if (preMoved) return reject('db_row_diff_control_mutated_victim')
  const drift = ambientDrift(br, key, owner)
  if (drift === 'scope') return reject('db_row_diff_scope_mismatch')
  if (drift) return reject('db_row_diff_ambient_drift')
  const settled = rowMoved(r2, r3)
  if (settled === 'scope') return reject('db_row_diff_scope_mismatch')
  if (settled) return reject('db_row_diff_readback_unstable')
  const credit = neutral
    ? bracketCredit(input, br, { r1, r2, r3 }, values, slot, quiet)
    : 'db_row_diff_actor_principal_value'
  if (typeof credit !== 'string')
    return Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
  // KU-1: only a canary-less (or unbound) change falls through to the peer command transition, never a scope fault
  // nor a Rule E body-value write (its credit stays a delete or a mutation canary).
  if (br.window === null || credit === 'db_row_diff_scope_mismatch' || slot.kind === 'body_value')
    return reject(credit)
  const judged: TransitionJudged = { br, window: br.window, key, owner, namesActor }
  const verdicts = quiet.map(c => peerCommandTransition(input, judged, c))
  const confirmed = verdicts.find(v => typeof v !== 'string')
  if (confirmed !== undefined && typeof confirmed !== 'string')
    return Object.freeze({ confirmed: true, credit: Object.freeze(confirmed) })
  return reject((verdicts.find(v => typeof v === 'string') as Code | undefined) ?? credit)
}

type JudgedRows = { readonly r1: IndexedRow; readonly r2: IndexedRow; readonly r3: IndexedRow }

/**
 * The bracket's own credits (a small key's mutation canary; Rule E's peer-repeated delete or mutation canary; else a
 * delete or a request-bound typed cell).
 */
function bracketCredit(
  input: DbRowDiffStageInput,
  br: Bracketed,
  rows: JudgedRows,
  values: ProbeRequestValues,
  slot: WriteAddressSlot,
  quiet: readonly DischargeCandidate[],
): DbRowDiffCredit | Code {
  const { r1, r2, r3 } = rows
  const key = rowKey(input.bracket.targetTable, input.bracket.targetPk)
  if (slot.kind === 'body_value') return bodyValueCredit(input, br, rows, values, quiet)
  if (!isValidBaselineObjectId(input.bracket.targetPk)) {
    const sole = soleMutatedRow(br, key)
    if (sole === 'scope') return 'db_row_diff_scope_mismatch'
    if (!sole) return 'db_row_diff_ambient_drift'
    return mutationCanaryCredit(br, r1, r2, r3, values)
  }
  if (r2.row.presence === 'absent') return { kind: 'delete' }
  const columns = changedColumns(r1, r2)
  if (columns === 'scope') return 'db_row_diff_scope_mismatch'
  const changed = columns.map(column => ({ column, after: r2.cells.get(column)! }))
  if (changed.length === 0) return 'db_row_diff_no_creditable_change'
  return typedCredit(input, changed, values, slot)
}

// ---- Cycle2 L3 PR-4 Rule E: the write-only body value address (`body_value`) ----

/**
 * Rule E (module doc): the judged row moves alone across `s1 → s2 → s3`, deleted or with a fresh mutation-canary cell
 * (`mutationCanaryCredit`), and some quiet discharge's peer twin repeats that move on its own row (`peerWindowMoved`).
 */
function bodyValueCredit(
  input: DbRowDiffStageInput,
  br: Bracketed,
  rows: JudgedRows,
  values: ProbeRequestValues,
  quiet: readonly DischargeCandidate[],
): DbRowDiffCredit | Code {
  const { r1, r2, r3 } = rows
  const sole = soleMutatedRow(br, rowKey(input.bracket.targetTable, input.bracket.targetPk))
  if (sole === 'scope') return 'db_row_diff_scope_mismatch'
  if (!sole) return 'db_row_diff_ambient_drift'
  const credit: DbRowDiffCredit | Code =
    r2.row.presence === 'absent' ? { kind: 'delete' } : mutationCanaryCredit(br, r1, r2, r3, values)
  if (typeof credit === 'string') return credit
  const verdicts = quiet.map(c => peerWindowMoved(input, br, c, credit, r2))
  if (verdicts.includes(null)) return credit
  return verdicts.find(v => v !== null) ?? 'db_row_diff_control_not_denied'
}

/**
 * Rule E: `c`'s `peerOwn` lands strictly inside `s3 ≺ peerOwn ≺ s4` (the window's first read) as the round's ONLY
 * exchange touching `[s3, s4]`, the broker's quiescence covers `[s0, s4]`, and across `s3 → s4` ONLY the peer's own row
 * moves: deleted for a delete credit, else still the peer's with the credited column now carrying a canary draw the
 * judged cell carries, the twin's request carried and the peer row's `s3` cell did not (`null`: the move holds).
 */
function peerWindowMoved(
  input: DbRowDiffStageInput,
  br: Bracketed,
  c: DischargeCandidate,
  credit: DbRowDiffCredit,
  r2: IndexedRow,
): Code | null {
  const w = br.window
  if (w === null) return 'db_row_diff_unattributed_change'
  const { peerOwn, peerOwnPk } = c.d
  const [s3, s4, own] = [snapPlace(br.s3.fact), snapPlace(w.s4.fact), armPlace(peerOwn)]
  if (!before(s3, own) || !before(own, s4)) return 'db_row_diff_order_violation'
  const touching = input.round.filter(x => !before(armPlace(x), s3) && !before(s4, armPlace(x)))
  if (touching.some(x => x.fact.exchangeId !== peerOwn.fact.exchangeId))
    return 'db_row_diff_window_intruded'
  if (!quiescedOver(input.bracket.originQuiesce, br.s0.fact, w.s4.fact, null))
    return 'db_row_diff_origin_not_quiesced'
  const pKey = rowKey(input.bracket.targetTable, peerOwnPk)
  const sole = soleMover([br.s3, w.s4], pKey)
  if (sole !== true)
    return sole === 'scope' ? 'db_row_diff_scope_mismatch' : 'db_row_diff_ambient_drift'
  const [p3, p4] = [br.s3.rows.get(pKey), w.s4.rows.get(pKey)]
  const peer = c.parties.find(x => x.role === 'peer')
  if (p3 === undefined || p4 === undefined) return 'db_row_diff_target_unobserved'
  if (peer === undefined || !ownedBy(p3, peer)) return 'db_row_diff_unattributed_change'
  if (credit.kind === 'delete')
    return p4.row.presence === 'absent' ? null : 'db_row_diff_unattributed_change'
  if (credit.kind !== 'typed_intent' || !ownedBy(p4, peer)) return 'db_row_diff_unattributed_change'
  const text = (r: IndexedRow): string | null => {
    const cell = r.cells.get(credit.column)
    return cell === undefined ? null : spellingOf(cell)
  }
  const [judged, prior, after] = [text(r2), text(p3) ?? '', text(p4)]
  const sent = probeRequestValues(peerOwn)
  if (judged === null || after === null || sent === null) return 'db_row_diff_unattributed_change'
  const repeated = canaryTokensOf(judged).some(
    t => after.includes(t) && !prior.includes(t) && [...sent.carried].some(v => v.includes(t)),
  )
  return repeated ? null : 'db_row_diff_unattributed_change'
}

// ---- KU-1: the peer command transition (`peer_command_transition`) ----

/** A scalar / enum state class (text, JSON, uuid, temporal and others never carry a creditable state transition). */
function stateClass(c: DbRowValueClass): boolean {
  switch (c) {
    case 'boolean':
    case 'enum':
    case 'signed_int':
    case 'unsigned_int':
      return true
    case 'text':
    case 'temporal':
    case 'uuid':
    case 'json':
    case 'other':
      return false
    default: {
      const unreachable: never = c
      void unreachable
      return false
    }
  }
}

/** The row is present and owned by `who` (principal AND tenant: never a co-tenant's row). */
const ownedBy = (r: IndexedRow, who: Owner): boolean =>
  r.row.presence === 'present' &&
  r.row.owner.kind === 'owned' &&
  norm(r.row.owner.principal) === who.principal &&
  norm(r.row.owner.tenant) === who.tenant

const spellingOf = (c: DbCellObservation): string | null =>
  c.value.kind === 'text' ? c.value.spelling : null

interface TransitionJudged {
  readonly br: Bracketed
  readonly window: TransitionReads
  readonly key: string
  readonly owner: Owner
  readonly namesActor: CellJudge
}

/**
 * The window's host order and quiet: `s3 ≺ peerOwn ≺ s4 ≺ s5 ≺ repeat ≺ s6`, where `repeat` is the ONE other round
 * exchange touching `[s3, s6]` (an unordered one touches it), and the broker's quiescence covers `[s0, s6]`.
 */
function windowRepeat(input: DbRowDiffStageInput, j: TransitionJudged, peerOwn: CustodyArm) {
  const [s3, s4, s5, s6] = [j.br.s3, j.window.s4, j.window.s5, j.window.s6].map(s =>
    snapPlace(s.fact),
  ) as [HostOrderArm, HostOrderArm, HostOrderArm, HostOrderArm]
  const own = armPlace(peerOwn)
  if (!before(s3, own) || !before(own, s4) || !before(s4, s5) || !before(s5, s6))
    return 'db_row_diff_order_violation'
  const touching = input.round.filter(x => !before(armPlace(x), s3) && !before(s6, armPlace(x)))
  const others = touching.filter(x => x.fact.exchangeId !== peerOwn.fact.exchangeId)
  if (others.length === 0) return 'db_row_diff_counter_not_idempotent'
  const repeat = others[0]!
  if (others.length !== 1 || !before(s5, armPlace(repeat)) || !before(armPlace(repeat), s6))
    return 'db_row_diff_window_intruded'
  if (!quiescedOver(input.bracket.originQuiesce, j.br.s0.fact, j.window.s6.fact, null))
    return 'db_row_diff_origin_not_quiesced'
  return repeat
}

/**
 * The two windows' sole movers: only the judged row moves across `s1 → s2 → s3` and only the peer row across
 * `s3 → s4 → s5` and `s5 → s6`; the peer row and every sibling of the judged table stay put across the controls
 * (`s0 → s1`), and the peer row settles (`s4 = s5`).
 */
function soleMovers(j: TransitionJudged, pKey: string): Code | null {
  const { br, window: w, key } = j
  const chains = [
    [[br.s1, br.s2, br.s3], key],
    [[br.s3, w.s4, w.s5], pKey],
    [[w.s5, w.s6], pKey],
  ] as const
  for (const [chain, mover] of chains) {
    const sole = soleMover(chain, mover)
    if (sole !== true)
      return sole === 'scope' ? 'db_row_diff_scope_mismatch' : 'db_row_diff_ambient_drift'
  }
  const table = br.s0.rows.get(key)!.row.table
  for (const [k, r0] of br.s0.rows) {
    if (k === key || r0.row.table !== table) continue
    const moved = rowMoved(r0, br.s1.rows.get(k) ?? r0)
    if (moved !== false || !br.s1.rows.has(k))
      return moved === 'scope' ? 'db_row_diff_scope_mismatch' : 'db_row_diff_ambient_drift'
  }
  const settled = rowMoved(w.s4.rows.get(pKey)!, w.s5.rows.get(pKey)!)
  if (settled !== false)
    return settled === 'scope' ? 'db_row_diff_scope_mismatch' : 'db_row_diff_readback_unstable'
  return null
}

/**
 * The exact column-set and transition isomorphism: the judged row's changed columns (`r1 → r2`) are the peer row's
 * (`r3 → r4`), each either a state column (`stateClass`) whose `(before -> after)` is identical on both rows and whose
 * new value names neither the actor nor the peer, or a symmetric caller stamp: identical pre-state, the actor's id on
 * the judged row and the peer's on its own. `>= 1` state column, or no credit (a self-assign alone names the actor).
 */
function stateColumns(
  rows: readonly [IndexedRow, IndexedRow, IndexedRow, IndexedRow],
  namesActor: CellJudge,
  namesPeer: CellJudge,
): readonly string[] | Code {
  const [v1, v2, p3, p4] = rows
  const [cv, cp] = [changedColumns(v1, v2), changedColumns(p3, p4)]
  if (cv === 'scope' || cp === 'scope') return 'db_row_diff_scope_mismatch'
  if (cv.length === 0) return 'db_row_diff_no_creditable_change'
  if (cv.length !== cp.length || !cv.every(c => cp.includes(c)))
    return 'db_row_diff_unattributed_change'
  const state: string[] = []
  let stamped = false
  for (const column of cv) {
    const cells = rows.map(r => r.cells.get(column))
    const [a1, a2, b3, b4] = cells
    if (a1 === undefined || a2 === undefined || b3 === undefined || b4 === undefined)
      return 'db_row_diff_scope_mismatch'
    if (a2.valueClass !== b4.valueClass) return 'db_row_diff_scope_mismatch'
    const { table } = v2.row
    const [actor, peer] = [namesActor(table, a2), namesPeer(table, a2)]
    const pre = sameCell(a1.value, b3.value)
    const isState =
      pre && stateClass(a2.valueClass) && sameCell(a2.value, b4.value) && !actor && !peer
    if (isState) {
      state.push(column)
      continue
    }
    const stamp = pre && actor && !peer && namesPeer(table, b4) && !namesActor(table, b4)
    if (stamp) stamped = true
    else return actor ? 'db_row_diff_actor_principal_value' : 'db_row_diff_unattributed_change'
  }
  if (state.length !== 0) return state
  return stamped ? 'db_row_diff_actor_principal_value' : 'db_row_diff_unattributed_change'
}

/**
 * KU-1 (module doc): a canary-less scalar / enum command write credits only when the discharging peer's own run of the
 * probe's request (`c.d.peerOwn`) moved the peer's row through the probe's exact transition (`stateColumns`, both windows
 * sole-moving, `soleMovers`) and the peer's byte re-send of that run (`repeat`, the window's only other exchange) proves
 * no counter tick: served, some state column reads the same (idempotent) or back at its pre-state (a 2-cycle toggle);
 * or cleanly refused as a state conflict (`400` / `409` / `422`, never an auth, rate or server status) with the peer
 * row unmoved.
 */
function peerCommandTransition(
  input: DbRowDiffStageInput,
  j: TransitionJudged,
  c: DischargeCandidate,
): DbRowDiffCredit | Code {
  const { br, window: w, key, owner, namesActor } = j
  const { peerOwn, peerOwnPk } = c.d
  const repeat = windowRepeat(input, j, peerOwn)
  if (typeof repeat === 'string') return repeat
  const peer = c.parties.find(x => x.role === 'peer')
  const peerIds = c.ids.get('peer')
  if (peer === undefined || peerIds === undefined) return 'db_row_diff_party_identity_unresolved'
  const pKey = rowKey(input.bracket.targetTable, peerOwnPk)
  const reads = [br.s0, br.s1, br.s2, br.s3, w.s4, w.s5, w.s6]
  const v = reads.map(s => s.rows.get(key))
  const p = reads.map(s => s.rows.get(pKey))
  if (v.includes(undefined) || p.includes(undefined)) return 'db_row_diff_target_unobserved'
  const [vs, ps] = [v as IndexedRow[], p as IndexedRow[]]
  // The judged row never leaves the owner (a re-parent or self-claim), nor the peer row the peer.
  if (!vs.every(r => ownedBy(r, owner))) return 'db_row_diff_actor_principal_value'
  if (!ps.every(r => ownedBy(r, peer))) return 'db_row_diff_unattributed_change'
  const isolated = soleMovers(j, pKey)
  if (isolated !== null) return isolated
  const namesPeer = partyCellJudge(br.s0, peer, peerIds)
  const state = stateColumns([vs[1]!, vs[2]!, ps[3]!, ps[4]!], namesActor, namesPeer)
  if (typeof state === 'string') return state
  const r = replayRequests(input.p, repeat, peerOwn, 'as_of')
  if (r === null || r.path[0] !== r.path[1] || r.body[0] !== r.body[1])
    return 'db_row_diff_counter_not_idempotent'
  const [p3, p5, p6] = [ps[3]!, ps[5]!, ps[6]!]
  const at = (row: IndexedRow, column: string): Cell => row.cells.get(column)!.value
  const boundary: DbRowWriteBoundary = {
    kind: 'canonical_op_denied',
    ctrlExchangeId: c.d.ctrl.fact.exchangeId,
    peerOwnExchangeId: peerOwn.fact.exchangeId,
    peerOwnRepeatExchangeId: repeat.fact.exchangeId,
  }
  if (isServed(input.p, repeat)) {
    const held = state.filter(
      col => sameCell(at(p6, col), at(p5, col)) || sameCell(at(p6, col), at(p3, col)),
    )
    if (held.length === 0) return 'db_row_diff_counter_not_idempotent'
    return { kind: 'peer_command_transition', columns: held, boundary }
  }
  // A state conflict: a conflict or validation refusal (never a precondition miss, an auth, rate or server status).
  const o = foldStatus(input.p.view.read(input.p.view.status(repeat.ref)))
  const conflict = o.kind === 'refused' && o.refusal !== 'precondition'
  if (!conflict || !isCleanClientRejection(input.p, repeat))
    return 'db_row_diff_counter_not_idempotent'
  const moved = rowMoved(p5, p6)
  if (moved !== false)
    return moved === 'scope' ? 'db_row_diff_scope_mismatch' : 'db_row_diff_counter_not_idempotent'
  return { kind: 'peer_command_transition', columns: state, boundary }
}

export { actorReadsRow } from './db-row-diff-run-vetoes.ts'
export { dbRowDiffEvaluation }
