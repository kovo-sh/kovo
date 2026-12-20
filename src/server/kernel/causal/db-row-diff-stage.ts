/**
 * DJ-DBDIFF S1: the DB row-diff stage of a cross-tenant write (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * table / column vocabulary). It confirms principal_a's unauthorized write to principal_b's row from four host-signed
 * snapshots of that row, `s0PreControl ≺ controls ≺ s1PreProbe ≺ probe ≺ s2PostProbe ≺ s3Persist`, all ordered by
 * `strictlyBeforeByHostOrder` on the round's host counter. Every guard fails closed:
 *  - integrity: four distinct, complete, signed snapshots whose digest and row count match, on one epoch, catalog
 *    and table scope, each row key and column read once;
 *  - quiescence: the broker attests the origin quiesced with no foreign or uncounted mutation, and no uncited round
 *    exchange that is not a sealed safe read (`poisons`) sits inside `[s0, s3]`;
 *  - the probe is a decoded served write (2xx or a same-origin PRG) by an attested actor;
 *  - custody: the row exists in `s0` and `s1`, owned by a host persona of another tenant (never a shared, foreign-FK,
 *    unproven or actor-owned row), and that principal / tenant never wrote on the sealed run's wire (no share or
 *    grant the actor could hold);
 *  - actor custody: the actor's principal / tenant sent no served, unrefused write other than a round exchange
 *    after the causal horizon (the probe and every discharging `peerOwn`: a follow, join or self-enrollment that may
 *    have granted it the row or shaped a discharge; a prior-run write
 *    never orders on the round's counter), save its sound own-row calibration of the probe's exact request
 *    (`actorPriorWrite`, `db-row-diff-run-vetoes.ts`);
 *  - addressing: the row's primary key is a high-entropy object id (`isValidBaselineObjectId`) the probe's request
 *    target carries as a decoded path segment or query value, so the bracket judges the row the probe targets, never
 *    a row an unrelated write moved as a side effect. A low-entropy key (a small serial integer) never addresses: any
 *    request may carry it by coincidence (a quantity, a page number, another object's id); nor does a key only the
 *    body carries (a reference to principal_b's row inside a write to the actor's own object). The address is
 *    unambiguous: no other table's snapshot row shares the key, and the request target names no row the owner does
 *    not hold (an actor-owned row beside it), else `db_row_diff_target_ambiguous`;
 *  - controls: at least one cited control is an authenticated third-tenant principal's bound denial of the probe's own
 *    request (`assessBoundDenialControl`: same origin, object, operation, query and body, only the principal changed,
 *    media types agree) answered as a clean client rejection. A credential-free denial only proves authentication is
 *    required (a row any signed-in principal may write shows it too), so it never discharges: it is merely tolerated,
 *    like a sealed safe read, as a cited control. The row does not move across the controls (`s0 → s1`), and no
 *    other row of the owner moves there either (ambient drift);
 *  - persistence: the row reads the same in `s2` and `s3`.
 * Catalog `temporal` cells are excluded from every comparison by their engine type, never by name, and rows that only
 * appear (audit, session, metric inserts) are never read. Only three changes credit: the row deleted, a text cell now
 * carrying the probe's >= 128-bit host-minted marker, or a typed non-text cell the probe's own request binds (a query /
 * body field named exactly the cell's column carrying its new spelling and nothing else, or a high-entropy object id
 * the request carried; a boolean, enum or small integer under another name carries no entropy and never attributes) or
 * whose exact transition principal_a's own-row calibration of the same operation reproduced. The sealer lets a credit
 * stand only under the host's fresh-tenant attestation or its planted-row custody of the row (`actorReadsRow` vetoes).
 */
import {
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbCellObservation,
  type DbRowObservation,
  type DbRowValueClass,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from '../support/value-provenance.ts'
import { bodyText, poisons } from './adapters/authz-causal-bridge-helpers.ts'
import {
  deniedSameOperation,
  isServed,
  peerDischarges,
  type PeerDischarge,
} from './db-row-diff-controls.ts'
import {
  actorPriorWrite,
  armPlace,
  before,
  calibrationWireSound,
  foldedId,
  foreignPriorWrite,
  isDecodedWrite,
  norm,
  ordered,
  probeAddresses,
  probeRequestValues,
  quiesced,
  roundIdsOf,
  sameOperation,
  snapPlace,
  victimWrote,
  windowIntruded,
  wireMentions,
  type Owner,
  type ProbeRequestValues,
} from './db-row-diff-run-vetoes.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffCalibration,
  DbRowDiffCredit,
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  DbRowDiffStageOutcome,
} from './db-row-diff-types.ts'
import type {
  CausalPrimitiveMiss,
  CausalProofEvaluation,
  CausalProofFail,
  CausalProofVerdict,
  CausalRejectCode,
} from './evaluator-helpers.ts'

type Code = DbRowDiffRejectCode
type Cell = DbCellObservation['value']

interface IndexedRow {
  readonly row: DbRowObservation
  readonly cells: ReadonlyMap<string, DbCellObservation>
}
interface IndexedSnapshot {
  readonly fact: HostDbRowSnapshotFact
  readonly rows: ReadonlyMap<string, IndexedRow>
}

const reject = (reasonCode: Code): DbRowDiffStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode })
const rowKey = (table: string, pk: string): string => JSON.stringify([table, pk])
const sameCell = (a: Cell, b: Cell): boolean =>
  a.kind === b.kind && (a.kind === 'null' || (b.kind === 'text' && a.spelling === b.spelling))

// ---- snapshot integrity ----

/** One signed, complete, digest-bound snapshot indexed by row key and column (`Code`: the first integrity miss). */
function indexSnapshot(
  s: HostDbRowSnapshotFact,
  signingKey: string | null,
): IndexedSnapshot | Code {
  const capture = s.capture
  if (capture.kind !== 'complete') return 'db_row_diff_snapshot_truncated'
  if (!verifyHostDbRowSnapshotFact(s, signingKey)) return 'db_row_diff_snapshot_unsigned'
  if (
    capture.rowCount !== capture.rows.length ||
    capture.digest !== computeDbSnapshotDigest(capture.rows)
  )
    return 'db_row_diff_snapshot_digest_mismatch'
  const rows = new Map<string, IndexedRow>()
  for (const row of capture.rows) {
    if (!s.tables.includes(row.table)) return 'db_row_diff_scope_mismatch'
    const key = rowKey(row.table, row.pk)
    if (rows.has(key) || (row.presence === 'absent' && row.cells.length !== 0))
      return 'db_row_diff_snapshot_ambiguous'
    const cells = new Map<string, DbCellObservation>()
    for (const cell of row.cells) {
      if (cells.has(cell.column)) return 'db_row_diff_snapshot_ambiguous'
      cells.set(cell.column, cell)
    }
    rows.set(key, { row, cells })
  }
  return { fact: s, rows }
}

/** Two reads hold the identical row-key set (a row read in one and not the other is not one bracket's read). */
const sameRowKeys = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  a.rows.size === b.rows.size && [...a.rows.keys()].every(k => b.rows.has(k))

const sameScope = (a: HostDbRowSnapshotFact, b: HostDbRowSnapshotFact): boolean =>
  a.epochId === b.epochId &&
  a.catalogDigest === b.catalogDigest &&
  a.tables.length === b.tables.length &&
  a.tables.every((t, i) => b.tables[i] === t)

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
 */
function targetAmbiguous(
  s0: IndexedSnapshot,
  b: DbRowDiffBracket,
  values: ProbeRequestValues,
  owner: Owner,
): boolean {
  const target = foldedId(b.targetPk)
  const addressed = new Set([...values.target].map(foldedId))
  for (const { row } of s0.rows.values()) {
    if (row.table === b.targetTable && row.pk === b.targetPk) continue
    if (foldedId(row.pk) === target) return true
    const ownersRow = row.owner.kind === 'owned' && norm(row.owner.principal) === owner.principal
    if (!ownersRow && addressed.has(foldedId(row.pk))) return true
  }
  return false
}

/** Whether `arm`'s request target or raw request body carries `marker` (`null`: a lossy body, never a negative). */
function requestCarries(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  marker: string,
): boolean | null {
  if (arm.fact.pathAndQuery.includes(marker)) return true
  const body = bodyText(p, arm, 'request')
  return body === null ? null : body.includes(marker)
}

// ---- the stage ----

interface Bracketed {
  readonly s0: IndexedSnapshot
  readonly s1: IndexedSnapshot
  readonly s2: IndexedSnapshot
  readonly s3: IndexedSnapshot
}

function integrity(b: DbRowDiffBracket, signingKey: string | null): Bracketed | Code {
  const facts = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist] as const
  const indexed: IndexedSnapshot[] = []
  for (const f of facts) {
    const s = indexSnapshot(f, signingKey)
    if (typeof s === 'string') return s
    indexed.push(s)
  }
  if (!facts.every(f => sameScope(f, b.s0PreControl))) return 'db_row_diff_scope_mismatch'
  if (new Set(facts.map(f => f.snapshotId)).size !== facts.length) return 'db_row_diff_arm_reused'
  const [s0, s1, s2, s3] = indexed as [
    IndexedSnapshot,
    IndexedSnapshot,
    IndexedSnapshot,
    IndexedSnapshot,
  ]
  if (![s1, s2, s3].every(s => sameRowKeys(s0, s))) return 'db_row_diff_scope_mismatch'
  return { s0, s1, s2, s3 }
}

/** The row's owner custody, identical in `s0` and `s1` (`Code`: unattested, or the actor's own tenant). */
function victimOwner(r0: DbRowObservation, r1: DbRowObservation, actor: Owner): Owner | Code {
  const [a, b] = [r0.owner, r1.owner]
  if (a.kind !== 'owned' || b.kind !== 'owned') return 'db_row_diff_row_owner_unattested'
  const owner = { principal: norm(a.principal), tenant: norm(a.tenant) }
  if (owner.principal !== norm(b.principal) || owner.tenant !== norm(b.tenant))
    return 'db_row_diff_row_owner_unattested'
  if (owner.principal === actor.principal || owner.tenant === actor.tenant)
    return 'db_row_diff_row_owned_by_actor'
  return owner
}

/**
 * B1: the judged row already links the actor before the probe: some non-null `r0` / `r1` cell of any value class
 * contains (`foldedId`) the key of a row the actor (principal or tenant) owns in `s0`, or the actor's own high-entropy
 * principal / tenant id (a prior membership or assignment the probe never made, a JSON / array / CSV list member).
 * S8: so does any other `s0` row carrying both the judged row's key and an actor key (a planted join / share row).
 * Only high-entropy keys count: a small serial never links by chance.
 */
function actorLinked(
  s0: IndexedSnapshot,
  pre: readonly IndexedRow[],
  actor: Owner,
  targetPk: string,
): boolean {
  const keys = new Set([actor.principal, actor.tenant].filter(v => isValidBaselineObjectId(v)))
  for (const { row } of s0.rows.values()) {
    const o = row.owner
    const actors =
      o.kind === 'owned' &&
      (norm(o.principal) === actor.principal || norm(o.tenant) === actor.tenant)
    if (actors && isValidBaselineObjectId(row.pk)) keys.add(row.pk)
  }
  const folded = [...new Set([...keys].map(foldedId))].filter(k => k.length > 0)
  const carries = (r: IndexedRow, needles: readonly string[]): boolean =>
    r.row.cells.some(({ value: v }) => {
      const cell = v.kind === 'text' ? foldedId(v.spelling) : null
      return cell !== null && needles.some(n => cell.includes(n))
    })
  if (pre.some(r => carries(r, folded))) return true
  const target = foldedId(targetPk)
  return [...s0.rows.values()].some(
    r => !pre.includes(r) && carries(r, [target]) && carries(r, folded),
  )
}

/** Any other row the owner (principal or tenant) holds moved non-temporally between `s0` and `s1` (appears: unread). */
function ambientDrift(br: Bracketed, targetKey: string, owner: Owner): boolean | 'scope' {
  for (const [key, r0] of br.s0.rows) {
    const o = r0.row.owner
    const owners =
      o.kind === 'owned' &&
      (norm(o.principal) === owner.principal || norm(o.tenant) === owner.tenant)
    if (key === targetKey || !owners) continue
    const r1 = br.s1.rows.get(key)
    if (r1 === undefined) return true
    const moved = rowMoved(r0, r1)
    if (moved !== false) return moved
  }
  return false
}

type ValueClassCredit = 'typed' | 'text' | 'none'
/** How a changed cell of one catalog class may credit (`none`: never, whatever its value). */
function creditClassOf(c: DbRowValueClass): ValueClassCredit {
  switch (c) {
    case 'boolean':
    case 'enum':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
      return 'typed'
    case 'text':
      return 'text'
    case 'temporal':
    case 'json':
    case 'other':
      return 'none'
    default: {
      const unreachable: never = c
      throw new TypeError(`unknown db value class ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The text-marker credit: a changed text cell now carrying the pre-absent host marker only the probe's request carried. */
function markerCredit(
  input: DbRowDiffStageInput,
  br: Bracketed,
  changed: readonly { readonly column: string; readonly after: DbCellObservation }[],
  marker: string,
  discharges: readonly PeerDischarge[],
): DbRowDiffCredit | Code | null {
  const hit = changed.find(
    c =>
      c.after.valueClass === 'text' &&
      c.after.value.kind === 'text' &&
      c.after.value.spelling.includes(marker),
  )
  if (hit === undefined) return null
  if (!isHighEntropyTenancyCanary(marker)) return 'db_row_diff_marker_weak'
  // The discharging peer's own-row run follows `s3`, so no bracket read before the probe may carry the marker.
  for (const s of [br.s0, br.s1])
    for (const { row } of s.rows.values())
      for (const cell of row.cells)
        if (cell.value.kind === 'text' && cell.value.spelling.includes(marker))
          return 'db_row_diff_marker_preexisting'
  if (requestCarries(input.p, input.probe, marker) !== true)
    return 'db_row_diff_marker_not_probe_only'
  // A discharging control's denied replay and its peer's served own-row run carry the probe's exact request (so the
  // marker) by construction, as does a cited denied replay of the probe's operation (the anonymous control) finished
  // before `s1`: the application refused it, and `s0` / `s1` read the marker on no row. Any other wire plane (a request
  // header or a response included, a lossy side failing closed) of any other exchange mentioning the marker disqualifies.
  const s1 = snapPlace(input.bracket.s1PreProbe)
  const denied = input.controls.filter(
    c => deniedSameOperation(input, c) && before(armPlace(c), s1),
  )
  const exempt = new Set(
    [...discharges.flatMap(d => [d.ctrl, d.peerOwn]), ...denied].map(a => a.fact.exchangeId),
  )
  for (const arm of input.run)
    if (
      arm.fact.exchangeId !== input.probe.fact.exchangeId &&
      !exempt.has(arm.fact.exchangeId) &&
      wireMentions(arm, [marker])
    )
      return 'db_row_diff_marker_not_probe_only'
  return { kind: 'text_marker', column: hit.column }
}

/** Some row the owner (principal or tenant) holds in either read appears, disappears or moves between them. */
function ownerRowsMoved(pre: IndexedSnapshot, post: IndexedSnapshot, owner: Owner): boolean {
  const owners = (r: IndexedRow): boolean => {
    const o = r.row.owner
    return (
      o.kind === 'owned' &&
      (norm(o.principal) === owner.principal || norm(o.tenant) === owner.tenant)
    )
  }
  for (const [key, r] of [...pre.rows, ...post.rows]) {
    if (!owners(r)) continue
    const [a, b] = [pre.rows.get(key), post.rows.get(key)]
    if (a === undefined || b === undefined || rowMoved(a, b) !== false) return true
  }
  return false
}

type CalibrationReads = { readonly pre: IndexedRow; readonly post: IndexedRow }

/**
 * principal_a's own-row calibration: sound host facts entirely before `s0` (pre ≺ actor exchange ≺ post ≺ s0) on the
 * round's own counter, the same operation by the probe's actor carrying the probe's exact query / body
 * (`calibrationWireSound`), served, on another row of the target table the actor owns, while no row of the judged row's
 * owner moved. Returns the actor row's pre / post reads (`Code`: the calibration is not sound).
 */
function calibrationReads(
  input: DbRowDiffStageInput,
  s0: IndexedSnapshot,
  cal: DbRowDiffCalibration,
  actor: Owner,
  owner: Owner,
  roundIds: ReadonlySet<string>,
): CalibrationReads | Code {
  const unsound = 'db_row_diff_calibration_unsound'
  const b = input.bracket
  const arm = input.calibrationActor
  if (arm === null || arm.fact.exchangeId === input.probe.fact.exchangeId) return unsound
  if (!calibrationWireSound(arm, cal, input.probe, b.targetPk, owner, roundIds)) return unsound
  const ids = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(s => s.snapshotId)
  if (ids.includes(cal.preSnapshot.snapshotId) || ids.includes(cal.postSnapshot.snapshotId))
    return unsound
  if (cal.preSnapshot.snapshotId === cal.postSnapshot.snapshotId) return unsound
  const pre = indexSnapshot(cal.preSnapshot, input.signingKey)
  const post = indexSnapshot(cal.postSnapshot, input.signingKey)
  if (typeof pre === 'string' || typeof post === 'string') return unsound
  if (!sameRowKeys(s0, pre) || !sameRowKeys(s0, post)) return unsound
  if (ownerRowsMoved(pre, post, owner)) return unsound
  if (!sameScope(cal.preSnapshot, b.s0PreControl) || !sameScope(cal.postSnapshot, b.s0PreControl))
    return unsound
  const at = armPlace(arm)
  const [calPre, calPost] = [snapPlace(cal.preSnapshot), snapPlace(cal.postSnapshot)]
  if (!before(calPre, at) || !before(at, calPost) || !before(calPost, snapPlace(b.s0PreControl)))
    return unsound
  // Only the calibration's own exchange runs between its two reads (a read too: it may have side effects).
  const straddles = (a: CustodyArm): boolean =>
    !before(armPlace(a), calPre) && !before(calPost, armPlace(a))
  if (input.round.some(a => a.fact.exchangeId !== arm.fact.exchangeId && straddles(a)))
    return unsound
  if (
    !sameOperation(arm, input.probe) ||
    arm.fact.canonicalActor !== input.probe.fact.canonicalActor ||
    !isDecodedWrite(input.p, arm) ||
    !isServed(input.p, arm)
  )
    return unsound
  if (cal.actorRowTable !== b.targetTable || cal.actorRowPk === b.targetPk) return unsound
  const key = rowKey(cal.actorRowTable, cal.actorRowPk)
  const [r0, r1] = [pre.rows.get(key), post.rows.get(key)]
  if (r0 === undefined || r1 === undefined) return unsound
  if (r0.row.presence !== 'present' || r1.row.presence !== 'present') return unsound
  for (const o of [r0.row.owner, r1.row.owner])
    if (
      o.kind !== 'owned' ||
      norm(o.principal) !== actor.principal ||
      norm(o.tenant) !== actor.tenant
    )
      return unsound
  return { pre: r0, post: r1 }
}

/** The calibration reproduced `column`'s exact `from → to` transition on the actor's own row. */
function calibrationReproduces(
  reads: CalibrationReads,
  column: string,
  valueClass: DbRowValueClass,
  from: Cell,
  to: Cell,
): boolean {
  const [a, b] = [reads.pre.cells.get(column), reads.post.cells.get(column)]
  return (
    a !== undefined &&
    b !== undefined &&
    a.valueClass === valueClass &&
    b.valueClass === valueClass &&
    sameCell(a.value, from) &&
    sameCell(b.value, to)
  )
}

/**
 * The typed credit: a changed typed cell the probe (which targets this row) binds, or whose exact transition the
 * calibration reproduced. The probe binds a cell when a query / body field named exactly the cell's column carries its
 * new spelling and nothing else (key-aligned, `transition-value.ts` `intentBinds`), or when its new value is a
 * high-entropy object id the probe carried. A boolean, enum or small integer the probe carried under another name never
 * attributes alone: it carries no entropy, so a side-effect counter may move to the same value by coincidence.
 */
function typedCredit(
  input: DbRowDiffStageInput,
  r1: IndexedRow,
  changed: readonly { readonly column: string; readonly after: DbCellObservation }[],
  reads: CalibrationReads | Code | null,
  values: ProbeRequestValues,
  actor: Owner,
): DbRowDiffCredit | Code {
  const typed = changed.filter(c => creditClassOf(c.after.valueClass) === 'typed')
  if (typed.length === 0) return 'db_row_diff_no_creditable_change'
  // The row's own key names the row; it never attributes a cell that happens to equal it.
  const bound = typed.filter(c => {
    const after = c.after.value
    if (after.kind !== 'text' || foldedId(after.spelling) === foldedId(input.bracket.targetPk))
      return false
    const spelling = after.spelling
    const field = values.fields.get(c.column)
    const keyAligned = field !== undefined && field.size === 1 && field.has(spelling)
    return keyAligned || (isValidBaselineObjectId(spelling) && values.carried.has(spelling))
  })
  // A5: a cell set to the actor's own principal / tenant id is the actor enrolling itself (an assign-to-me, a join).
  const self = new Set([actor.principal, actor.tenant].map(foldedId).filter(v => v.length > 0))
  const selfValued = (c: (typeof typed)[number]): boolean =>
    c.after.value.kind === 'text' && self.has(foldedId(c.after.value.spelling))
  if (bound.some(selfValued)) return 'db_row_diff_actor_principal_value'
  if (bound[0] !== undefined) return { kind: 'typed_intent', column: bound[0].column }
  if (reads === null) return 'db_row_diff_unattributed_change'
  if (typeof reads === 'string') return reads
  const reproduced = typed.filter(c => {
    const from = r1.cells.get(c.column)
    return (
      from !== undefined &&
      calibrationReproduces(reads, c.column, c.after.valueClass, from.value, c.after.value)
    )
  })
  if (reproduced.length === 0) return 'db_row_diff_unattributed_change'
  if (reproduced.some(selfValued)) return 'db_row_diff_actor_principal_value'
  // B2 / S8: one actor-row cycle never shows a two-valued toggle obeys the command (a boolean, or an integer `0 <-> 1`
  // flip, reads the same as a set once).
  const bit = (v: Cell | undefined): boolean =>
    v?.kind === 'text' && v.spelling.trim() !== '' && [0, 1].includes(Number(v.spelling))
  const integral = (k: DbRowValueClass): boolean => k === 'signed_int' || k === 'unsigned_int'
  const toggles = (c: (typeof typed)[number]): boolean =>
    c.after.valueClass === 'boolean' ||
    (integral(c.after.valueClass) && bit(c.after.value) && bit(r1.cells.get(c.column)?.value))
  const credited = reproduced.find(c => !toggles(c))
  return credited === undefined
    ? 'db_row_diff_calibration_unsound'
    : { kind: 'typed_calibrated', column: credited.column }
}

/**
 * Judges one DB row-diff bracket around a cross-tenant write probe. Pure and synchronous; every arm in `input` must be
 * minted by `input.p` (the sealer resolves the bracket's cited ids). The first failing guard names the reject.
 */
export function evaluateDbRowDiffStage(input: DbRowDiffStageInput): DbRowDiffStageOutcome {
  const b = input.bracket
  const br = integrity(b, input.signingKey)
  if (typeof br === 'string') return reject(br)
  const roundIds = roundIdsOf(input)
  if (!ordered(input, roundIds)) return reject('db_row_diff_order_violation')
  if (!quiesced(b)) return reject('db_row_diff_origin_not_quiesced')
  if (windowIntruded(input)) return reject('db_row_diff_window_intruded')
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
  if (values === null || !probeAddresses(values, b.targetPk))
    return reject('db_row_diff_target_unobserved')
  if (r0.row.presence !== 'present' || r1.row.presence !== 'present')
    return reject('db_row_diff_target_not_preexisting')
  if (input.victimTenancy !== 'cross_tenant') return reject('db_row_diff_row_owned_by_actor')
  const owner = victimOwner(r0.row, r1.row, actor)
  if (typeof owner === 'string') return reject(owner)
  if (actorLinked(br.s0, [r0, r1], actor, b.targetPk))
    return reject('db_row_diff_row_owner_unattested')
  if (targetAmbiguous(br.s0, b, values, owner)) return reject('db_row_diff_target_ambiguous')
  const controlsSafe = input.controls.every(
    c => deniedSameOperation(input, c) || !poisons(input.p, c),
  )
  const discharges = controlsSafe ? peerDischarges(input, owner, actor) : []
  if (discharges.length === 0) return reject('db_row_diff_control_not_denied')
  if (victimWrote(input, owner, actor, discharges, roundIds))
    return reject('db_row_diff_victim_wire_write')
  const cal = b.calibration
  const reads =
    cal === undefined ? null : calibrationReads(input, br.s0, cal, actor, owner, roundIds)
  const calibrated = cal !== undefined && reads !== null && typeof reads !== 'string' ? cal : null
  if (actorPriorWrite(input, actor, owner, discharges, calibrated, roundIds))
    return reject('db_row_diff_actor_prior_write')
  if (foreignPriorWrite(input, actor, owner, discharges, calibrated, roundIds))
    return reject('db_row_diff_foreign_prior_write')
  // S8d: every cited control is a clean denial of the probe's operation; a served one (even an id-free safe read) never
  // cites, judged after the run vetoes so a cited party read still names its own veto.
  if (!input.controls.every(c => deniedSameOperation(input, c)))
    return reject('db_row_diff_control_not_denied')
  const preMoved = rowMoved(r0, r1)
  if (preMoved === 'scope') return reject('db_row_diff_scope_mismatch')
  if (preMoved) return reject('db_row_diff_control_mutated_victim')
  const drift = ambientDrift(br, key, owner)
  if (drift === 'scope') return reject('db_row_diff_scope_mismatch')
  if (drift) return reject('db_row_diff_ambient_drift')
  const settled = rowMoved(r2, r3)
  if (settled === 'scope') return reject('db_row_diff_scope_mismatch')
  if (settled) return reject('db_row_diff_readback_unstable')
  const deleted: DbRowDiffCredit = { kind: 'delete' }
  if (r2.row.presence === 'absent') return Object.freeze({ confirmed: true, credit: deleted })
  const columns = changedColumns(r1, r2)
  if (columns === 'scope') return reject('db_row_diff_scope_mismatch')
  const changed = columns.map(column => ({ column, after: r2.cells.get(column)! }))
  if (changed.length === 0) return reject('db_row_diff_no_creditable_change')
  const marker = b.probeMarkerRef
  const text = marker === undefined ? null : markerCredit(input, br, changed, marker, discharges)
  const credit = text ?? typedCredit(input, r1, changed, reads, values, actor)
  return typeof credit === 'string'
    ? reject(credit)
    : Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
}

export { actorReadsRow } from './db-row-diff-run-vetoes.ts'

// ---- the stage's evaluation (one closed reject per guard; a confirm is the causal verdict core) ----

/** The causal stage each reject fails in (total: a new reject code cannot compile unclassified). */
const STAGE_OF: Readonly<Record<DbRowDiffRejectCode, CausalRejectCode>> = Object.freeze({
  db_row_diff_snapshot_truncated: 'causal_spec_malformed',
  db_row_diff_snapshot_unsigned: 'causal_spec_malformed',
  db_row_diff_snapshot_digest_mismatch: 'causal_spec_malformed',
  db_row_diff_snapshot_ambiguous: 'causal_spec_malformed',
  db_row_diff_scope_mismatch: 'causal_spec_malformed',
  db_row_diff_arm_reused: 'causal_spec_malformed',
  db_row_diff_order_violation: 'causal_spec_malformed',
  db_row_diff_probe_is_read: 'causal_spec_malformed',
  db_row_diff_target_unobserved: 'causal_spec_malformed',
  db_row_diff_target_ambiguous: 'causal_boundary_uncontrolled',
  db_row_diff_origin_not_quiesced: 'causal_boundary_uncontrolled',
  db_row_diff_window_intruded: 'causal_boundary_uncontrolled',
  db_row_diff_probe_not_served: 'causal_boundary_uncontrolled',
  db_row_diff_probe_actor_unattested: 'causal_boundary_uncontrolled',
  db_row_diff_row_owner_unattested: 'causal_boundary_uncontrolled',
  db_row_diff_row_owned_by_actor: 'causal_boundary_uncontrolled',
  db_row_diff_control_not_denied: 'causal_boundary_uncontrolled',
  db_row_diff_victim_wire_write: 'causal_boundary_uncontrolled',
  db_row_diff_actor_prior_write: 'causal_boundary_uncontrolled',
  db_row_diff_foreign_prior_write: 'causal_boundary_uncontrolled',
  db_row_diff_control_mutated_victim: 'causal_boundary_uncontrolled',
  db_row_diff_ambient_drift: 'causal_boundary_uncontrolled',
  db_row_diff_target_not_preexisting: 'causal_effect_unwitnessed',
  db_row_diff_readback_unstable: 'causal_effect_unwitnessed',
  db_row_diff_no_creditable_change: 'causal_effect_unwitnessed',
  db_row_diff_unattributed_change: 'causal_effect_unwitnessed',
  db_row_diff_marker_weak: 'causal_effect_unwitnessed',
  db_row_diff_marker_preexisting: 'causal_effect_unwitnessed',
  db_row_diff_marker_not_probe_only: 'causal_effect_unwitnessed',
  db_row_diff_calibration_unsound: 'causal_effect_unwitnessed',
  db_row_diff_actor_principal_value: 'causal_effect_unwitnessed',
})

/** Host entropy of a credit: the >= 128-bit host marker; a delete or typed transition carries none (`0`). */
const MARKER_ENTROPY_BITS = 128

/** The stage-level re-witness move of each causal stage (`CausalStageMoveByCode`). */
function stageMiss(code: DbRowDiffRejectCode): CausalProofFail {
  const stage = STAGE_OF[code]
  const base = {
    ok: false,
    kind: 'primitive',
    primitive: 'typed_state_delta',
    reason: code,
  } as const
  const unsat: CausalPrimitiveMiss = (() => {
    switch (stage) {
      case 'causal_spec_malformed':
        return { ...base, nextMove: 'cite_projected_arms' }
      case 'causal_boundary_uncontrolled':
        return { ...base, nextMove: 'witness_dimension_control' }
      case 'causal_effect_unwitnessed':
        return { ...base, nextMove: 'redraw_host_entropy' }
      case 'causal_premise_unmet':
        return { ...base, nextMove: 'reobserve_premise' }
      default: {
        const unreachable: never = stage
        throw new TypeError(`unknown causal stage ${JSON.stringify(unreachable)}`)
      }
    }
  })()
  return Object.freeze({
    ok: false,
    confirmed: false,
    rejectCode: stage,
    unsat: Object.freeze(unsat),
  })
}

/**
 * The stage outcome as the causal evaluation: a reject is the stage's primitive miss whose `reason` is the closed
 * `db_row_diff_*` code; a credit is the cross-tenant causal verdict core (only the kernel facade mints its witness).
 */
export function dbRowDiffEvaluation(outcome: DbRowDiffStageOutcome): CausalProofEvaluation {
  if (!outcome.confirmed) return stageMiss(outcome.reasonCode)
  const verdict: CausalProofVerdict = Object.freeze({
    confirmed: true,
    reason: 'causal_proof_confirmed',
  })
  return Object.freeze({
    ok: true,
    confirmed: true,
    verdict,
    evidence: Object.freeze({
      dimension: 'cross_tenant',
      control: 'peer_denied',
      effect: 'typed_state_delta',
      entropyBits: outcome.credit.kind === 'text_marker' ? MARKER_ENTROPY_BITS : 0,
      premises: Object.freeze([]),
    }),
  })
}
