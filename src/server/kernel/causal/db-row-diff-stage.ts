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
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
  type HostSpanStamp,
} from '../support/host-order.ts'
import {
  assessBoundDenialControl,
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  bodyText,
  isCleanClientRejection,
  poisons,
} from './adapters/authz-causal-bridge-helpers.ts'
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
import { exchangeValuePlanes, type WirePlaneValue } from './wire-value-planes.ts'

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
const norm = (s: string): string => s.trim().toLowerCase()

// ---- host order (never a raw stamp comparison) ----

const spanned = (s: HostSpanStamp): boolean => typeof s === 'object' && 'sent' in s
/** Both arms carry a validated host span on the round's counter (the base relation; an untimed arm never orders). */
const bothSpanned = (a: HostOrderArm, b: HostOrderArm): boolean =>
  spanned(a.span) && spanned(b.span)
const armPlace = (arm: CustodyArm): HostOrderArm => ({
  span: hostSpanOf(arm.fact.hostOrder?.sent, arm.fact.hostOrder?.done),
})
const snapPlace = (s: HostDbRowSnapshotFact): HostOrderArm => ({
  span: hostSpanOf(s.span.startOrder, s.span.endOrder),
})
const before = (a: HostOrderArm, b: HostOrderArm): boolean =>
  strictlyBeforeByHostOrder(a, b, bothSpanned)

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

/** A decoded write op (a read, or an operation the seal cannot decode, is no write). */
function isDecodedWrite(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && !op.value.isReadOperation
}
/** Served: a sealed 2xx success, or a same-origin method-rewriting PRG (never a login bounce). */
const isServed = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  foldSealedOutcome(p.view, arm.ref).kind === 'ok' || exchangeIsPostRedirectGet(arm.fact)
/** The same decoded operation on the same origin (bound through the one evidence-binding layer). */
const sameOperation = (a: CustodyArm, b: CustodyArm): boolean =>
  bindEvidence([
    operationRequirement(a.fact, b.fact),
    { dimension: 'origin', claim: a.fact.origin, citation: b.fact.origin },
  ]).bound

/** The probe's whole decoded request: its path, query and body value leaves (`null`: the request side is not whole). */
interface ProbeRequestValues {
  /** Request-target value leaves (path segments and query values): the object the request addresses. */
  readonly target: ReadonlySet<string>
  /** Query and body value leaves: the values a write may carry into a cell. */
  readonly carried: ReadonlySet<string>
  /** Each query / body field name (a JSON member's own key, a form or query name) and every value it carries. */
  readonly fields: ReadonlyMap<string, ReadonlySet<string>>
}

/** The field name one query / body value leaf rides under (`null`: a path segment, a header, or no named field). */
function fieldNameOf(v: WirePlaneValue): string | null {
  if (v.plane === 'query') return v.key
  if (v.plane !== 'request_body') return null
  if (v.key.startsWith('form:')) return v.key.slice('form:'.length)
  if (!v.key.startsWith('json:/') && !v.key.startsWith('args:/')) return null
  // RFC 6901: the leaf's own member name is the pointer's last reference token.
  return v.key
    .slice(v.key.lastIndexOf('/') + 1)
    .replaceAll('~1', '/')
    .replaceAll('~0', '~')
}

function probeRequestValues(probe: CustodyArm): ProbeRequestValues | null {
  const view = sealFactCustodyView([probe.fact])
  if (view === null) return null
  const side = exchangeValuePlanes(view, probe.fact).request
  if (side.kind !== 'complete') return null
  const values = side.values.filter(v => v.role === 'value')
  const fields = new Map<string, Set<string>>()
  for (const v of values) {
    const name = fieldNameOf(v)
    if (name !== null) fields.set(name, (fields.get(name) ?? new Set<string>()).add(v.value))
  }
  return {
    target: new Set(
      values.filter(v => v.plane === 'path' || v.plane === 'query').map(v => v.value),
    ),
    carried: new Set(
      values.filter(v => v.plane === 'query' || v.plane === 'request_body').map(v => v.value),
    ),
    fields,
  }
}

/**
 * The probe targets the bracket's row: `pk` is a high-entropy object id (never a coincidence-prone small integer or
 * short token) its request target carries as a decoded path segment or query value (a body-only reference never
 * addresses: a write to the actor's own object may carry principal_b's id as a link).
 */
const probeAddresses = (values: ProbeRequestValues, pk: string): boolean =>
  isValidBaselineObjectId(pk) && values.target.has(pk)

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
  for (const { row } of s0.rows.values()) {
    if (row.table === b.targetTable && row.pk === b.targetPk) continue
    if (row.pk === b.targetPk) return true
    const ownersRow = row.owner.kind === 'owned' && norm(row.owner.principal) === owner.principal
    if (!ownersRow && values.target.has(row.pk)) return true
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
  return { s0, s1, s2, s3 }
}

/** `s0 ≺ every control ≺ s1 ≺ probe ≺ s2 ≺ s3`, each link strict on host spans. */
function ordered(input: DbRowDiffStageInput): boolean {
  const b = input.bracket
  const [s0, s1, s2, s3] = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(snapPlace)
  const probe = armPlace(input.probe)
  return (
    input.controls.every(c => before(s0!, armPlace(c)) && before(armPlace(c), s1!)) &&
    before(s0!, s1!) &&
    before(s1!, probe) &&
    before(probe, s2!) &&
    before(s2!, s3!)
  )
}

function quiesced(b: DbRowDiffBracket): boolean {
  const q = b.originQuiesce
  return (
    q.kind === 'broker_origin_quiesced' &&
    !q.uncertainEpoch &&
    q.foreignMutationsInWindow === 0 &&
    q.epochDelta === q.ownMutatingExchanges
  )
}

/** An uncited round exchange that may mutate (not a sealed safe read) and is not surely outside `[s0, s3]`. */
function windowIntruded(input: DbRowDiffStageInput): boolean {
  const cited = new Set([input.probe, ...input.controls].map(a => a.fact.exchangeId))
  const open = snapPlace(input.bracket.s0PreControl)
  const close = snapPlace(input.bracket.s3Persist)
  return input.round.some(arm => {
    if (cited.has(arm.fact.exchangeId) || !poisons(input.p, arm)) return false
    const at = armPlace(arm)
    return !before(at, open) && !before(close, at)
  })
}

interface Owner {
  readonly principal: string
  readonly tenant: string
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

/** A tolerated denial: a clean client rejection of the probe's operation (it may cite, it never discharges alone). */
const deniedSameOperation = (input: DbRowDiffStageInput, ctrl: CustodyArm): boolean =>
  sameOperation(ctrl, input.probe) && isCleanClientRejection(input.p, ctrl)

/**
 * The discharging control: an authenticated principal of a third tenant (neither the owner's nor the actor's) bound-
 * denied the probe's own request on the same object, answered as a clean client rejection. Never an anonymous denial.
 */
function peerDenied(
  input: DbRowDiffStageInput,
  ctrl: CustodyArm,
  owner: Owner,
  actor: Owner,
): boolean {
  if (ctrl.fact.isAnonymous || !deniedSameOperation(input, ctrl)) return false
  if (assessBoundDenialControl(input.p, ctrl, input.probe).kind !== 'bound_denial') return false
  const who = ctrl.fact.canonicalActor
  const tenant = ctrl.fact.tenant
  return (
    who !== null &&
    tenant !== null &&
    norm(who) !== owner.principal &&
    norm(who) !== actor.principal &&
    norm(tenant) !== owner.tenant &&
    norm(tenant) !== actor.tenant
  )
}

/** Any other row the owner holds moved non-temporally between `s0` and `s1` (rows that only appear are not read). */
function ambientDrift(br: Bracketed, targetKey: string, owner: Owner): boolean | 'scope' {
  for (const [key, r0] of br.s0.rows) {
    const o = r0.row.owner
    if (key === targetKey || o.kind !== 'owned' || norm(o.principal) !== owner.principal) continue
    const r1 = br.s1.rows.get(key)
    if (r1 === undefined) continue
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
  owner: Owner,
  actor: Owner,
): DbRowDiffCredit | Code | null {
  const hit = changed.find(
    c =>
      c.after.valueClass === 'text' &&
      c.after.value.kind === 'text' &&
      c.after.value.spelling.includes(marker),
  )
  if (hit === undefined) return null
  if (!isHighEntropyTenancyCanary(marker)) return 'db_row_diff_marker_weak'
  for (const s of [br.s0, br.s1])
    for (const { row } of s.rows.values())
      for (const cell of row.cells)
        if (cell.value.kind === 'text' && cell.value.spelling.includes(marker))
          return 'db_row_diff_marker_preexisting'
  if (requestCarries(input.p, input.probe, marker) !== true)
    return 'db_row_diff_marker_not_probe_only'
  // A cited third-tenant bound denied replay carries the probe's exact request (so the marker) by construction; it ran
  // inside `[s0, s1]`, the application refused it (403 / live 404, never a login wall), and `s1` reads neither the
  // marker nor a moved row. Every other carrier (an anonymous, owner or actor replay included) disqualifies.
  const replays = new Set(
    input.controls.filter(c => peerDenied(input, c, owner, actor)).map(c => c.fact.exchangeId),
  )
  for (const arm of input.run)
    if (
      arm.fact.exchangeId !== input.probe.fact.exchangeId &&
      !replays.has(arm.fact.exchangeId) &&
      requestCarries(input.p, arm, marker) !== false
    )
      return 'db_row_diff_marker_not_probe_only'
  return { kind: 'text_marker', column: hit.column }
}

/**
 * principal_a's own-row calibration: sound host facts entirely before `s0` (pre ≺ actor exchange ≺ post ≺ s0), the
 * same operation by the probe's actor, served, on another row of the target table the actor owns. Returns the actor
 * row's pre / post reads (`Code`: the calibration is not sound).
 */
function calibrationReads(
  input: DbRowDiffStageInput,
  cal: DbRowDiffCalibration,
  actor: Owner,
  signingKey: string | null,
): { readonly pre: IndexedRow; readonly post: IndexedRow } | Code {
  const unsound = 'db_row_diff_calibration_unsound'
  const b = input.bracket
  const arm = input.calibrationActor
  if (arm === null || arm.fact.exchangeId === input.probe.fact.exchangeId) return unsound
  const ids = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist].map(s => s.snapshotId)
  if (ids.includes(cal.preSnapshot.snapshotId) || ids.includes(cal.postSnapshot.snapshotId))
    return unsound
  if (cal.preSnapshot.snapshotId === cal.postSnapshot.snapshotId) return unsound
  const pre = indexSnapshot(cal.preSnapshot, signingKey)
  const post = indexSnapshot(cal.postSnapshot, signingKey)
  if (typeof pre === 'string' || typeof post === 'string') return unsound
  if (!sameScope(cal.preSnapshot, b.s0PreControl) || !sameScope(cal.postSnapshot, b.s0PreControl))
    return unsound
  const at = armPlace(arm)
  if (
    !before(snapPlace(cal.preSnapshot), at) ||
    !before(at, snapPlace(cal.postSnapshot)) ||
    !before(snapPlace(cal.postSnapshot), snapPlace(b.s0PreControl))
  )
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
  reads: { readonly pre: IndexedRow; readonly post: IndexedRow },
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
  actor: Owner,
  values: ProbeRequestValues,
): DbRowDiffCredit | Code {
  const typed = changed.filter(c => creditClassOf(c.after.valueClass) === 'typed')
  if (typed.length === 0) return 'db_row_diff_no_creditable_change'
  // The row's own key names the row; it never attributes a cell that happens to equal it.
  const bound = typed.find(c => {
    if (c.after.value.kind !== 'text' || c.after.value.spelling === input.bracket.targetPk)
      return false
    const spelling = c.after.value.spelling
    const field = values.fields.get(c.column)
    const keyAligned = field !== undefined && field.size === 1 && field.has(spelling)
    return keyAligned || (isValidBaselineObjectId(spelling) && values.carried.has(spelling))
  })
  if (bound !== undefined) return { kind: 'typed_intent', column: bound.column }
  const cal = input.bracket.calibration
  if (cal === undefined) return 'db_row_diff_unattributed_change'
  const reads = calibrationReads(input, cal, actor, input.signingKey)
  if (typeof reads === 'string') return reads
  const reproduced = typed.find(c => {
    const from = r1.cells.get(c.column)
    return (
      from !== undefined &&
      calibrationReproduces(reads, c.column, c.after.valueClass, from.value, c.after.value)
    )
  })
  return reproduced === undefined
    ? 'db_row_diff_unattributed_change'
    : { kind: 'typed_calibrated', column: reproduced.column }
}

/**
 * Judges one DB row-diff bracket around a cross-tenant write probe. Pure and synchronous; every arm in `input` must be
 * minted by `input.p` (the sealer resolves the bracket's cited ids). The first failing guard names the reject.
 */
export function evaluateDbRowDiffStage(input: DbRowDiffStageInput): DbRowDiffStageOutcome {
  const b = input.bracket
  const br = integrity(b, input.signingKey)
  if (typeof br === 'string') return reject(br)
  if (!ordered(input)) return reject('db_row_diff_order_violation')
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
  if (targetAmbiguous(br.s0, b, values, owner)) return reject('db_row_diff_target_ambiguous')
  const controlsSafe = input.controls.every(
    c => deniedSameOperation(input, c) || !poisons(input.p, c),
  )
  if (!controlsSafe || !input.controls.some(c => peerDenied(input, c, owner, actor)))
    return reject('db_row_diff_control_not_denied')
  const victimWrote = input.run.some(
    arm =>
      ((arm.fact.canonicalActor !== null && norm(arm.fact.canonicalActor) === owner.principal) ||
        (arm.fact.tenant !== null && norm(arm.fact.tenant) === owner.tenant)) &&
      poisons(input.p, arm),
  )
  if (victimWrote) return reject('db_row_diff_victim_wire_write')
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
  const text = marker === undefined ? null : markerCredit(input, br, changed, marker, owner, actor)
  const credit = text ?? typedCredit(input, r1, changed, actor, values)
  return typeof credit === 'string'
    ? reject(credit)
    : Object.freeze({ confirmed: true, credit: Object.freeze(credit) })
}

/**
 * An object id spelling folded the way a lenient server lookup may resolve it: case-folded, every character that is not
 * a letter or digit dropped (a case-insensitive collation, a separator-less UUID). A high-entropy key never collides
 * under the fold by chance, so the fold only ever widens the actor-reach veto (fail closed), never a credit.
 */
function foldedId(s: string): string {
  let out = ''
  for (const ch of s.toLowerCase())
    if (ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9')) out += ch
  return out
}

/**
 * `arm`'s sealed wire reaches the row keyed `pk`: some request or response value leaf (a path segment, query, header,
 * body field, JSON key, or the raw body text) carries the key under the fold, or a side is not whole (fail closed).
 */
function wireReachesRow(arm: CustodyArm, pk: string): boolean {
  const view = sealFactCustodyView([arm.fact])
  if (view === null) return true
  const planes = exchangeValuePlanes(view, arm.fact)
  const needle = foldedId(pk)
  return [planes.request, planes.response].some(
    side => side.kind !== 'complete' || side.values.some(v => foldedId(v.value).includes(needle)),
  )
}

/** `arm` is a decoded write whose request target (a path segment or query value) addresses `pk` under the fold. */
function writesRow(p: FactEvidenceProjection, arm: CustodyArm, pk: string): boolean {
  if (!isDecodedWrite(p, arm)) return false
  const values = probeRequestValues(arm)
  const needle = foldedId(pk)
  return values !== null && [...values.target].some(v => foldedId(v) === needle)
}

/**
 * DJ-DBDIFF G3: the actor (its principal or tenant) already reaches the judged row on the sealed run's wire: an
 * exchange the application did not cleanly refuse whose request or response carries the row's key in any spelling a
 * lenient lookup resolves (`foldedId`: a case-variant id, a list read whose body names the row), or whose wire is not
 * whole. Such a reach is a grant the bracket cannot see, so the credit never stands on the host's planted-row custody
 * alone (`causal_prior_grant_unproven`). An actor write addressing the row is the claim itself: an earlier round's
 * probe of the same row (or its undo) is the run's own write, which each round's bracket re-judges.
 */
export function actorReadsRow(input: DbRowDiffStageInput): boolean {
  const { exchangeId, canonicalActor, tenant } = input.probe.fact
  const pk = input.bracket.targetPk
  const same = (a: string | null, b: string | null): boolean =>
    a !== null && b !== null && norm(a) === norm(b)
  return input.run.some(arm => {
    if (arm.fact.exchangeId === exchangeId) return false
    if (!same(arm.fact.canonicalActor, canonicalActor) && !same(arm.fact.tenant, tenant))
      return false
    if (isCleanClientRejection(input.p, arm) || writesRow(input.p, arm, pk)) return false
    return wireReachesRow(arm, pk)
  })
}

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
