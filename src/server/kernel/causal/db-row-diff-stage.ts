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
 *  - addressing: the row's primary key is a high-entropy object id (`isValidBaselineObjectId`) the probe's request
 *    target carries as a decoded path segment or query value, unambiguous across tables and the actor's own rows;
 *  - controls: a cited third-tenant peer's bound denial of the probe's own request, whose served own-row run of that
 *    request follows `s3` (`candidateDischarges`, `db-row-diff-controls.ts`);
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
 * nothing else, or a high-entropy object id the request carried). S9: the unproduced text-marker and own-row calibration
 * credits are retired; a bracket carrying a calibration fails closed. The sealer lets a credit stand only under the
 * host's fresh-tenant attestation or its planted-row custody of the row (`actorReadsRow` vetoes).
 */
import {
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbCellObservation,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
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
import {
  isDecodedWrite,
  ordered,
  probeAddresses,
  probeRequestValues,
  quiesced,
  roundIdsOf,
  runQuietVeto,
  typedCredit,
  type ProbeRequestValues,
} from './db-row-diff-run-vetoes.ts'
import type {
  DbRowDiffBracket,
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
 * B1 / S9: the judged row already links the actor before the probe: some `r0` / `r1` text cell of any value class
 * identifies the actor (`identifies`: its high-entropy id under the fold, its handle, a low-entropy key of a row it holds
 * in `s0`, or its mailbox: a prior membership or assignment the probe never made, a JSON / array / CSV list member);
 * S8: so does any other `s0` row carrying both the judged row's key and an actor identity (a planted join / share row).
 */
function actorLinked(
  s0: IndexedSnapshot,
  pre: readonly IndexedRow[],
  actorIds: PartyIdentities,
  targetPk: string,
): boolean {
  const target = foldedId(targetPk)
  const text = (r: IndexedRow): readonly string[] =>
    r.row.cells.flatMap(({ value: v }) => (v.kind === 'text' ? [v.spelling] : []))
  const links = (r: IndexedRow): boolean => text(r).some(v => identifies(actorIds, v))
  if (pre.some(links)) return true
  return [...s0.rows.values()].some(
    r => !pre.includes(r) && text(r).some(v => foldedId(v).includes(target)) && links(r),
  )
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
  if (values === null || !probeAddresses(values, b.targetPk))
    return reject('db_row_diff_target_unobserved')
  if (r0.row.presence !== 'present' || r1.row.presence !== 'present')
    return reject('db_row_diff_target_not_preexisting')
  if (input.victimTenancy !== 'cross_tenant') return reject('db_row_diff_row_owned_by_actor')
  const owner = victimOwner(r0.row, r1.row, actor)
  if (typeof owner === 'string') return reject(owner)
  // The actor's identity never depends on a discharge: no peer exchange is the actor's (`thirdTenant`).
  const pair: readonly Party[] = [
    { role: 'owner', ...owner },
    { role: 'actor', ...actor },
  ]
  const actorIds = partyIdentitiesOf(input, pair[1]!, pair, new Set([probe.fact.exchangeId]))
  if (actorLinked(br.s0, [r0, r1], actorIds, b.targetPk))
    return reject('db_row_diff_row_owner_unattested')
  if (targetAmbiguous(br.s0, b, values, owner)) return reject('db_row_diff_target_ambiguous')
  // S9: judged before any discharge or credit (a `peerOwn` replaying a self-naming body never speaks first).
  if (!contrastNeutral(input, br.s0, r1, r2, { owner, actor }, actorIds))
    return reject('db_row_diff_actor_principal_value')
  const candidates = candidateDischarges(input, owner, actor)
  if (candidates.length === 0) return reject('db_row_diff_control_not_denied')
  const vetoes = candidates.map(
    c =>
      runQuietVeto(input, c.d, c.ids, c.parties, roundIds) ??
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
  const deleted: DbRowDiffCredit = { kind: 'delete' }
  if (r2.row.presence === 'absent') return Object.freeze({ confirmed: true, credit: deleted })
  const columns = changedColumns(r1, r2)
  if (columns === 'scope') return reject('db_row_diff_scope_mismatch')
  const changed = columns.map(column => ({ column, after: r2.cells.get(column)! }))
  if (changed.length === 0) return reject('db_row_diff_no_creditable_change')
  const credit = typedCredit(input, changed, values)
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
      // A delete or typed transition carries no host-minted entropy.
      entropyBits: 0,
      premises: Object.freeze([]),
    }),
  })
}
