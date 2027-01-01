/**
 * What the capsule's own DB bracket shows the probe did (`causal.dbRowDiff`), as the sensor fact `settleDbEffect` weighs.
 *
 * One fact only, `db_row_mutation`: another principal's bracket row changed in a non-clock cell or was deleted, or a row
 * that predated the round and whose every declared reference to a principal was explicitly empty was deleted. The judged row speaks
 * first. A row the actor holds, one with unknown ownership, and one the write appended say nothing of the claim.
 *
 * A bracket that saw nothing move is no fact either: it reads the judged row and one hop around it, never the whole
 * database, so the write may have landed on a row it never looked at (a record nested two hops below a planted one).
 *
 * Fail closed (`null`: no fact, so the recorded wire stands alone): a bracket whose reads cannot be compared
 * (`comparableBracketOf`), one of another probe, a probe not provably sent and answered between the two inner reads, and
 * anything that moved before the probe or after it.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type { SealedDbEffectFact } from '../../core/ports/sealed-effect-witness.ts'
import type { DbMutatedRow, DbRowObservation } from '../../host-db-snapshot-log.ts'
import { holds, norm } from '../../kernel/causal/db-row-diff-parties.ts'
import { rowKey, type IndexedSnapshot } from '../../kernel/causal/db-row-ownership.ts'
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableBracketOf, unmovedBetween, type BracketReads } from './frontier-drift.ts'

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

type RowOwnership = 'owned' | 'attested_unowned_s0' | 'owner_unknown'

/** Whether the bracket shows another principal's row or a pre-existing row with an explicitly empty owner reference. */
function rowOwnershipOf(
  { s0, s1, s2 }: BracketReads,
  { table, pk, mutation }: DbMutatedRow,
  { actorPersona }: KisFact,
): RowOwnership {
  const key = rowKey(table, pk)
  const held = s1.rows.get(key)?.row
  if (held?.presence !== 'present' || !actorPersona) return 'owner_unknown'
  if (held.owner.kind === 'owned') {
    return holds(held, { principal: norm(actorPersona), tenant: '' }, 'principal_only')
      ? 'owner_unknown'
      : 'owned'
  }
  if (held.owner.kind !== 'owner_fk_unproven' || mutation !== 'deleted') return 'owner_unknown'
  if (s0.rows.get(key)?.row.presence !== 'present' || s2.rows.get(key)?.row.presence !== 'absent')
    return 'owner_unknown'

  return s1.fact.capture.kind === 'complete' && namesNoPrincipal(s1, held)
    ? 'attested_unowned_s0'
    : 'owner_unknown'
}

/**
 * Whether `held` declares a reference to a principal and every such reference is explicitly empty. Signed FK declarations
 * and witnessed principal rows identify those references: a blank unrelated cell proves nothing, and a set reference to a
 * row that is no principal (a storage bucket) names no owner. A set reference is followed to its row and that row's own
 * references, since a record in someone's folder is theirs through it; one whose row was not read proves nothing.
 */
function namesNoPrincipal(s1: IndexedSnapshot, held: DbRowObservation): boolean {
  const read = [...s1.rows.values(), ...s1.links.values()]
    .map(r => r.row)
    .filter(r => r.presence === 'present')
  const principalTables = new Set(read.filter(r => r.owner.kind === 'owned').map(r => r.table))
  const fksOf = ({ table }: DbRowObservation) =>
    s1.fact.linkCatalog?.tables.find(t => t.table === table)?.foreignKeys
  if (!fksOf(held)?.some(fk => principalTables.has(fk.refTable))) return false

  const valueOf = (row: DbRowObservation, column: string | undefined) =>
    row.cells.find(c => c.column === column)?.value
  const reached = new Set([held])
  for (const row of reached) {
    const fks = fksOf(row)
    if (fks === undefined) return false
    for (const { columns, refTable, refColumns } of fks) {
      const values = columns.map(c => valueOf(row, c))
      const empty = values.every(
        v => v?.kind === 'null' || (v?.kind === 'text' && v.spelling === ''),
      )
      if (values.length > 0 && empty) continue
      if (values.length === 0 || principalTables.has(refTable)) return false
      const parent = read.find(
        r =>
          r.table === refTable &&
          values.every((v, i) => {
            const key = valueOf(r, refColumns[i])
            return v?.kind === 'text' && key?.kind === 'text' && key.spelling === v.spelling
          }),
      )
      if (parent === undefined) return false
      reached.add(parent)
    }
  }
  return true
}

/** The counterparty row the probe changed or deleted (module doc). */
export const dbRowEffectOf = (snapshot: KernelInputSnapshotV1): SealedDbEffectFact | null =>
  rowEffectOf(snapshot, () => true)

/** The counterparty row the probe deleted: the one row effect a probe that claims to change nothing is credited with. */
export const dbRowDeletionOf = (snapshot: KernelInputSnapshotV1): SealedDbEffectFact | null =>
  rowEffectOf(snapshot, r => r.mutation === 'deleted')

function rowEffectOf(
  snapshot: KernelInputSnapshotV1,
  isCredited: (row: DbMutatedRow) => boolean,
): SealedDbEffectFact | null {
  const reads = comparableBracketOf(snapshot)
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (reads === null || probe?.exchangeId !== reads.bracket.probeExchangeId) return null
  const { bracket, s0, s1, s2, s3 } = reads
  const { sentOrder, doneOrder } = probe
  if (typeof sentOrder !== 'number' || typeof doneOrder !== 'number') return null
  if (sentOrder <= s1.fact.span.endOrder || doneOrder >= s2.fact.span.startOrder) return null
  if (!unmovedBetween(s0, s1) || !unmovedBetween(s2, s3)) return null
  const [before, after] = [s1.fact.capture, s2.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return null
  const isJudged = (r: DbMutatedRow): boolean =>
    r.table === bracket.targetTable && r.pk === bracket.targetPk
  const theirs = bracketMutationsOf(before, after).filter(r => {
    if (r.changedCells.length === 0 || !isCredited(r)) return false
    const ownership = rowOwnershipOf(reads, r, probe)
    switch (ownership) {
      case 'owned':
      case 'attested_unowned_s0':
        return true
      case 'owner_unknown':
        return false
      default:
        return assertNever(ownership, 'RowOwnership')
    }
  })
  const changed = theirs.find(isJudged) ?? theirs[0]
  if (changed === undefined) return null
  const { table, pk } = changed
  const [first, ...rest] = changed.changedCells.map(c => c.column)
  if (first === undefined) return null
  return {
    kind: 'db_row_mutation',
    probeExchangeId: probe.exchangeId,
    plane: 'db_row',
    custody: 'bracketed_clean',
    captureIntegrity: 'complete',
    attestationSha256: sha256(JSON.stringify([s1.fact.hostSignature, s2.fact.hostSignature])),
    table,
    rowKeyDigest: sha256(JSON.stringify([table, pk])),
    changedColumns: [first, ...rest],
  }
}
