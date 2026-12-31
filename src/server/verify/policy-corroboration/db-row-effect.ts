/**
 * What the capsule's own DB bracket shows the probe did (`causal.dbRowDiff`), as the sensor fact `settleDbEffect` weighs.
 *
 * One fact only, `db_row_mutation`: a bracket row, which the host attests as another principal's before the probe, changed
 * in a cell that is no clock, or was deleted. The judged row speaks first; any other one (the stock a checkout took from a
 * counterparty's product) speaks when that one did not move. A row the actor holds, one whose owner the host cannot attest,
 * and one the write appended (nobody held it before) say nothing of the claim.
 *
 * A bracket that saw nothing move is no fact either: it reads the judged row and one hop around it, never the whole
 * database, so the write may have landed on a row it never looked at (a record nested two hops below a planted one).
 *
 * Fail closed (`null`: no fact, so the recorded wire stands alone): a bracket whose reads cannot be compared
 * (`comparableBracketOf`), one of another probe, a probe not provably sent and answered between the two inner reads, and
 * anything that moved before the probe or after it.
 */
import { createHash } from 'node:crypto'
import type { SealedDbEffectFact } from '../../core/ports/sealed-effect-witness.ts'
import type { DbMutatedRow } from '../../host-db-snapshot-log.ts'
import { holds, norm } from '../../kernel/causal/db-row-diff-parties.ts'
import { rowKey } from '../../kernel/causal/db-row-ownership.ts'
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableBracketOf, unmovedBetween, type BracketReads } from './frontier-drift.ts'

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

/** The row was, before the probe, a recorded principal's other than the probe's actor. */
function isAnothersRow(
  { s1 }: BracketReads,
  { table, pk }: DbMutatedRow,
  { actorPersona }: KisFact,
): boolean {
  const held = s1.rows.get(rowKey(table, pk))?.row
  if (held?.owner.kind !== 'owned' || !actorPersona) return false
  return !holds(held, { principal: norm(actorPersona), tenant: '' }, 'principal_only')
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
  const theirs = bracketMutationsOf(before, after).filter(
    r => r.changedCells.length > 0 && isCredited(r) && isAnothersRow(reads, r, probe),
  )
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
