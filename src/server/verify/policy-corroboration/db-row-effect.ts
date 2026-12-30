/**
 * What the capsule's own DB bracket shows the probe did (`causal.dbRowDiff`), as the sensor fact `settleDbEffect` weighs.
 *
 *   - `db_row_mutation`: the judged row, which the host attests as another principal's before the probe, changed in a cell
 *     that is no clock, or was deleted. Any other row of the bracket (a peer's, an audit row the write appended) and a row
 *     the actor holds, or whose owner the host cannot attest, say nothing of the claim;
 *   - `db_row_noop`: the reads around the probe hold the same rows, ownership plane and grant frontier, every clock cell
 *     included.
 *
 * Fail closed (`null`: no fact, so the recorded wire stands alone): a bracket whose reads cannot be compared
 * (`comparableBracketOf`), one of another probe, a probe not provably sent and answered between the two inner reads, and
 * anything that moved before the probe or after it.
 */
import { createHash } from 'node:crypto'
import type { SealedDbEffectFact } from '../../core/ports/sealed-effect-witness.ts'
import { holds, norm } from '../../kernel/causal/db-row-diff-parties.ts'
import { rowKey } from '../../kernel/causal/db-row-ownership.ts'
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableBracketOf, unmovedBetween, type BracketReads } from './frontier-drift.ts'

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

/** The judged row was, before the probe, a recorded principal's other than the probe's actor. */
function isAnothersRow({ bracket, s1 }: BracketReads, { actorPersona }: KisFact): boolean {
  const held = s1.rows.get(rowKey(bracket.targetTable, bracket.targetPk))?.row
  if (held?.owner.kind !== 'owned' || !actorPersona) return false
  return !holds(held, { principal: norm(actorPersona), tenant: '' }, 'principal_only')
}

export function dbRowEffectOf(snapshot: KernelInputSnapshotV1): SealedDbEffectFact | null {
  const reads = comparableBracketOf(snapshot)
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (reads === null || probe?.exchangeId !== reads.bracket.probeExchangeId) return null
  const { bracket, s0, s1, s2, s3 } = reads
  const { sentOrder, doneOrder } = probe
  if (typeof sentOrder !== 'number' || typeof doneOrder !== 'number') return null
  if (sentOrder <= s1.fact.span.endOrder || doneOrder >= s2.fact.span.startOrder) return null
  if (!unmovedBetween(s0, s1) || !unmovedBetween(s2, s3)) return null
  const attested = {
    probeExchangeId: probe.exchangeId,
    plane: 'db_row',
    custody: 'bracketed_clean',
    captureIntegrity: 'complete',
    attestationSha256: sha256(JSON.stringify([s1.fact.hostSignature, s2.fact.hostSignature])),
  } as const
  if (unmovedBetween(s1, s2)) return { kind: 'db_row_noop', ...attested }
  const [before, after] = [s1.fact.capture, s2.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return null
  const { targetTable: table, targetPk: pk } = bracket
  const changed = bracketMutationsOf(before, after).find(r => r.table === table && r.pk === pk)
  const [first, ...rest] = (changed?.changedCells ?? []).map(c => c.column)
  if (first === undefined || !isAnothersRow(reads, probe)) return null
  const rowKeyDigest = sha256(JSON.stringify([table, pk]))
  return {
    ...{ kind: 'db_row_mutation', ...attested, table, rowKeyDigest },
    changedColumns: [first, ...rest],
  }
}
