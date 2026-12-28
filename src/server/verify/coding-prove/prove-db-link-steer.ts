/**
 * What the prover is told when a bracket's row is linked to the acting user (`layer: verify`): the exact colliding cells
 * of the kernel's `ActorLinkWitness`, so the script can probe another row, or recreate this one without the shared value.
 * It only words the kernel's verdict: no row is chosen, ranked or re-judged here.
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import type { ActorLinkCell, ActorLinkWitness } from '../../kernel/causal/db-row-diff-types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { recordProveNote } from './prove-sandbox-api.ts'

const spell = (c: ActorLinkCell): string => `${c.table}.${c.column}=${c.value}`

/** The key of the ONE read row of `c`'s table holding `c` (`null`: none read, or several hold the value). */
function rowIdOf(c: ActorLinkCell, rows: readonly DbRowObservation[]): string | null {
  const holding = rows.filter(
    r =>
      r.table === c.table &&
      (r.pk === c.value ||
        r.cells.some(
          x => x.column === c.column && x.value.kind === 'text' && x.value.spelling === c.value,
        )),
  )
  const [id, ...more] = new Set(holding.map(r => r.pk))
  return id === undefined || more.length > 0 ? null : id
}

/** `w` as `target.col=val matches actor(table#id).col=val [kind]`, then the rows between them. */
function actorLinkText(w: ActorLinkWitness, rows: readonly DbRowObservation[]): string {
  const { actor, target, path } = w
  const id = rowIdOf(actor, rows)
  const held = `actor(${actor.table}${id === null ? '' : `#${id}`}).${actor.column}=${actor.value}`
  const via = path === undefined ? '' : ` via ${path.map(spell).join(' -> ')}`
  return `${spell(target)} matches ${held} [${w.kind}]${via}`
}

/** The rows a signed bracket read holds, frontier included (none: no whole read). */
export const readRowsOf = (fact: HostDbRowSnapshotFact | undefined): readonly DbRowObservation[] =>
  fact?.capture.kind === 'complete' ? [...fact.capture.rows, ...(fact.capture.links ?? [])] : []

/** Note `witness`'s colliding cells on the round, once per round (`undefined`: the reject named no link). */
export function steerUnlinkedTarget(
  core: Pick<ProveHostCore, 'onCounter'>,
  state: Pick<RoundState, 'notes'>,
  witness: ActorLinkWitness | undefined,
  rows: readonly DbRowObservation[],
): void {
  if (witness === undefined) return
  core.onCounter?.('coding_prove.db_row_bracket.actor_link_steered')
  recordProveNote(
    state.notes,
    'db_row_bracket.actor_linked',
    `${actorLinkText(witness, rows)}. The acting user may be entitled to this row, so it proves nothing. ` +
      `Probe another ${witness.target.table} row of the same owner, or create a fresh one in setup, with no such link.`,
  )
}
