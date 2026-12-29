/**
 * The write stage's 1:1 extension judge (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero table / column vocabulary):
 * read from the host's signed link catalog alone, so a table without one, or with an unsound one, extends nothing.
 */
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import type { LinkRead } from './db-row-actor-link.ts'
import { norm } from './db-row-diff-parties.ts'
import type { FrameRow } from './frame-stable.ts'

/**
 * The frontier row `link` is a 1:1 extension of `target`, no second object: every foreign key on its single-column key
 * references the target's own key, and the key is a high-entropy id (a small integer one stays ambiguous). Only the
 * owner's row or an unclassified one; `evaluateActorLink` has already walked it and found that it grants the actor nothing.
 */
export function extendsTarget(s0: LinkRead, link: FrameRow, target: FrameRow): boolean {
  const catalog = s0.fact.linkCatalog
  if (catalog === undefined || catalog.sqliteFkCheckPassed === false) return false
  const [o, held] = [link.row.owner, target.row.owner]
  if (o.kind === 'owned' && !(held.kind === 'owned' && norm(o.principal) === norm(held.principal)))
    return false
  const [child, parent] = [link, target].map(r => catalog.tables.find(t => t.table === r.row.table))
  if (child?.primaryKey.length !== 1 || parent?.primaryKey.length !== 1) return false
  const onKey = child.foreignKeys.filter(fk => fk.columns.includes(child.primaryKey[0]!))
  const toTarget = onKey.filter(
    ({ columns, refTable, refColumns: ref }) =>
      columns.length === 1 &&
      refTable === parent.table &&
      ref.length === 1 &&
      ref[0] === parent.primaryKey[0],
  )
  return (
    isValidBaselineObjectId(target.row.pk) && onKey.length > 0 && toTarget.length === onKey.length
  )
}
