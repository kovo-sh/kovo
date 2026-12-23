/**
 * What the graph does NOT hold. A query answers from the indexed files only, so on a partial graph "no match" (and every
 * `--without` complement) is not evidence of absence; these facts let a reader tell the two apart.
 */
import type { DatabaseSync } from 'node:sqlite'
import { rowOf, rowsOf } from './schema.ts'

const REASON_COUNT = { reason: 'str', c: 'int' } as const

/** One-line summary of the graph's gaps, or `null` when every in-scope source file was fully extracted. */
export function codeGraphGaps(db: DatabaseSync): string | null {
  const reasons = rowsOf(
    db
      .prepare(
        'SELECT reason, count(*) AS c FROM skipped_files GROUP BY reason ORDER BY c DESC, reason',
      )
      .all(),
    REASON_COUNT,
  )
  const [errors] = rowsOf(
    db.prepare('SELECT count(*) AS c FROM files WHERE parse_errors > 0').all(),
    { c: 'int' },
  )
  const parts: string[] = []
  if (reasons.length > 0) {
    const total = reasons.reduce((n, r) => n + r.c, 0)
    parts.push(
      `${total} path(s) not indexed (${reasons.map(r => `${r.reason} ${r.c}`).join(' · ')})`,
    )
  }
  if (errors && errors.c > 0) parts.push(`${errors.c} file(s) with unparsed syntax-error regions`)
  return parts.length > 0 ? parts.join('; ') : null
}

/** The recorded gaps at or above `rel`: the file itself, or a skipped directory containing it. */
export function codeGraphSkipOf(db: DatabaseSync, rel: string): string | null {
  const row = db
    .prepare(
      `SELECT path, reason, detail FROM skipped_files
       WHERE reason <> 'walk_budget' AND (path = ?1 OR substr(?1, 1, length(path) + 1) = path || '/')
       ORDER BY length(path) DESC LIMIT 1`,
    )
    .get(rel)
  if (!row) return null
  const s = rowOf(row, { path: 'str', reason: 'str', detail: 'str' })
  return `${s.path === rel ? '' : `${s.path}/ `}${s.reason}: ${s.detail}`
}
