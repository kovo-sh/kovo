/**
 * What the graph does NOT hold. A query answers from the indexed files only, so on a partial graph "no match" (and every
 * `--without` complement) is not evidence of absence; these facts let a reader tell the two apart.
 * A `no_grammar` row is program source, and a `no_grammar_template` row a template, the graph has no parser for; data and
 * style files are never gaps.
 */
import type { DatabaseSync } from 'node:sqlite'
import { rowOf, rowsOf } from './schema.ts'

/** One-line summary of the graph's gaps, or `null` when every in-scope source file was fully extracted. */
export function codeGraphGaps(db: DatabaseSync): string | null {
  const reasons = rowsOf(
    db
      .prepare(
        'SELECT reason, count(*) AS c FROM coverage_gaps GROUP BY reason ORDER BY c DESC, reason',
      )
      .all(),
    { reason: 'str', c: 'int' },
  )
  if (reasons.length === 0) return null
  const total = reasons.reduce((n, r) => n + r.c, 0)
  const byReason = reasons.map(r => `${r.reason} ${r.c}`).join(' · ')
  return `${total} path(s) missing or partly extracted (${byReason})`
}

/** The recorded gap that hides unindexed `rel`: the file itself, or a skipped directory containing it. */
export function codeGraphSkipOf(db: DatabaseSync, rel: string): string | null {
  const row = db
    .prepare(
      `SELECT path, reason, detail FROM coverage_gaps
       WHERE reason <> 'walk_budget' AND (path = ?1 OR substr(?1, 1, length(path) + 1) = path || '/')
       ORDER BY length(path) DESC LIMIT 1`,
    )
    .get(rel)
  if (!row) return null
  const s = rowOf(row, { path: 'str', reason: 'str', detail: 'str' })
  return `${s.path === rel ? '' : `${s.path}/ `}${s.reason}: ${s.detail}`
}
