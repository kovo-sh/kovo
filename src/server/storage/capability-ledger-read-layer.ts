/**
 * Read-side layer of `CapabilityLedger`: negative-edge lookups. The facade subclass
 * owns the connection and writes.
 */
import type { DatabaseSync } from 'node:sqlite'
import { rowToNegativeEdge } from './capability-ledger-rows.ts'
import type { DbRow } from './capability-ledger-rows.ts'
import { canonicalPreconditionKey } from './capability-ledger-types.ts'
import type { NegativeEdge } from './capability-ledger-types.ts'

export abstract class CapabilityLedgerReadLayer {
  abstract readonly db: DatabaseSync
  abstract readonly runId: string

  getNegativeEdge(
    preconditionCapIds: readonly string[],
    targetSurfaceKey: string,
    hypothesisClass: string,
  ): NegativeEdge | null {
    const row = this.db
      .prepare(`
      SELECT * FROM capability_negative_edges
      WHERE run_id = ? AND precondition_key = ? AND target_surface_key = ? AND hypothesis_class = ?
    `)
      .get(
        this.runId,
        canonicalPreconditionKey(preconditionCapIds),
        targetSurfaceKey.trim(),
        hypothesisClass.trim(),
      ) as DbRow | undefined
    return row ? rowToNegativeEdge(row) : null
  }

  listNegativeEdges(
    filter: { prunedOnly?: boolean; targetSurfaceKey?: string; hypothesisClass?: string } = {},
  ): NegativeEdge[] {
    return this.queryFiltered(
      'capability_negative_edges',
      [
        ['pruned', filter.prunedOnly ? 1 : undefined],
        ['target_surface_key', filter.targetSurfaceKey?.trim()],
        ['hypothesis_class', filter.hypothesisClass?.trim()],
      ],
      'updated_at_ms DESC, target_surface_key ASC',
    ).map(rowToNegativeEdge)
  }

  private queryFiltered(
    table: string,
    filters: ReadonlyArray<[string, string | number | undefined]>,
    orderBy: string,
  ): DbRow[] {
    const clauses = ['run_id = ?'],
      params: Array<string | number> = [this.runId]
    for (const [col, val] of filters)
      if (val !== undefined) {
        clauses.push(`${col} = ?`)
        params.push(val)
      }
    return this.db
      .prepare(`SELECT * FROM ${table} WHERE ${clauses.join(' AND ')} ORDER BY ${orderBy}`)
      .all(...params) as DbRow[]
  }
}
