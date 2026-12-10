/**
 * Read-side layer of `CapabilityLedger`: node / edge / negative-edge lookups. The facade subclass
 * owns the connection and writes.
 */
import type { DatabaseSync } from 'node:sqlite'
import { rowToEdge, rowToNegativeEdge, rowToNode } from './capability-ledger-rows.ts'
import type { DbRow } from './capability-ledger-rows.ts'
import { canonicalPreconditionKey } from './capability-ledger-types.ts'
import type {
  CapabilityNode,
  CausalEdge,
  CausalEdgeBindingKind,
  NegativeEdge,
} from './capability-ledger-types.ts'

export abstract class CapabilityLedgerReadLayer {
  abstract readonly db: DatabaseSync
  abstract readonly runId: string

  getCapability(capId: string): CapabilityNode | null {
    const row = this.db
      .prepare('SELECT * FROM capability_nodes WHERE run_id = ? AND cap_id = ?')
      .get(this.runId, capId) as DbRow | undefined
    return row ? rowToNode(row) : null
  }

  getCausalEdge(edgeId: string): CausalEdge | null {
    const row = this.db
      .prepare('SELECT * FROM capability_causal_edges WHERE run_id = ? AND edge_id = ?')
      .get(this.runId, edgeId) as DbRow | undefined
    return row ? rowToEdge(row) : null
  }

  listCausalEdges(
    filter: { edgeBindingKind?: CausalEdgeBindingKind; terminalOnly?: boolean } = {},
  ): CausalEdge[] {
    const clauses = ['run_id = ?']
    const params: Array<string | number> = [this.runId]
    if (filter.edgeBindingKind) {
      clauses.push('edge_binding_kind = ?')
      params.push(filter.edgeBindingKind)
    }
    if (filter.terminalOnly) clauses.push('terminal_impact IS NOT NULL')
    return (
      this.db
        .prepare(
          `SELECT * FROM capability_causal_edges WHERE ${clauses.join(' AND ')} ORDER BY source_timestamp_ms ASC, target_timestamp_ms ASC, edge_id ASC`,
        )
        .all(...params) as DbRow[]
    ).map(rowToEdge)
  }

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
