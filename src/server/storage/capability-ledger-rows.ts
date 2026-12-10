/**
 * CapabilityLedger argument validators and SQLite row decoders.
 */
import { fail } from './capability-ledger-types.ts'
import type { NegativeEdge, NegativeEdgeReason } from './capability-ledger-types.ts'

export const reqStr = (value: string, field: string): string =>
  typeof value === 'string' && value.trim()
    ? value.trim()
    : fail('INVALID_ARGUMENT', `${field} must be a non-empty string.`)
export const reqEnum = <T extends string>(
  value: string,
  allowed: ReadonlySet<string>,
  field: string,
): T =>
  allowed.has(value) ? (value as T) : fail('INVALID_ARGUMENT', `Invalid ${field}: '${value}'.`)
export const reqTimestamp = (value: number, field: string): number =>
  Number.isInteger(value) && value >= 0
    ? value
    : fail('INVALID_ARGUMENT', `${field} must be a non-negative integer.`)

export const dedupeStrings = (values: readonly string[] | undefined, field: string): string[] =>
  values ? [...new Set(values.map(v => reqStr(v, field)))] : []

export type DbRow = Record<string, unknown>

export const rowToNegativeEdge = (r: DbRow): NegativeEdge => ({
  runId: r.run_id as string,
  preconditionKey: r.precondition_key as string,
  preconditionCapIds: JSON.parse(r.precondition_cap_ids_json as string) as string[],
  targetSurfaceKey: r.target_surface_key as string,
  hypothesisClass: r.hypothesis_class as string,
  falsifiedByExchangeIds: JSON.parse(r.falsified_by_exchange_ids_json as string) as string[],
  reason: r.reason as NegativeEdgeReason,
  attemptCount: r.attempt_count as number,
  pruned: r.pruned === 1,
  notes: r.notes as string,
  createdAtMs: r.created_at_ms as number,
  updatedAtMs: r.updated_at_ms as number,
})
