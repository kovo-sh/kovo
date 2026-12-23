/**
 * Typed SQLite row decoding at the storage boundary.
 *
 * `node:sqlite` returns untyped `Record<string, SQLOutputValue>` rows. A `RowCodec<Row>` names one guard per column of
 * `Row`: `tsc` rejects a codec that omits a column, adds one, or uses a guard wider than the column's type, and
 * decoding checks each value once and returns the same row object (no copy, no cast). A missing column, an unexpected
 * NULL or a wrong storage class throws; the message names the column and storage class, never the stored value.
 */
export type ColumnGuard<T> = (value: unknown) => value is T

export interface RowCodec<Row> {
  /** Table or query name, for error messages only. */
  readonly source: string
  readonly columns: { readonly [K in keyof Row]-?: ColumnGuard<Row[K]> }
}

type RawRow = Readonly<Record<string, unknown>>

export const sqlText: ColumnGuard<string> = value => typeof value === 'string'

/** INTEGER or REAL column (`node:sqlite` returns both as `number`; no repository opts into bigint reads). */
export const sqlNumber: ColumnGuard<number> = value => typeof value === 'number'

export function sqlNullable<T>(guard: ColumnGuard<T>): ColumnGuard<T | null> {
  return (value): value is T | null => value === null || guard(value)
}

export function sqlOneOf<const T extends string>(members: readonly T[]): ColumnGuard<T> {
  return (value): value is T => members.some(member => member === value)
}

function firstInvalidColumn<Row>(codec: RowCodec<Row>, raw: RawRow): string | undefined {
  for (const column in codec.columns) {
    if (!codec.columns[column](raw[column])) return column
  }
  return undefined
}

/** Non-throwing check, for callers that report a malformed row as a finding of their own. */
export function isRow<Row>(codec: RowCodec<Row>, raw: RawRow): raw is RawRow & Row {
  return firstInvalidColumn(codec, raw) === undefined
}

function storageClass(value: unknown): string {
  if (value === undefined) return 'missing'
  if (value === null) return 'null'
  return value instanceof Uint8Array ? 'blob' : typeof value
}

/** Decode a row that must exist (aggregates, read-back after a write). */
export function decodeRow<Row>(codec: RowCodec<Row>, raw: RawRow | undefined): Row {
  if (raw === undefined)
    throw new Error(`SQLite row decode failed: ${codec.source} returned no row.`)
  if (isRow(codec, raw)) return raw
  const column = firstInvalidColumn(codec, raw) ?? ''
  throw new Error(
    `SQLite row decode failed: ${codec.source}.${column} has an invalid value (${storageClass(raw[column])}).`,
  )
}

/** Decode a lookup result; `undefined` means only that no row matched. */
export function decodeOptionalRow<Row>(
  codec: RowCodec<Row>,
  raw: RawRow | undefined,
): Row | undefined {
  return raw === undefined ? undefined : decodeRow(codec, raw)
}

export function decodeRows<Row>(codec: RowCodec<Row>, raws: readonly RawRow[]): Row[] {
  return raws.map(raw => decodeRow(codec, raw))
}

const countCodec: RowCodec<{ n: number }> = { source: 'count', columns: { n: sqlNumber } }

/** Decode a `SELECT COUNT(*) AS n` result. */
export function decodeCount(raw: RawRow | undefined): number {
  return decodeRow(countCodec, raw).n
}
