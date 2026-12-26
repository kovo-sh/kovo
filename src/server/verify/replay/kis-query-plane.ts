/**
 * The lossless query plane of one captured exchange. The kernel's `query` record holds one value per name, so a repeated
 * name (`?tag=a&tag=b`) reads as its last value there while the request line keeps every copy. Capture names which of
 * the two a fact records, so a repeated query is persisted as ordered pairs and never as a collapsed record.
 */
import { assertNever } from '../../../shared/run-status.ts'

type QueryPair = readonly [name: string, value: string]
type QueryRecord = Readonly<Record<string, string>>

export type LosslessQueryPlane =
  | { readonly kind: 'empty' }
  | { readonly kind: 'unique_keys'; readonly record: QueryRecord }
  | { readonly kind: 'repeated_keys'; readonly pairs: readonly QueryPair[] }

/** The query a fact records: a single-value record, or the ordered pairs when a name repeats (never both). */
interface QueryFields {
  readonly query?: QueryRecord
  readonly queryPairs?: readonly QueryPair[]
}

/** The single-value projection of ordered pairs: a repeated name keeps its last value, as own data properties. */
export const queryRecordOfPairs = (pairs: readonly QueryPair[]): QueryRecord =>
  Object.fromEntries(pairs)

/** `record` is exactly the projection a replay rebuilds from `pairs`. */
const projects = (record: QueryRecord, pairs: readonly QueryPair[]): boolean => {
  const last = new Map(pairs)
  const own = Object.entries(record)
  return own.length === last.size && own.every(([name, value]) => last.get(name) === value)
}

/**
 * The query plane of a request line and the record recorded beside it. A record that is not the line's own projection is
 * kept as recorded (the line still carries every copy), so replay hands the kernel exactly what it saw live.
 */
export function captureLosslessQueryPlane(
  path: string,
  record: QueryRecord | undefined,
): LosslessQueryPlane {
  if (record === undefined) return { kind: 'empty' }
  const line = path.split('#', 1)[0]!
  const at = line.indexOf('?')
  const pairs = at < 0 ? [] : [...new URLSearchParams(line.slice(at + 1))]
  const repeats = new Set(pairs.map(([name]) => name)).size < pairs.length
  return repeats && projects(record, pairs)
    ? { kind: 'repeated_keys', pairs }
    : { kind: 'unique_keys', record: { ...record } }
}

/** The one spelling of a query plane on a fact. */
export function queryFieldsOf(plane: LosslessQueryPlane): QueryFields {
  switch (plane.kind) {
    case 'empty':
      return {}
    case 'unique_keys':
      return { query: plane.record }
    case 'repeated_keys':
      return { queryPairs: plane.pairs }
    default:
      return assertNever(plane, 'LosslessQueryPlane')
  }
}
