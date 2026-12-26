/**
 * One {@link RequestArgsReading} as the arguments corroboration compares: a number a double may round is replaced by its
 * wire text in a slot of its own, so two adjacent 64-bit ids never name one object, and neither does the string id of
 * the same digits (a server reading doubles tells those apart). Pure: zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { childPointer, type RequestArgsReading } from '../../protocol/request-args-reading.ts'

type Args = Readonly<Record<string, unknown>>

/** Names the slot of a verbatim numeral; its one member is the scalar every leaf walk reads. */
const NUMERAL_SLOT = '$numeral'

/** `null`: the request names no provable object (fail closed). */
export function exactObjectArgs(reading: RequestArgsReading): Args | null {
  switch (reading.kind) {
    case 'complete':
      return reading.args
    case 'lossy_numerals':
      return withExactMembers(reading.args, '', reading.exact)
    case 'undecodable':
      return null
    default:
      return assertNever(reading, 'RequestArgsReading')
  }
}

const withExactMembers = (
  record: object,
  pointer: string,
  exact: ReadonlyMap<string, string>,
): Args =>
  Object.fromEntries(
    Object.entries(record).map(([k, v]) => [k, withExact(v, childPointer(pointer, k), exact)]),
  )

function withExact(value: unknown, pointer: string, exact: ReadonlyMap<string, string>): unknown {
  const text = exact.get(pointer)
  if (text !== undefined) return { [NUMERAL_SLOT]: text }
  if (Array.isArray(value))
    return value.map((v, i) => withExact(v, childPointer(pointer, i), exact))
  return value === null || typeof value !== 'object'
    ? value
    : withExactMembers(value, pointer, exact)
}
