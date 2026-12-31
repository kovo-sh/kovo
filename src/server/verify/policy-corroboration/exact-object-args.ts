/**
 * One {@link RequestArgsReading} as the arguments corroboration compares: a number a double may round is replaced by its
 * wire text in a slot of its own, so two adjacent 64-bit ids never name one object, and neither does the string id of
 * the same digits (a server reading doubles tells those apart). A reply is read the same way, so an id a request sent and
 * the id its answer shows still compare. Pure: zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { jsonPathLeaves } from '../../kernel/support/response-leaves.ts'
import { childPointer, type RequestArgsReading } from '../../protocol/request-args-reading.ts'

type Args = Readonly<Record<string, unknown>>

/** Names the slot of a verbatim numeral; its one member is the scalar every leaf walk reads. */
export const NUMERAL_SLOT = '$numeral'

/** `null`: the request names no provable object (fail closed). */
export function exactObjectArgs(reading: RequestArgsReading): Args | null {
  switch (reading.kind) {
    case 'complete':
      return reading.args
    case 'lossy_numerals':
      return mapMembers(reading.args, '', (n, at) => {
        const text = reading.exact.get(at)
        return text === undefined ? n : { [NUMERAL_SLOT]: text }
      })
    case 'undecodable':
      return null
    default:
      return assertNever(reading, 'RequestArgsReading')
  }
}

/**
 * The arguments of an {@link exactObjectArgs} record by slot path, case-folded, each as every value a server may read
 * there: a numeral as sent, and as the double it rounds to. `null`: past the registered JSON walk budget.
 */
export function argumentReadingsOf(args: unknown): ReadonlyMap<string, readonly string[]> | null {
  const leaves = jsonPathLeaves(args)
  if (leaves === null) return null
  const suffix = `.${NUMERAL_SLOT}`
  return new Map(
    [...leaves].map(([path, text]) =>
      path.endsWith(suffix)
        ? [path.slice(0, -suffix.length), [text, String(Number(text))]]
        : [path, [text]],
    ),
  )
}

/**
 * The scalar leaves of a decoded JSON reply whose numbers are spelled as `body` sent them. `null`: a number past the
 * safe range whose wire text is not recorded, an undecoded body with no one JSON reading (a repeated key), or a reply
 * past the registered JSON walk budget.
 */
export function exactReplyLeaves(
  json: unknown,
  body: string | undefined,
): ReadonlyMap<string, string> | null {
  const wire = parseWireJsonText(body?.trim() ?? '')
  const isSpelled = wire.kind === 'unique'
  let isExact = true
  const spelled = mapNumbers(isSpelled && json === undefined ? wire.value : json, '', (n, at) => {
    const text = isSpelled ? wire.exactNumerals.get(at) : undefined
    if (text !== undefined && Number(text) === n) return text
    if (!isSpelled && Math.abs(n) > Number.MAX_SAFE_INTEGER) isExact = false
    return n
  })
  return isExact ? jsonPathLeaves(spelled) : null
}

type SpellNumber = (value: number, pointer: string) => unknown

const mapMembers = (record: object, pointer: string, spell: SpellNumber): Args =>
  Object.fromEntries(
    Object.entries(record).map(([k, v]) => [k, mapNumbers(v, childPointer(pointer, k), spell)]),
  )

/** `value` with each number replaced by what `spell` returns for it and its JSON Pointer. */
function mapNumbers(value: unknown, pointer: string, spell: SpellNumber): unknown {
  if (typeof value === 'number') return spell(value, pointer)
  if (Array.isArray(value))
    return value.map((v, i) => mapNumbers(v, childPointer(pointer, i), spell))
  return value === null || typeof value !== 'object' ? value : mapMembers(value, pointer, spell)
}
