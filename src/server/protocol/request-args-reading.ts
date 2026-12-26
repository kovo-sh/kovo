/**
 * The arguments that name a request's object, with every numeral a double cannot carry kept as it crossed the wire.
 * `JSON.parse` reads the ids `9007199254740992` and `9007199254740993` as one number, so two requests for different
 * objects would compare equal. The codecs decode the request a second time with those numerals sent as text; where the
 * two decodes hold a number and a string, the string is the exact spelling. Pure: zero I/O.
 */
import { assertNever } from '../../shared/run-status.ts'
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { isRecord } from './codecs/rest.ts'
import { decodeRequestArgsMeta } from './operation-args.ts'
import { decodeProtocolRequest } from './operation-ir.ts'
import type { DecodedRequest, ProtocolRequestInput } from './operation-types.ts'
import { parseBoundedWireJson } from './wire-payload.ts'

type Args = Readonly<Record<string, unknown>>

export type RequestArgsReading =
  /** Every argument is exactly what the request sent. */
  | { readonly kind: 'complete'; readonly args: Args }
  /** `exact`: the wire text of each number in `args` that a double may round, by its JSON Pointer into `args`. */
  | {
      readonly kind: 'lossy_numerals'
      readonly args: Args
      readonly exact: ReadonlyMap<string, string>
    }
  /** The host cannot read the arguments in full, or cannot tell which number was sent. */
  | { readonly kind: 'undecodable' }

const UNDECODABLE: RequestArgsReading = Object.freeze({ kind: 'undecodable' })

/** The slot a JSON array or scalar root of a REST body is compared under; never a decoded field of its own. */
const DOCUMENT_SLOT = '$body'

/** The JSON Pointer of one member of the value at `pointer`. */
export const childPointer = (pointer: string, key: string | number): string =>
  `${pointer}/${String(key).replaceAll('~', '~0').replaceAll('/', '~1')}`

const pastSafeRange = (n: number): boolean => Math.abs(n) > Number.MAX_SAFE_INTEGER

/** A double may stand for another numeral than this one (JSON and GraphQL share the number grammar). */
function outgrowsDouble(numeral: string): boolean {
  if (pastSafeRange(Number(numeral))) return true
  const wire = parseWireJsonText(numeral)
  return wire.kind !== 'unique' || wire.exactNumerals.size > 0
}

/** One string or number token of a valid JSON text; nothing else in it holds a quote or a digit. */
// @syntactic-regex: rfc RFC 8259 6-7 — string and number tokens of an already validated JSON text
const JSON_SCALAR_TOKEN_RE = /"[^"\\]*(?:\\.[^"\\]*)*"|-?\d[\d.eE+-]*/g

/** `text` is one valid JSON document. A string that embeds a document (WS frame, GraphQL variables) is respelled too. */
function respellJson(text: string, isGraphql: boolean): string {
  // @syntactic-regex: rfc RFC 8259 6-7 — the token grammar above
  return text.replace(JSON_SCALAR_TOKEN_RE, token => {
    if (!token.startsWith('"')) return outgrowsDouble(token) ? `"${token}"` : token
    if (!token.includes('{') && !token.includes('[')) return token
    return JSON.stringify(respell(JSON.parse(token) as string, isGraphql))
  })
}

function respellGraphql(source: string): string {
  const doc = parseGraphqlExecutableDocument(source, null)
  if (!doc.ok) return source
  let out = ''
  let from = 0
  for (const { kind, start, end, value } of doc.tokens) {
    if ((kind !== 'int' && kind !== 'float') || !outgrowsDouble(value)) continue
    out += `${source.slice(from, start)}"${value}"`
    from = end
  }
  return out + source.slice(from)
}

/** One wire text with its numerals respelled; text of a grammar that types no number is returned unchanged. */
function respell(text: string, isGraphql: boolean): string {
  const body = parseBoundedWireJson(text)
  if (body.kind === 'json_unique') return respellJson(body.rawText, isGraphql)
  return body.kind === 'text' && isGraphql ? respellGraphql(text) : text
}

/** The same request, its numerals respelled. A REST query value is already text, so its query stays as sent. */
function respelledRequest(
  req: ProtocolRequestInput,
  decoded: DecodedRequest,
): ProtocolRequestInput {
  const isGraphql = decoded.transport === 'graphql'
  const body = typeof req.body === 'string' ? respell(req.body, isGraphql) : req.body
  if (decoded.transport === 'rest') return { ...req, body }
  const respelledPairs = (pairs: Iterable<readonly [string, string]>) =>
    [...pairs].map(([k, v]): [string, string] => [k, respell(v, isGraphql)])
  const [target = ''] = req.path.split('#')
  const cut = target.indexOf('?')
  const path =
    cut < 0
      ? target
      : `${target.slice(0, cut)}?${new URLSearchParams(
          respelledPairs(new URLSearchParams(target.slice(cut + 1))),
        )}`
  const query = req.query && Object.fromEntries(respelledPairs(Object.entries(req.query)))
  return { ...req, path, body, ...(query ? { query } : {}) }
}

/** The decoded arguments naming the object; `null`: the request was not read in full. */
function objectArgs(req: ProtocolRequestInput, decoded: DecodedRequest): Args | null {
  if (decoded.transport !== 'rest') {
    const meta = decodeRequestArgsMeta(req, decoded)
    return meta.decodeSucceeded ? meta.args : null
  }
  // The codec keeps only fields in `args`: any other body would look like an empty request.
  const { args, bodyRead } = decoded
  switch (bodyRead.kind) {
    case 'none':
    case 'fields':
      return args
    case 'document':
      return { ...args, [DOCUMENT_SLOT]: bodyRead.value }
    case 'unread':
      return null
    default:
      return assertNever(bodyRead, 'RestBodyRead')
  }
}

/**
 * Each number of `args` that `respelled` holds as text, by pointer. `null`: the two decodes differ in shape, or a number
 * past the safe range came through a carrier that is not respelled (a Socket.IO packet, a multipart field).
 */
function exactNumeralsOf(args: Args, respelled: Args): ReadonlyMap<string, string> | null {
  const exact = new Map<string, string>()
  const pending: { value: unknown; twin: unknown; pointer: string }[] = [
    { value: args, twin: respelled, pointer: '' },
  ]
  for (let at = pending.pop(); at !== undefined; at = pending.pop()) {
    const { value, twin, pointer } = at
    if (typeof value === 'number') {
      if (typeof twin === 'string') exact.set(pointer, twin)
      else if (value !== twin || pastSafeRange(value)) return null
    } else if (Array.isArray(value)) {
      if (!Array.isArray(twin) || value.length !== twin.length) return null
      for (const [i, v] of value.entries())
        pending.push({ value: v, twin: twin[i], pointer: childPointer(pointer, i) })
    } else if (isRecord(value)) {
      const keys = Object.keys(value)
      if (!isRecord(twin) || keys.length !== Object.keys(twin).length) return null
      for (const k of keys) {
        if (!Object.hasOwn(twin, k)) return null
        pending.push({ value: value[k], twin: twin[k], pointer: childPointer(pointer, k) })
      }
    }
  }
  return exact
}

export function readRequestArgs(
  req: ProtocolRequestInput,
  decoded: DecodedRequest,
): RequestArgsReading {
  const args = objectArgs(req, decoded)
  if (args === null) return UNDECODABLE
  const again = respelledRequest(req, decoded)
  const respelled = objectArgs(again, decodeProtocolRequest(again))
  const exact = respelled === null ? null : exactNumeralsOf(args, respelled)
  if (exact === null) return UNDECODABLE
  return exact.size === 0 ? { kind: 'complete', args } : { kind: 'lossy_numerals', args, exact }
}
