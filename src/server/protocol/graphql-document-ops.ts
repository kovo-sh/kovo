/** SL2-04 SL2-04: the ONE GraphQL operation-kind view for the boundary and oracle planes (token parser, not regex). */
import { hasMediaType } from '../core/http/header-read.ts'
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { parseGraphqlDocument } from './codecs/graphql.ts'
import { decodeProtocolRequest, inspectGraphqlRequestSlots } from './operation-ir.ts'
import { decodeFormFields, isOversizedMultipart, parseMultipartFields } from './codecs/rest.ts'
import { lowerHeaders, toRequestView } from './operation-args.ts'
import type { ProtocolRequestInput, RequestStateEffect } from './operation-types.ts'
import { isRecord } from './wire-error.ts'
import { jsonReadingsOf, wireBodyOf } from './wire-payload.ts'

/** Every operation parses as a `query`, and a named operation must exist. */
function docIsRead(query: string, name: string | null): boolean {
  const doc = parseGraphqlDocument(query)
  return (
    !!doc &&
    doc.ops.length > 0 &&
    doc.ops.every(op => op.kind === 'query') &&
    (name === null || doc.ops.some(op => op.name === name))
  )
}

function envIsRead(env: unknown): boolean {
  if (
    !isRecord(env) ||
    env.mutation !== undefined ||
    env.subscription !== undefined ||
    typeof env.query !== 'string'
  )
    return false
  const { operationName: name, variables } = env
  if ((name != null && typeof name !== 'string') || (variables != null && !isRecord(variables)))
    return false
  return docIsRead(env.query, typeof name === 'string' && name ? name : null)
}

const jsonIsRead = (value: unknown): boolean =>
  Array.isArray(value) ? value.length > 0 && value.every(envIsRead) : envIsRead(value)

/** A selection set never opens with a string or list token: such text is a (malformed) JSON document. */
const opensAsJson = (text: string): boolean => /^\s*(?:\[|\{\s*")/.test(text)

/** Read-only envelope, non-empty batch, or raw document; opaque/malformed/oversized/persisted-only fails closed. */
function isReadOnlyGraphqlPayload(text: string): boolean {
  const readings = jsonReadingsOf(wireBodyOf(text))
  if (readings.length === 0) return !opensAsJson(text) && docIsRead(text, null)
  // A repeated key has two readings, and a server may run either document: no single read-only one.
  return readings.length === 1 && jsonIsRead(readings[0])
}

/**
 * c60-79ae91156f: the ONE read-only GraphQL `POST` verdict for the boundary and oracle planes. The protocol codec reads
 * the whole request (path + URL `?query=` / `?extensions=` / `?operationName=` carriers + headers + body), so a read
 * body beside a conflicting URL carrier is never read-only; the token parser additionally holds the body strictly
 * (unbalanced / oversized / ambiguous documents fail closed). A non-envelope body the codec leaves on REST is re-read
 * as a raw `application/graphql` document, so every URL carrier still folds against the body it rides beside.
 */
export function isReadOnlyGraphqlPost(
  req: Omit<ProtocolRequestInput, 'method' | 'body'> & {
    readonly body: string | null | undefined
  },
): boolean {
  const { body } = req
  if (typeof body !== 'string' || !isReadOnlyGraphqlPayload(body)) return false
  const decoded = decodeProtocolRequest({ ...req, method: 'POST', body })
  if (decoded.transport === 'graphql') return decoded.isReadOperation
  if (decoded.transport !== 'rest') return false
  const headers = { ...lowerHeaders(req.headers), 'content-type': 'application/graphql' }
  const raw = decodeProtocolRequest({ ...req, method: 'POST', headers, body })
  return raw.transport === 'graphql' && raw.isReadOperation
}

/**
 * c60-dcb4c49ebf: the state effect of one `POST` over the whole wire request. A verified read-only GraphQL request
 * (`isReadOnlyGraphqlPost`) reads; a read-only GraphQL body the whole request does not keep a read (a conflicting URL
 * carrier, a codec truncation) is `unknown`, and so is a body that repeats a key (c60-59a598eac0: it may carry a GraphQL
 * read whatever transport it decoded as). Length never decides: a body past the codec's parse bound, or a document past
 * the parser's, is typed from its whole wire value (`wholeValueEffect`).
 */
export function graphqlPostStateEffect(
  req: Omit<ProtocolRequestInput, 'method' | 'body'> & { readonly body: string },
): RequestStateEffect {
  if (isReadOnlyGraphqlPost(req)) return 'read'
  if (isReadOnlyGraphqlPayload(req.body)) return 'unknown'
  const wire = { ...req, method: 'POST' }
  const { fidelity } = decodeProtocolRequest(wire)
  if (fidelity.kind === 'opaque') {
    if (fidelity.reason === 'json_duplicate_key') return 'unknown'
    if (fidelity.reason === 'oversized_body') return oversizedPostEffect(wire, req.body)
  }
  const effect = decodedPostEffect(wire)
  if (effect !== 'unknown') return effect
  // Only a document past the parser's bound is typed from its value. A URL carrier conflict or a persisted id stays open:
  // the value alone drops the reading of the wire text (a raw `application/graphql` body beside a URL read).
  if (fidelity.kind !== 'opaque' || fidelity.reason !== 'graphql_truncated') return 'unknown'
  const whole = parseWireJsonText(req.body.trim())
  // A JSON string is one opaque value: decoding its content would type a body no server reads (a URL read runs instead).
  return whole.kind === 'unique' && typeof whole.value !== 'string'
    ? wholeValueEffect(wire, whole.value)
    : 'unknown'
}

/** A `POST` that is no verified read: only a GraphQL decode without a proven write slot leaves its effect open. */
function decodedPostEffect(wire: ProtocolRequestInput): RequestStateEffect {
  if (decodeProtocolRequest(wire).transport !== 'graphql') return 'write'
  const writes = (inspectGraphqlRequestSlots(wire) ?? []).some(
    slot => !slot.truncated && (slot.type === 'mutation' || slot.type === 'subscription'),
  )
  return writes ? 'write' : 'unknown'
}

/**
 * A body past the codec's parse bound. Text no reader here can type (past the wire-JSON ceiling, no JSON) stays `unknown`,
 * never `read`, and no caller may credit it: it is no proven write, no readback, and no proof that a create added no row.
 */
function oversizedPostEffect(wire: ProtocolRequestInput, text: string): RequestStateEffect {
  // A raw `application/graphql` body is its text, never its JSON value: as beside its short twin (an empty JSON string is no
  // document either), a URL carrier leaves the effect open.
  if (
    hasMediaType(wire.headers, 'application/graphql') &&
    decodedPostEffect({ ...wire, body: '""' }) === 'unknown'
  )
    return 'unknown'
  // A multipart upload is typed by the fields that carry its GraphQL: the sole `operations` part, or the form itself.
  const view = toRequestView(wire)
  const fields = isOversizedMultipart(view) ? parseMultipartFields(view) : null
  const operations = fields === null ? [] : fields.filter(([name]) => name === 'operations')
  if (fields !== null && operations.length !== 1)
    return wholeValueEffect(wire, decodeFormFields(fields, null).fields)
  const whole = parseWireJsonText((operations[0]?.[1] ?? text).trim())
  switch (whole.kind) {
    case 'unique':
      return wholeValueEffect(wire, whole.value)
    case 'duplicate_key':
      return 'unknown'
    case 'invalid_or_truncated':
      return whole.reason !== 'budget_exceeded' && opensAsJson(text) ? 'write' : 'unknown'
  }
}

/**
 * pmr-4b2c1d9debb5: the whole JSON value is typed as its short twin is: a REST write or a GraphQL mutation still writes,
 * and a GraphQL read stays `unknown`. A document past the parser's own bound is typed by its outline (`documentOutline`).
 */
function wholeValueEffect(wire: ProtocolRequestInput, value: unknown): RequestStateEffect {
  if (jsonIsRead(value)) return 'unknown'
  const effect = decodedPostEffect({ ...wire, body: value })
  if (effect !== 'unknown') return effect
  const outlined = Array.isArray(value) ? value.map(outlinedEnv) : outlinedEnv(value)
  return decodedPostEffect({ ...wire, body: outlined })
}

const outlinedEnv = (env: unknown): unknown =>
  isRecord(env) && typeof env.query === 'string'
    ? { ...env, query: documentOutline(env.query) }
    : env

/** Index past the string or block string that opens at `at` (`-1`: it never closes). */
function stringEnd(source: string, at: number): number {
  const quote = source.startsWith('"""', at) ? '"""' : '"'
  for (let i = at + quote.length; i < source.length; i += 1) {
    if (source.startsWith(quote, i)) return i + quote.length
    if (source[i] !== '\\') continue
    // A block string escapes only its own delimiter; any other backslash there is a plain character.
    if (quote === '"') i += 1
    else if (source.startsWith(quote, i + 1)) i += quote.length
  }
  return -1
}

const isDigit = (c: string): boolean => c >= '0' && c <= '9'
const isNameChar = (c: string): boolean =>
  isDigit(c) || c === '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
const isIgnored = (c: string): boolean => c === ',' || c === '\ufeff' || c.trim() === ''

/**
 * Whether `c` may follow `prev` (the last significant character) directly inside a selection set, outside any argument
 * list. GraphQL 2.8 writes only names, `:` before a name, `...`, `@`, `(` and nested sets there: a string, list, number,
 * variable or operator, an empty set, or an alias of a set (`{status:{...}}`) is a structured filter, no document.
 */
function selectionAdmits(prev: string, c: string, startsToken: boolean): boolean {
  if (prev === ':' || prev === '@') return isNameChar(c) && !isDigit(c)
  if (c === '{' || c === '(') return prev !== '{' && (c === '{' || isNameChar(prev))
  if (c === '}') return prev !== '{'
  if (isNameChar(c)) return !(startsToken && isDigit(c))
  return c === ':' ? isNameChar(prev) : c === '.' || c === '@'
}

/**
 * R3-05: a document past the parser's own bound hid its operations. The outline keeps every definition head (kind, name,
 * order) and empties each selection set, argument list, string and comment, so the ONE parser still types and selects the
 * operation. A run of ignored characters (GraphQL 2.1.7: whitespace, line ends, BOM, commas) and comments between tokens
 * is one space. Text the grammar never admits is no executable document (`''`), as the parser finds at any smaller size:
 * an open string or bracket, no selection set, or a selection set that holds anything else (`selectionAdmits`), so a long
 * REST `query` term or filter object stays REST.
 */
function documentOutline(source: string): string {
  let out = ''
  // `out` ends in a space (kept beside it: reading the end of a growing string copies it each time).
  let spaced = false
  const add = (text: string): void => {
    if (text === ' ' && spaced) return
    out += text
    spaced = text.endsWith(' ')
  }
  // Open selection sets, and the brackets open inside the current argument list (it holds any value).
  let sets = 0
  let args = 0
  let prev = ''
  let i = 0
  while (i < source.length) {
    const c = source[i]!
    if (c === '#') {
      while (i < source.length && source[i] !== '\n' && source[i] !== '\r') i += 1
      if (sets + args === 0) add(' ')
      continue
    }
    if (isIgnored(c)) {
      if (sets + args === 0) add(' ')
      i += 1
      continue
    }
    const startsToken = i === 0 || !isNameChar(source[i - 1]!)
    if (sets > 0 && args === 0 && !selectionAdmits(prev, c, startsToken)) return ''
    prev = c
    if (c === '"') {
      i = stringEnd(source, i)
      if (i < 0) return ''
      if (sets + args === 0) add('"" ')
      continue
    }
    if (args > 0) {
      if (c === '(' || c === '[' || c === '{') args += 1
      else if (c === ')' || c === ']' || c === '}') args -= 1
    } else if (c === '(') {
      if (sets === 0) add(' ')
      args = 1
    } else if (c === '{') {
      if (sets === 0) add('{ a }')
      sets += 1
    } else if (c === '}') {
      if (sets === 0) return ''
      sets -= 1
    } else if (sets === 0) add(c)
    i += 1
  }
  return sets + args === 0 && out.includes('{') ? out : ''
}
