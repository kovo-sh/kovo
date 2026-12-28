/** SL2-04 SL2-04: the ONE GraphQL operation-kind view for the boundary and oracle planes (token parser, not regex). */
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { parseGraphqlDocument } from './codecs/graphql.ts'
import { decodeProtocolRequest, inspectGraphqlRequestSlots } from './operation-ir.ts'
import { lowerHeaders } from './operation-args.ts'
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
 * carrier, a codec truncation) is `unknown`; a GraphQL decode writes only through an untruncated mutation / subscription
 * slot (persisted-only, truncated, overflowed or conflicting slots are `unknown`). c60-59a598eac0: a body that repeats a
 * key (`json_duplicate_key`) may carry a GraphQL read whatever transport it decoded as, so it is `unknown`; a body past
 * the codec's parse bound is read whole (`oversizedPostStateEffect`); any other `POST` writes.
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
    if (fidelity.reason === 'oversized_body') return oversizedPostStateEffect(wire, req.body)
  }
  return decodedPostEffect(wire)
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
 * pmr-4b2c1d9debb5: padding never changes what a `POST` does. `unknown` is not fail-closed for every caller (a read
 * veto keeps it, a write credit drops it), so a JSON body past the codec's parse bound is decoded from its
 * whole wire value, as the same body without its padding is: a REST write or a GraphQL mutation still writes. A GraphQL
 * read, or a text no reader here can type, stays `unknown`, never `read`. A document past the parser's own bound is typed
 * by its outline (`documentOutline`).
 */
function oversizedPostStateEffect(wire: ProtocolRequestInput, text: string): RequestStateEffect {
  const whole = parseWireJsonText(text.trim())
  switch (whole.kind) {
    case 'unique': {
      const { value } = whole
      if (jsonIsRead(value)) return 'unknown'
      const effect = decodedPostEffect({ ...wire, body: value })
      if (effect !== 'unknown') return effect
      const outlined = Array.isArray(value) ? value.map(outlinedEnv) : outlinedEnv(value)
      return decodedPostEffect({ ...wire, body: outlined })
    }
    case 'duplicate_key':
      return 'unknown'
    case 'invalid_or_truncated':
      return whole.reason !== 'budget_exceeded' && opensAsJson(text) ? 'write' : 'unknown'
  }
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

/**
 * R3-05: padding inside a document past the parser's own bound hid its operations too. The outline keeps every
 * definition head (kind, name, order) and empties each selection set, argument list, string and comment, so the ONE
 * parser still types and selects the operation. A run of ignored characters (GraphQL 2.1.7: whitespace, line ends, BOM,
 * commas) and comments between tokens is one space. Text with an open string or bracket, or without a selection set, is no
 * executable document (`''`): a long REST `query` term.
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
  let depth = 0
  let i = 0
  while (i < source.length) {
    const c = source[i]!
    if (c === '"') {
      i = stringEnd(source, i)
      if (i < 0) return ''
      if (depth === 0) add('"" ')
      continue
    }
    if (c === '#') {
      while (i < source.length && source[i] !== '\n' && source[i] !== '\r') i += 1
      if (depth === 0) add(' ')
      continue
    }
    if (c === '{' || c === '(' || c === '[') {
      if (depth === 0) add(c === '{' ? '{ a }' : ' ')
      depth += 1
    } else if (c === '}' || c === ')' || c === ']') {
      depth -= 1
      if (depth < 0) return ''
    } else if (depth === 0) add(c === ',' || c.trim() === '' ? ' ' : c)
    i += 1
  }
  return depth === 0 && out.includes('{') ? out : ''
}
