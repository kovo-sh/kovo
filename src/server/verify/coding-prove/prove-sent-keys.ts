/**
 * `sent:[…]` key projection of one recorded prove exchange (`layer: verify`) for rejection diagnostics: the query
 * parameter names, then the request body's top-level field NAMES (never values, so tokens and secrets stay out).
 *
 * Body names come from one structural source per carrier: the host-parsed JSON object keys; else the byte transport's
 * recorded multipart part names; else the shared wire codec (`decodeWireEnvelope`) decoding an
 * `application/x-www-form-urlencoded` or `multipart/form-data` text body by its `content-type` framing.
 */
import { decodeWireEnvelope } from '../../protocol/slot-codec.ts'
import type { WireEnvelopeFormat } from '../../protocol/slot-codec.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { replayProveWireBody } from './prove-wire-body.ts'

/** Wire-codec body formats whose top-level body slots are named form fields. */
const NAMES_FORM_FIELDS: Readonly<Record<WireEnvelopeFormat, boolean>> = {
  'form-urlencoded': true,
  multipart: true,
  json: false,
  jsonrpc: false,
  'graphql-json': false,
  'graphql-raw': false,
  'next-flight-array': false,
  'next-flight-multipart': false,
  'trpc-json': false,
  'trpc-superjson': false,
  'trpc-batch': false,
  empty: false,
}

const isPlainObject = (v: unknown): v is object =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Top-level form field names of a form-urlencoded / multipart text body (a repeated field is named once). */
function formFieldNamesOf(ex: RecordedProveExchange): string[] {
  if (!ex.requestBody) return []
  const tree = decodeWireEnvelope({
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders,
    body: ex.requestBody,
  })
  if (!NAMES_FORM_FIELDS[tree.format]) return []
  return [...new Set((tree.nodes.get('body')?.children ?? []).map(slot => slot.name))]
}

/** Request body field names: JSON object keys, else multipart part names, else decoded form field names. */
function bodyKeysOf(ex: RecordedProveExchange): string[] {
  if (isPlainObject(ex.requestJson)) return Object.keys(ex.requestJson)
  if (ex.requestJson !== undefined) return []
  const parts = replayProveWireBody(ex).multipartParts
  return parts ? [...new Set(parts.map(p => p.name))] : formFieldNamesOf(ex)
}

/** Query parameter names then request body field names (values are never projected). */
export function sentKeysOf(ex: RecordedProveExchange): string[] {
  return [...Object.keys(ex.query), ...bodyKeysOf(ex)]
}
