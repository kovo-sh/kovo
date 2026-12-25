/**
 * `sent:[…]` key projection of one recorded prove exchange (`layer: verify`) for rejection diagnostics: the query
 * parameter names, then the request body's top-level field NAMES (never values, so tokens and secrets stay out).
 *
 * Body names come from one structural source per carrier: the host-parsed JSON object keys; else the byte transport's
 * recorded multipart part names; else the text body by its `content-type`: `URLSearchParams` for
 * `application/x-www-form-urlencoded`, the shared RFC 2046 decoder (`decodeMultipartEnvelope`) for `multipart/form-data`.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'

const isPlainObject = (v: unknown): v is object =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Top-level form field names of a form-urlencoded / multipart text body (a repeated field is named once). */
function formFieldNamesOf(ex: RecordedProveExchange): string[] {
  const { requestBody: body, requestHeaders: headers } = ex
  if (!body) return []
  if (hasMediaType(headers, 'application/x-www-form-urlencoded')) {
    return [...new Set(new URLSearchParams(body).keys())]
  }
  const contentType = headerCI(headers, 'content-type')
  const multipart = contentType
    ? hasMediaType(headers, 'multipart/form-data')
    : body.trimStart().startsWith('--')
  const parts = multipart ? decodeMultipartEnvelope(contentType, body)?.parts : undefined
  return [...new Set((parts ?? []).flatMap(p => (p.name === null ? [] : [p.name])))]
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
