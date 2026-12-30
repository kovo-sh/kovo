/**
 * The decoded fields of one request's body, a form's or a JSON object's top-level scalars, for a reader that matches them against what
 * source or a spec declared. Values leave this module, so a caller keeps them in memory and never logs them. Pure: zero I/O.
 */
import { hasMediaType, headerCI, type HeaderBag } from '../core/http/header-read.ts'
import { creditReading, parseWireJsonText } from '../core/json/wire-json.ts'
import type { RuntimeHttpRequest } from '../core/ports/kovo-scan-runtime-http.ts'
import { decodeRestRequest } from './codecs/rest.ts'
import { toRequestView } from './operation-args.ts'
import { wireBodyTextOf } from './request-body-encoder.ts'
import { queryPlaneOf } from './wire-payload.ts'

/** Where a request's body rides: as text, as bytes, or as structured multipart parts. */
export type FormCarrier = Pick<
  RuntimeHttpRequest,
  'headers' | 'body' | 'bodyBase64' | 'multipartParts'
>

type Field = readonly [name: string, value: string]

/** Whether the request declares a JSON body: `application/json`, or any `+json` type. */
const isJsonBody = (headers: HeaderBag): boolean => {
  const media = (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase()
  return media === 'application/json' || media.endsWith('+json')
}

/** The top-level string and integer members of a JSON object (`[]`: any other document, or one with a repeated key). */
function jsonFieldsOf(text: string): Field[] {
  const value = creditReading(parseWireJsonText(text))?.value
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return []
  return Object.entries(value).flatMap(([name, v]: [string, unknown]): Field[] =>
    typeof v === 'string' || Number.isSafeInteger(v) ? [[name, String(v)]] : [],
  )
}

/** Every form text field, a repeated one once per value, or top-level JSON scalar (`[]`: no such body, or an unreadable one). */
export function sentFormFieldsOf(req: FormCarrier): Field[] {
  const { headers = {}, multipartParts } = req
  if (multipartParts !== undefined)
    return multipartParts.flatMap(({ name, value, filename }): Field[] =>
      value === undefined || filename !== undefined ? [] : [[name, value]],
    )
  const isForm =
    hasMediaType(headers, 'application/x-www-form-urlencoded') ||
    hasMediaType(headers, 'multipart/form-data')
  const isJson = isJsonBody(headers)
  if (!isForm && !isJson) return []
  const body =
    req.bodyBase64 === undefined
      ? (req.body ?? '')
      : (wireBodyTextOf(Buffer.from(req.bodyBase64, 'base64')) ?? '')
  if (isJson) return jsonFieldsOf(body)
  // Decoded beside an empty query, `args` holds the body's own fields alone.
  const view = {
    ...toRequestView({ method: 'POST', path: '/', headers, body }),
    query: queryPlaneOf('exact', []),
  }
  const { args, argSlots } = decodeRestRequest(view)
  const files = new Set(argSlots.filter(s => s.valueType === 'file').map(s => s.name))
  return Object.entries(args)
    .filter(([name]) => !files.has(name))
    .flatMap(([name, value]) =>
      [value].flat().flatMap((v): Field[] => (typeof v === 'string' ? [[name, v]] : [])),
    )
}
