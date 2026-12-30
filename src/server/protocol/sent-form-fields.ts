/**
 * The decoded text fields of one request's form body, urlencoded or multipart, for a reader that matches them against what
 * source or a spec declared. Values leave this module, so a caller keeps them in memory and never logs them. Pure: zero I/O.
 */
import { hasMediaType } from '../core/http/header-read.ts'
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

/** Every text field, a repeated one once per value (`[]`: no form body, or one the host could not read). */
export function sentFormFieldsOf(req: FormCarrier): Field[] {
  const { headers = {}, multipartParts } = req
  if (multipartParts !== undefined)
    return multipartParts.flatMap(({ name, value, filename }): Field[] =>
      value === undefined || filename !== undefined ? [] : [[name, value]],
    )
  const isForm =
    hasMediaType(headers, 'application/x-www-form-urlencoded') ||
    hasMediaType(headers, 'multipart/form-data')
  if (!isForm) return []
  const body =
    req.bodyBase64 === undefined
      ? (req.body ?? '')
      : (wireBodyTextOf(Buffer.from(req.bodyBase64, 'base64')) ?? '')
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
