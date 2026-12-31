/**
 * How a `self_role_grant` write `M` carries its fields (`layer: verify`, host replays only; the untouched C59 kernel
 * judges). The twin must repeat `M` with only the authority field, so the host reads that field off `M`'s own carrier (a
 * JSON document, a urlencoded form or a text-only multipart form) and writes it back in the same one, under the
 * `Content-Type` the wire showed: the kernel compares that header, multipart boundary included. A form is read by the
 * kernel's own decoders, so what they refuse (a repeated field, a file part, a malformed escape) is a named gap here.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { wireMultipartClose, wireMultipartHead } from '../../core/http/multipart-rfc2046.ts'
import { parseStrictJson } from '../../core/scope/policy-strict-json.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import { decodeUrlencodedPlane } from '../../kernel/support/decoded-request-plane.ts'
import { textMultipartOf } from '../../kernel/support/request-plane-diffs.ts'
import { entryIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { multipartBoundaryOf } from '../../protocol/multipart-envelope.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'

type FormCarrier =
  | { readonly kind: 'urlencoded'; readonly name: string; readonly written: string }
  | {
      readonly kind: 'multipart'
      readonly name: string
      readonly written: string
      readonly contentType: string
      readonly boundary: string
    }

/** The carrier of `M`'s authority field and the value written there; `unreadable`: no field-only repeat exists. */
export type SelfGrantCarrier =
  | { readonly kind: 'json'; readonly path: JsonPath; readonly written: unknown }
  | FormCarrier
  | { readonly kind: 'unreadable'; readonly why: string }
export type ReadableCarrier = Exclude<SelfGrantCarrier, { readonly kind: 'unreadable' }>

/** The JSON value at `path` (own properties only). */
export const valueAt = (v: unknown, path: JsonPath): unknown =>
  path.reduce<unknown>(
    (n, k) =>
      n !== null && typeof n === 'object' && Object.hasOwn(n, k)
        ? (n as Record<string, unknown>)[k]
        : undefined,
    v,
  )

/** `ex` was answered with a same-origin page to read next (`302` / `303`, never a sign-in): it may have been accepted. */
export const answeredByRedirect = (ex: RecordedProveExchange): boolean => {
  const { origin, method, status, pathAndQuery, responseHeaders } = ex
  return entryIsPostRedirectGet({ origin, step: { status, method, pathAndQuery, responseHeaders } })
}

const unreadable = (why: string): SelfGrantCarrier => ({ kind: 'unreadable', why })

/** `M`'s carrier, off the wire the run fact log sealed (a multipart boundary is the broker's, never the script's). */
export function selfGrantCarrierOf(
  core: Pick<ProveHostCore, 'evidence'>,
  probe: RecordedProveExchange,
  path: JsonPath,
): SelfGrantCarrier {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const headers = fact?.requestHeaders ?? probe.requestHeaders
  const multipart = hasMediaType(headers, 'multipart/form-data')
  if (!multipart && !hasMediaType(headers, 'application/x-www-form-urlencoded')) {
    if (probe.wireRequestBody !== undefined) return unreadable('M carries a binary body')
    // Strict: a repeated key has no single value the twin could repeat.
    const document = parseStrictJson(probe.requestBody ?? '')
    const written = path.length === 0 ? undefined : valueAt(document, path)
    return written === undefined
      ? unreadable('M carries no single JSON value there')
      : { kind: 'json', path, written }
  }
  const [name] = path
  if (name === undefined || path.length !== 1)
    return unreadable('M is a form, whose fields are flat: name one field')
  const contentType = headerCI(headers, 'content-type') ?? ''
  const text = fact?.rawRequestBody ?? probe.requestBody ?? ''
  const plane = decodeUrlencodedPlane(multipart ? '' : text, 'form')
  const pairs = multipart
    ? (textMultipartOf(contentType, text)?.parts.map(p => [p.name, p.value] as const) ?? null)
    : plane.kind === 'pairs'
      ? plane.pairs
      : null
  if (pairs === null)
    return unreadable('the form M sent holds a file part or has no single reading')
  // Case-folded: a server that folds field names would read two spellings as one repeated field.
  const named = pairs.filter(([k]) => k.toLowerCase() === name.toLowerCase())
  const [field] = named
  if (field === undefined || named.length !== 1 || field[0] !== name)
    return unreadable(`the form M sent carries the field ${named.length} time(s) under that name`)
  const written = field[1]
  if (!multipart) return { kind: 'urlencoded', name, written }
  const boundary = multipartBoundaryOf(contentType, undefined)
  return boundary === null
    ? unreadable('the multipart form M sent declares no boundary')
    : { kind: 'multipart', name, written, contentType, boundary }
}

/** What a field-only write sends: a value in the carrier's own spelling, or the field left out. */
export type FieldWrite =
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'omitted' }

/** `value` inside otherwise-empty objects at `path` (the kernel's field-only shape). */
const onlyField = (path: JsonPath, value: unknown): unknown =>
  path.reduceRight<unknown>((acc, k) => ({ [k]: acc }), value)

/** `M`'s operation (method, URL and script headers) with a body of only that field, in `M`'s own carrier. */
export function fieldOnlyRequest(
  src: RecordedProveExchange,
  carrier: ReadableCarrier,
  write: FieldWrite,
): ProveHttpRequest {
  const base = { method: src.method, url: src.rawRequestUrl, headers: { ...src.rawRequestHeaders } }
  const omitted = write.kind === 'omitted'
  switch (carrier.kind) {
    case 'json': {
      const { path } = carrier
      return {
        ...base,
        json: omitted ? onlyField(path.slice(0, -1), {}) : onlyField(path, write.value),
      }
    }
    case 'urlencoded': {
      const fields = omitted ? [] : [[carrier.name, String(write.value)]]
      return { ...base, body: new URLSearchParams(fields).toString() }
    }
    case 'multipart': {
      const { name, boundary, contentType } = carrier
      const kept = Object.entries(base.headers).filter(([k]) => k.toLowerCase() !== 'content-type')
      const part = omitted
        ? ''
        : `${wireMultipartHead(boundary, { name, contentType: null })}${String(write.value)}\r\n`
      return {
        ...base,
        headers: { ...Object.fromEntries(kept), 'content-type': contentType },
        body: `${part}${wireMultipartClose(boundary)}`,
      }
    }
    default:
      return assertNever(carrier, 'ReadableCarrier')
  }
}

/** A JSON scalar whose text a form can carry without loss: a string, a boolean or a safe integer. */
const formTextOf = (value: unknown): string | null =>
  typeof value === 'string'
    ? value
    : typeof value === 'boolean' || Number.isSafeInteger(value)
      ? String(value)
      : null

/** How `carrier` writes the JSON `value` a self read served (`null`: it has no spelling for it). */
export function spelledIn(carrier: ReadableCarrier, value: unknown): FieldWrite | null {
  if (value === undefined) return null
  if (carrier.kind === 'json') return { kind: 'value', value }
  const text = formTextOf(value)
  return text === null ? null : { kind: 'value', value: text }
}

/**
 * The JSON value the readback must show for `M`'s write. A form carries only text, so a served boolean or integer with
 * that text is the one `M` wrote; anything else is compared with the text itself.
 */
export const readbackExpectationOf = (carrier: ReadableCarrier, served: unknown): unknown =>
  carrier.kind !== 'json' && formTextOf(served) === carrier.written ? served : carrier.written

/**
 * A kernel fact of a multipart hop with the envelope and `Content-Type` the run fact log sealed. The recorded view holds a
 * readable transcript of the parts, which no decoder reads as a form; every other hop is returned as it is.
 */
export function withMultipartWire<F extends RawFactExchangeInput>(
  fact: F,
  ex: Pick<RecordedProveExchange, 'wireRequestBody'>,
  sealed: Pick<RawFactExchangeInput, 'requestHeaders' | 'requestBody'>,
): F {
  if (!ex.wireRequestBody?.multipartParts?.length) return fact
  const type = headerCI(sealed.requestHeaders ?? {}, 'content-type')
  if (!type || typeof sealed.requestBody !== 'string') return fact
  const kept = Object.entries(fact.requestHeaders ?? {}).filter(
    ([k]) => k.toLowerCase() !== 'content-type',
  )
  return {
    ...fact,
    requestHeaders: { ...Object.fromEntries(kept), 'content-type': type },
    requestBody: sealed.requestBody,
  }
}
