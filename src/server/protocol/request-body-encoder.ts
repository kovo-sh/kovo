/**
 * THE request carrier encoder shared by `kovo.http` (`prove-sandbox-api.ts`) and every host-built prove
 * arm, so both speak one wire contract:
 *   - exactly one body carrier (`json` | `form` | `multipart` | `body` | `bodyBase64`); a second carrier, a
 *     non-JSON-serializable value, or a nested `form` value is a `RequestCarrierError` (never a silent fallback);
 *   - `query` records URL-encode scalars, repeat scalar arrays, and JSON-encode object / non-scalar-array values (the
 *     GET carrier of a tRPC `input` or a GraphQL `variables` document); functions / symbols fail closed;
 *   - binary carriers (`multipart`, `bodyBase64`, byte `body`) are projected by the caller-injected `binary` codec
 *     (the verify layer owns byte custody; this core module stays pure).
 * A host-bound field (the CSRF carrier) is spliced into the encoded text (`appendFormField`, `fillFormFields`,
 * `appendJsonMember`): the sender's own bytes are never parsed and re-serialized.
 * Pure, sync, zero I/O.
 */

import { brandAcrossModuleCopies } from '../core/js/module-copy-brand.ts'
import { safeJsonParse } from '../core/ports/store-primitives.ts'

export const REQUEST_BODY_CARRIERS = ['json', 'form', 'multipart', 'body', 'bodyBase64'] as const
export type RequestBodyCarrier = (typeof REQUEST_BODY_CARRIERS)[number]

/** Structured carrier refusal: `problem` names the offending key (never its value). */
export class RequestCarrierError extends TypeError {
  static {
    brandAcrossModuleCopies(this, 'RequestCarrierError')
  }
  readonly problem: string
  constructor(problem: string) {
    super(problem)
    this.name = 'RequestCarrierError'
    this.problem = problem
  }
}

/** Content-type contract of a binary projection: `null` drops any content type (the byte transport owns the
 *  multipart boundary); `force` replaces a script content type. */
interface BinaryCarrierContentType {
  readonly contentType: string | null
  readonly force: boolean
}

/** A binary carrier's projection: a text body (text transport) or a structured wire body (byte transport). */
export type BinaryCarrierProjection<W> =
  | (BinaryCarrierContentType & { readonly kind: 'text'; readonly text: string })
  | (BinaryCarrierContentType & { readonly kind: 'wire'; readonly wire: W })

/** Carriers only the injected `binary` codec may project (a byte `body` is detected by `ArrayBuffer.isView`). */
const BINARY_ONLY_CARRIERS = ['multipart', 'bodyBase64'] as const

export interface RequestBodyEncodeOptions<W> {
  /** Binary carrier codec; `undefined` when the request carries none. */
  readonly binary: (
    raw: Readonly<Record<string, unknown>>,
  ) => BinaryCarrierProjection<W> | undefined
  /** Resolve a `URLSearchParams`-like carrier (e.g. a sandbox-realm shim) to host params. */
  readonly searchParams?: (value: unknown) => URLSearchParams | undefined
  /** `true`: `json` is serialized here; `false`: the caller keeps `json` structured. Both refuse what `body` refuses. */
  readonly serializeJson: boolean
}

type Primitive = string | number | boolean | bigint

function isPrimitive(v: unknown): v is Primitive {
  return (
    typeof v === 'string' ||
    typeof v === 'number' ||
    typeof v === 'boolean' ||
    typeof v === 'bigint'
  )
}

function isRecordLike(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function isSet(raw: Readonly<Record<string, unknown>>, key: string): boolean {
  return raw[key] !== undefined && raw[key] !== null
}

function defaultSearchParams(v: unknown): URLSearchParams | undefined {
  return v instanceof URLSearchParams ? v : undefined
}

/** Exact JSON text; functions, symbols, bigints, non-finite numbers, array holes and cycles fail closed. */
export function strictJsonText(value: unknown, field: string): string {
  let text: string | undefined
  try {
    text = JSON.stringify(value, function (this: unknown, _k: string, v: unknown) {
      if (typeof v === 'function' || typeof v === 'symbol' || typeof v === 'bigint') {
        throw new RequestCarrierError(`"${field}" holds a non-JSON ${typeof v} value`)
      }
      if (typeof v === 'number' && !Number.isFinite(v)) {
        throw new RequestCarrierError(`"${field}" holds a non-finite number`)
      }
      if (v === undefined && Array.isArray(this)) {
        throw new RequestCarrierError(`"${field}" holds an undefined array element`)
      }
      return v
    })
  } catch (err) {
    if (err instanceof RequestCarrierError) throw err
    throw new RequestCarrierError(`"${field}" is not JSON-serializable (cyclic value)`)
  }
  if (text === undefined) throw new RequestCarrierError(`"${field}" is not JSON-serializable`)
  return text
}

/** Wire pairs of a `query` record: scalars, repeated scalar arrays, JSON-encoded documents; `null` is absent. */
export function queryPairsOf(
  record: Readonly<Record<string, unknown>>,
): Array<readonly [string, string]> {
  const out: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(record)) {
    if (v === undefined || v === null) continue
    if (isPrimitive(v)) out.push([k, String(v)])
    else if (Array.isArray(v) && v.every(isPrimitive))
      for (const item of v) out.push([k, String(item)])
    else if (typeof v === 'object') out.push([k, strictJsonText(v, `query.${k}`)])
    else
      throw new RequestCarrierError(
        `"query.${k}" must be a scalar, a scalar array, or a JSON document`,
      )
  }
  return out
}

/** `form` record pairs: scalars or scalar arrays only (a nested form value has no portable wire form); `null` is
 *  absent, like `query` (an unrendered `p.input(name)` field is simply not submitted). */
function formPairsOf(record: Readonly<Record<string, unknown>>): Array<readonly [string, string]> {
  const out: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(record)) {
    if (v === undefined || v === null) continue
    const items = Array.isArray(v) ? v : [v]
    for (const item of items) {
      if (!isPrimitive(item))
        throw new RequestCarrierError(`"form.${k}" must be a string, number, or boolean`)
      out.push([k, String(item)])
    }
  }
  return out
}

/** `query` / `form`: a `URLSearchParams` (or resolvable shim) or a record (see `queryPairsOf` / `formPairsOf`). */
export function searchParamsOf(
  key: 'query' | 'form',
  val: unknown,
  resolve: (v: unknown) => URLSearchParams | undefined = defaultSearchParams,
): URLSearchParams {
  const host = resolve(val)
  if (host) return new URLSearchParams(host)
  if (!isRecordLike(val))
    throw new RequestCarrierError(`"${key}" must be a URLSearchParams or a plain object`)
  return new URLSearchParams(
    (key === 'query' ? queryPairsOf : formPairsOf)(val).map(([k, v]) => [k, v]),
  )
}

/** Field record of an urlencoded body: a repeated key keeps every value, in order; the record has a null prototype, so
 *  a field named `__proto__` / `constructor` is data and an unsent one reads absent. */
export function formRecordOf(text: string): Record<string, string | string[]> {
  const out = Object.create(null) as Record<string, string | string[]>
  for (const [k, v] of new URLSearchParams(text)) {
    const cur = out[k]
    out[k] = cur === undefined ? v : Array.isArray(cur) ? [...cur, v] : [cur, v]
  }
  return out
}

const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/** The exact text of a staged wire body (`''` for none); `null` for bytes that are not UTF-8 (never a lossy decode). */
export function wireBodyTextOf(body: string | Buffer | undefined): string | null {
  if (!Buffer.isBuffer(body)) return body ?? ''
  try {
    return STRICT_UTF8.decode(body)
  } catch {
    return null
  }
}

/** `text` in the representation `body` was staged in: bytes stay bytes. */
export const wireBodyLike = (body: string | Buffer | undefined, text: string): string | Buffer =>
  Buffer.isBuffer(body) ? Buffer.from(text, 'utf8') : text

/** Decoded pairs of raw urlencoded text (`&` keeps a leading `?`, which `URLSearchParams` would strip, as data). */
const formTextPairs = (text: string): URLSearchParams => new URLSearchParams(`&${text}`)

/** Decoded field names of a urlencoded body. */
export const formFieldNames = (text: string): Set<string> => new Set(formTextPairs(text).keys())

/** Append one urlencoded field after the bytes already there (none of them is re-encoded). */
export function appendFormField(text: string, name: string, value: string): string {
  const sep = text === '' || text.endsWith('&') ? '' : '&'
  return `${text}${sep}${new URLSearchParams([[name, value]]).toString()}`
}

/** Rewrite only the value of each urlencoded field `fill` answers; every other byte stays as sent. */
export function fillFormFields(
  text: string,
  fill: (name: string, value: string) => string | null,
): string {
  return text
    .split('&')
    .map(segment => {
      const [pair] = formTextPairs(segment)
      const live = pair === undefined ? null : fill(pair[0], pair[1])
      if (live === null) return segment
      const eq = segment.indexOf('=')
      return `${eq < 0 ? segment : segment.slice(0, eq)}${new URLSearchParams([['', live]]).toString()}`
    })
    .join('&')
}

/** The top-level object of a JSON body, else `null` (malformed, an array or a scalar). */
export function jsonObjectOf(text: string): Record<string, unknown> | null {
  const parsed = safeJsonParse<unknown>(text, null)
  return isRecordLike(parsed) ? parsed : null
}

/**
 * Append one string member to a JSON object body (an empty body reads as `{}`) before its closing brace, so 64-bit
 * integers, escapes, repeated keys and whitespace stay as sent. `null`: not a JSON object, or `name` is already its key.
 */
export function appendJsonMember(text: string, name: string, value: string): string | null {
  const source = text === '' ? '{}' : text
  const parsed = jsonObjectOf(source)
  if (parsed === null || Object.hasOwn(parsed, name)) return null
  const close = source.lastIndexOf('}')
  const sep = Object.keys(parsed).length === 0 ? '' : ','
  return `${source.slice(0, close)}${sep}${JSON.stringify(name)}:${JSON.stringify(value)}${source.slice(close)}`
}

/** Append encoded `query` params to a url (before any fragment). */
export function withQueryParams(url: string, query: URLSearchParams): string {
  const qs = query.toString()
  if (qs.length === 0) return url
  const hashAt = url.indexOf('#')
  const base = hashAt === -1 ? url : url.slice(0, hashAt)
  const hash = hashAt === -1 ? '' : url.slice(hashAt)
  const sep = base.includes('?') ? (base.endsWith('?') || base.endsWith('&') ? '' : '&') : '?'
  return `${base}${sep}${qs}${hash}`
}

export function headerKeyOf(
  headers: Readonly<Record<string, string>>,
  name: string,
): string | undefined {
  return Object.keys(headers).find(k => k.toLowerCase() === name)
}

/** Set the content type unless one exists (`force` replaces it; `ct: null` drops every content type). */
export function setContentType(h: Record<string, string>, ct: string | null, force: boolean): void {
  const existing = Object.keys(h).filter(k => k.toLowerCase() === 'content-type')
  if (existing.length > 0 && !force) return
  for (const k of existing) delete h[k]
  if (ct !== null) h['content-type'] = ct
}

/** Wire text of a non-binary `body`: strings pass through; params / JSON documents pick a matching content type. */
function bodyText(
  body: unknown,
  headers: Record<string, string>,
  resolve: (v: unknown) => URLSearchParams | undefined,
): string {
  if (typeof body === 'string') return body
  if (typeof body === 'number' || typeof body === 'boolean') return String(body)
  const params = resolve(body)
  if (params) {
    setContentType(headers, 'application/x-www-form-urlencoded', false)
    return params.toString()
  }
  if (typeof body !== 'object' || body === null) {
    throw new RequestCarrierError(
      '"body" must be a string, Uint8Array, URLSearchParams, or a JSON-serializable object',
    )
  }
  setContentType(headers, 'application/json', false)
  return strictJsonText(body, 'body')
}

/**
 * Encode the request's single body carrier into `headers` + a text `body` or a structured `wire` body. Conflicting
 * carriers and unsupported values throw `RequestCarrierError`; the binary codec's own refusals propagate unchanged.
 */
export function encodeRequestBody<W>(
  raw: Readonly<Record<string, unknown>>,
  headers: Record<string, string>,
  opts: RequestBodyEncodeOptions<W>,
): { readonly body?: string; readonly wire?: W } {
  const carriers = REQUEST_BODY_CARRIERS.filter(k => isSet(raw, k))
  if (carriers.length > 1)
    throw new RequestCarrierError(`set only one body carrier, got ${carriers.join(' + ')}`)
  const resolve = opts.searchParams ?? defaultSearchParams
  const bin = opts.binary(raw)
  if (bin) {
    setContentType(headers, bin.contentType, bin.force)
    switch (bin.kind) {
      case 'text':
        return { body: bin.text }
      case 'wire':
        return { wire: bin.wire }
      default: {
        const unknownKind: never = bin
        throw new RequestCarrierError(`unknown binary projection ${JSON.stringify(unknownKind)}`)
      }
    }
  }
  // A binary carrier the codec left unprojected must fail closed, never fall through to a text encoding.
  const unprojected = BINARY_ONLY_CARRIERS.find(k => isSet(raw, k))
  if (unprojected !== undefined || ArrayBuffer.isView(raw['body'])) {
    throw new RequestCarrierError(
      `binary carrier "${unprojected ?? 'body'}" has no binary projection`,
    )
  }
  if (isSet(raw, 'form')) {
    setContentType(headers, 'application/x-www-form-urlencoded', false)
    return { body: searchParamsOf('form', raw['form'], resolve).toString() }
  }
  if (isSet(raw, 'json')) {
    const text = strictJsonText(raw['json'], 'json')
    if (!opts.serializeJson) return {}
    setContentType(headers, 'application/json', false)
    return { body: text }
  }
  return isSet(raw, 'body') ? { body: bodyText(raw['body'], headers, resolve) } : {}
}
