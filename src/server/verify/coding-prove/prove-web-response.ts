/**
 * The script-facing `kovo.http` / `user.fetch` response for `CodingProveHost` (`layer: verify`): a frozen Web Platform
 * `Response` read surface over an already-scrubbed recorded exchange: `status`, `statusText`, `ok`, `url`, `type`,
 * `redirected`, a fetch-`Headers` plane, `clone()`, and the standard async body readers `text()` / `json()` /
 * `bytes()` / `arrayBuffer()` / `blob()` with exact standard semantics
 * (`json()` is `JSON.parse` of the body text and rejects with a `SyntaxError` on non-JSON; XML / CSV / HTML bodies are
 * read with `text()` plus `DOMParser`), `formData()` (the native parser), and `body` / `bodyUsed` (a realm one-shot
 * byte stream, `prove-realm-fetch-web.ts`). Kovo adds only `exchangeId` (the `kovo.bind` / `kovo.hop` reference) and
 * `bodyTruncated` (the broker cut the body at its response-size cap). The async body readers are repeatable.
 *
 * Pure and read-only: nothing here touches the wire, the verdict, or custody.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isBodilessResponse } from '../../boundary/egress/gateway-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { RuntimeResponseBinaryCustody } from '../../core/ports/kovo-scan-runtime.ts'
import { BROKER_CUT_MARK_HEADER, carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  ProveFormSnapshot,
  ProveIterableList,
  ProveResponseBody,
  proveFormSnapshotOf,
} from './prove-realm-fetch-web.ts'

/** The reserved truncation header for a transport response (empty when the body arrived whole). */
export function bodyTruncatedMark(res: {
  readonly bodyTruncated?: boolean | undefined
}): Readonly<Record<string, string>> {
  return res.bodyTruncated === true ? { [BROKER_CUT_MARK_HEADER]: '1' } : {}
}

/** True when a transport response carries the reserved truncation header (the broker cut its body). */
export function carriesBodyTruncatedMark(headers: HeaderBag): boolean {
  return carriesBrokerCutMark(headers)
}

declare const proveResponseHeadersBrand: unique symbol

/**
 * The script-facing response header plane: lowercase keys (repeated names joined, `Set-Cookie` by `\n`, others by
 * `, `), any-case property lookup, frozen, plus the non-enumerable fetch-`Headers` reads. Minted only by
 * `buildProveWebResponse`, so a raw wire bag (mixed-case, case-sensitive, mutable) can never stand in for it.
 */
export type ProveResponseHeaders = Readonly<Record<string, string>> &
  ProveFetchHeaderReads & { readonly [proveResponseHeadersBrand]: true }

/** The fetch-`Headers` methods of the header plane (non-enumerable on the record; immutable, so writes throw). */
interface ProveFetchHeaderReads {
  get(name: string): string | null
  has(name: string): boolean
  getSetCookie(): string[]
  forEach(cb: (value: string, name: string) => unknown): void
  /** Arrays that the realm membrane turns into arrays that are also iterators (`ProveIterableList`). */
  entries(): [string, string][]
  keys(): string[]
  values(): string[]
  append(name: string, value: string): never
  set(name: string, value: string): never
  delete(name: string): never
  [Symbol.iterator](): [string, string][]
}

/**
 * A `res.blob()` result on the host side: the response bytes and their `content-type`. The realm membrane turns it into
 * a realm `Blob` (`new Blob([bytes], { type })`), so the script reads a standard Blob, never a host object.
 */
export class ProveBlobSnapshot {
  readonly bytes: Uint8Array
  readonly type: string
  constructor(bytes: Uint8Array, type: string) {
    this.bytes = bytes
    this.type = type
  }
}

/** The frozen script-facing `Response` view (`KovoResponse` in `kovo.d.ts`). */
export interface ProveResponseView {
  readonly status: number
  /** Always `''`: the host records no HTTP/1.1 reason phrase (HTTP/2 has none), exactly as HAR `statusText`. */
  readonly statusText: string
  readonly ok: boolean
  /** `'basic'`: a same-origin, non-opaque response (proof exchanges are never opaque or cross-origin views). */
  readonly type: 'basic'
  /** Always `false`: the view answers the request exactly as sent (a 3xx is the response; `redirect: 'manual'`). */
  readonly redirected: boolean
  /** The request URL (origin + path and query, mint-scrubbed). */
  readonly url: string
  readonly headers: ProveResponseHeaders
  /**
   * The response trailer fields (HTTP/1.1 chunked trailer section / HTTP/2 trailing HEADERS) on the same read plane
   * as `headers`; empty when none arrived (a server sends them only to a request carrying `te: trailers` on HTTP/2).
   */
  readonly trailers: ProveResponseHeaders
  /** `true` = the broker cut the body at its response-size cap: every body reader returns only the prefix. */
  readonly bodyTruncated: boolean
  readonly exchangeId: string
  /** The realm one-shot byte `ReadableStream` marker; `null` when none can exist (HEAD; 1xx / 204 / 205 / 304). */
  readonly body: ProveResponseBody | null
  /** `false` here; the realm copy reads it live from its `body` stream (read or cancelled). */
  readonly bodyUsed: boolean
  /** Fetch `formData()` over the native parser (the realm membrane rebuilds a realm `FormData`). */
  formData(): Promise<ProveFormSnapshot>
  text(): Promise<string>
  json(): Promise<unknown>
  bytes(): Promise<Uint8Array>
  arrayBuffer(): Promise<ArrayBuffer>
  blob(): Promise<ProveBlobSnapshot>
  /** A fresh view over the same recorded exchange (reads are repeatable, so both stay readable). */
  clone(): ProveResponseView
}

/** Every own key of the response view (`satisfies`: a view key added without listing it fails tsc). */
const RESPONSE_VIEW_KEYS = Object.keys({
  status: 0,
  statusText: 0,
  ok: 0,
  type: 0,
  redirected: 0,
  url: 0,
  headers: 0,
  trailers: 0,
  bodyTruncated: 0,
  exchangeId: 0,
  body: 0,
  bodyUsed: 0,
  formData: 0,
  text: 0,
  json: 0,
  bytes: 0,
  arrayBuffer: 0,
  blob: 0,
  clone: 0,
} satisfies Record<keyof ProveResponseView, 0>)

/** Whether a host value is a response view (the realm membrane guards its copy against reads of absent members). */
export const isProveResponseView = (v: object): boolean =>
  RESPONSE_VIEW_KEYS.every(k => Object.prototype.propertyIsEnumerable.call(v, k))

function normalizeHeaders(raw: HeaderBag): ProveResponseHeaders {
  const out: Record<string, string> = Object.create(null) as Record<string, string>
  for (const [k, v] of Object.entries(raw ?? {})) {
    const key = k.toLowerCase()
    const val = String(v)
    out[key] =
      out[key] === undefined ? val : `${out[key]}${key === 'set-cookie' ? '\n' : ', '}${val}`
  }
  defineFetchHeaderMethods(out)
  const frozen = Object.freeze(out)
  return new Proxy(frozen, {
    get: (t, p) => (typeof p === 'string' ? t[p.toLowerCase()] : Reflect.get(t, p)),
    has: (t, p) =>
      typeof p === 'string' && Object.prototype.hasOwnProperty.call(t, p.toLowerCase()),
  }) as ProveResponseHeaders
}

/**
 * Fetch-`Headers` reads (`get` / `has` case-insensitive, `getSetCookie()`, `forEach(cb(value, name))`, `entries` /
 * `keys` / `values` as arrays that are also iterators, `[Symbol.iterator]`) as NON-enumerable members, so
 * `Object.keys` / `JSON.stringify` of the record still list only header names; `append` / `set` / `delete` throw
 * `TypeError` (a fetched response's `Headers` guard is immutable). A header literally named like a method keeps its
 * value. Callbacks receive only primitives.
 */
function defineFetchHeaderMethods(out: Record<string, string>): void {
  const lookup = (name: unknown): string | undefined =>
    typeof name === 'string' && Object.prototype.hasOwnProperty.call(out, name.toLowerCase())
      ? out[name.toLowerCase()]
      : undefined
  const pairs = (): [string, string][] => ProveIterableList.from(Object.entries(out))
  const immutable = (name: string) => (): never => {
    throw new TypeError(`headers.${name}(): a fetched response's Headers are immutable`)
  }
  const methods: Record<string, (...a: never[]) => unknown> = {
    get: (name: unknown): string | null => lookup(name) ?? null,
    has: (name: unknown): boolean => lookup(name) !== undefined,
    getSetCookie: (): string[] => (lookup('set-cookie') ?? '').split('\n').filter(Boolean),
    forEach: (cb: (value: string, name: string) => unknown): void => {
      if (typeof cb !== 'function')
        throw new TypeError('headers.forEach expects a callback (value, name)')
      for (const [k, v] of pairs()) cb(v, k)
    },
    entries: pairs,
    keys: (): string[] => ProveIterableList.from(Object.keys(out)),
    values: (): string[] => ProveIterableList.from(Object.values(out)),
    append: immutable('append'),
    set: immutable('set'),
    delete: immutable('delete'),
  }
  for (const [name, fn] of Object.entries(methods))
    if (!Object.prototype.hasOwnProperty.call(out, name))
      Object.defineProperty(out, name, { value: fn, enumerable: false })
  Object.defineProperty(out, Symbol.iterator, { value: pairs, enumerable: false })
}

/**
 * The response bytes a script reads: the broker's raw non-UTF-8 custody (minted plaintexts scrubbed byte-for-byte in
 * Latin-1 space, so every other byte stays exact), else the UTF-8 encoding of the scrubbed text body.
 */
function scriptBodyBytes(
  text: string,
  custody: RuntimeResponseBinaryCustody | undefined,
  scrub: (text: string) => string,
): Buffer {
  if (custody === undefined) return Buffer.from(text, 'utf8')
  return Buffer.from(scrub(Buffer.from(custody.bodyBase64, 'base64').toString('latin1')), 'latin1')
}

/** The recorded exchange fields the script response reads. */
interface ProveFramedExchange {
  readonly method: string
  readonly status: number
  readonly origin: string
  readonly pathAndQuery: string
  readonly responseHeaders: HeaderBag
  readonly responseTrailers?: Readonly<Record<string, string>>
  readonly exchangeId: string
  readonly binaryCustody?: RuntimeResponseBinaryCustody
}

/**
 * The one script-facing `kovo.http` frame: header and trailer values and the URL get the same minted-plaintext `scrub`
 * as the (already scrubbed) body (`Location`, `Set-Cookie` reflections), then the frozen `Response` view.
 */
export function frameProveHttpResponse(
  rec: ProveFramedExchange,
  scrubbedBody: string,
  scrub: (text: string) => string,
): ProveResponseView {
  const scrubbed = (fields: HeaderBag): Record<string, string> =>
    Object.fromEntries(Object.entries(fields ?? {}).map(([k, v]) => [k, scrub(String(v))]))
  return buildProveWebResponse({
    method: rec.method,
    status: rec.status,
    url: scrub(`${rec.origin}${rec.pathAndQuery}`),
    headers: scrubbed(rec.responseHeaders),
    trailers: scrubbed(rec.responseTrailers ?? {}),
    body: scrubbedBody,
    bytes: () => scriptBodyBytes(scrubbedBody, rec.binaryCustody, scrub),
    exchangeId: rec.exchangeId,
  })
}

interface ProveRawResponse {
  readonly method: string
  readonly status: number
  readonly url: string
  readonly headers: HeaderBag
  readonly trailers: HeaderBag
  readonly body: string
  readonly bytes: () => Buffer
  readonly exchangeId: string
}

/**
 * `Response.json()` semantics over the lossless wire decoder: the `JSON.parse` reading (a repeated key reads last-wins,
 * exactly as `JSON.parse`), and a `SyntaxError` when the body is not one complete JSON text (malformed or cut).
 */
function jsonOfBody(body: string): unknown {
  const wj = parseWireJsonText(body)
  switch (wj.kind) {
    case 'unique':
      return wj.value
    case 'duplicate_key':
      return wj.lastWins
    case 'invalid_or_truncated':
      throw new SyntaxError(
        `res.json(): the body is not valid JSON (${wj.reason}); read it with res.text()`,
      )
    default:
      return assertNever(wj, 'WireJson')
  }
}

/** Frozen Web Platform `Response` view (each body reader returns a fresh promise; reads are repeatable). */
function buildProveWebResponse(raw: ProveRawResponse): ProveResponseView {
  const headers = normalizeHeaders(raw.headers)
  const body = typeof raw.body === 'string' ? raw.body : ''
  const settle = <T>(read: () => T): Promise<T> => new Promise(resolve => resolve(read()))
  const view: ProveResponseView = Object.freeze({
    status: raw.status,
    ok: raw.status >= 200 && raw.status < 300,
    url: raw.url,
    headers,
    trailers: normalizeHeaders(raw.trailers),
    statusText: '',
    type: 'basic' as const,
    redirected: false,
    bodyTruncated: carriesBodyTruncatedMark(headers),
    exchangeId: raw.exchangeId,
    body: isBodilessResponse(raw.method, raw.status)
      ? null
      : new ProveResponseBody(() => raw.bytes()),
    bodyUsed: false,
    formData: (): Promise<ProveFormSnapshot> =>
      settle(() => raw.bytes()).then(b => proveFormSnapshotOf(b, headers.get('content-type'))),
    text: (): Promise<string> => settle(() => body),
    json: (): Promise<unknown> => settle(() => jsonOfBody(body)),
    bytes: (): Promise<Uint8Array> => settle(() => new Uint8Array(raw.bytes())),
    arrayBuffer: (): Promise<ArrayBuffer> =>
      settle(() => {
        const b = raw.bytes()
        return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer
      }),
    blob: (): Promise<ProveBlobSnapshot> =>
      settle(
        () => new ProveBlobSnapshot(new Uint8Array(raw.bytes()), headers.get('content-type') ?? ''),
      ),
    clone: (): ProveResponseView => buildProveWebResponse(raw),
  })
  return view
}
