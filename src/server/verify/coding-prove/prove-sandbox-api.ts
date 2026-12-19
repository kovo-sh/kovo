/**
 * Forgiving, self-documenting `kovo.*` sandbox API helpers for `CodingProveHost` (`layer: verify`).
 *
 * Normalizes every accepted `kovo.http` call shape into one request (mint handles: `prove-handle-subst.ts`, re-exported).
 * Misuse raises `ProveSandboxApiMisuseError` carrying the exact usage signature so the host classifies it as `sandbox_api_misuse` instead of an opaque `script_error`.
 */

import { isNativeError, isPromise, isProxy, isUint8Array } from 'node:util/types'
import { type Context, Script } from 'node:vm'

import type { RuntimeCsrfMode } from '../../core/ports/kovo-scan-runtime.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { decodeCsvWireBody } from '../../core/http/csv-wire-codec.ts'
import { decodeXmlWireBody } from '../../core/http/xml-wire-codec.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { ProveHttpBodyError } from './prove-http-body.ts'
import type { ProveResponseView } from './prove-response-helpers.ts'
import { formatProveValue } from './prove-console.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  installProveBinaryRealm,
  isRealmBinaryShim,
  realmBodyCarrierOf,
  realmGuard,
} from './prove-sandbox-binary.ts'
import { openProveRealm, type ProveRoundClock } from './prove-realm-microtasks.ts'
import { materializeRealmArgument, realmArgumentIdentity } from './vm-rejection-scope.ts'
import {
  NO_REALM_HANDLES,
  realmShimHandles,
  registerRealmShimPrototype,
  snapshotRealmInput,
  type RealmSnapshotKey,
} from './prove-realm-snapshot.ts'
import {
  binaryCarrierBodyOf,
  proveWireBodyHandleCarrier,
  proveWireBodyTranscript,
  type ProveWireBody,
} from './prove-wire-body.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import { installProveDomRealm } from './prove-dom-linkedom.ts'
import { parseMethodAndUrl } from './prove-request-targets.ts'
import { noteRealmCopy } from './prove-realm-copy-identity.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  encodeRequestBody,
  headerKeyOf,
  RequestCarrierError,
  searchParamsOf,
  withQueryParams,
} from '../../protocol/request-body-encoder.ts'

export * from './prove-handle-subst.ts'

const KOVO_HTTP_REQ_FIELDS =
  'method?, headers?, query?, cookies?, body? | json? | form? | bodyBase64? | ' +
  "multipart?: [{ name, value? | base64?, filename?, contentType? }], skipOrigin?, csrf?: 'omit', role?, followRedirects?"
const KOVO_HTTP_USAGE =
  `kovo.http(persona, url | 'METHOD /path', { ${KOVO_HTTP_REQ_FIELDS} }) | kovo.http(persona, METHOD, url, options?) | ` +
  'kovo.http(persona, { url (or path), ... }) | ' +
  'kovo.http({ persona, url, ... })'
const KOVO_FETCH_USAGE =
  'await owner.fetch(url, init) (const { owner } = kovo.users) or kovo.http(persona, url, { method?, json?, form?, query?, headers? })'

export function kovoMintUsage(kinds: Iterable<string>): string {
  return `kovo.mint(kind, opts?) with kind one of: [${[...kinds].join(', ')}]`
}

export type BooleanOperandFormat = 'numeric' | 'alphanumeric'

const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, true> = {
  numeric: true,
  alphanumeric: true,
}
const isBooleanOperandFormat = (f: unknown): f is BooleanOperandFormat =>
  typeof f === 'string' && Object.hasOwn(BOOLEAN_OPERAND_FORMATS, f)
const BOOLEAN_OPERANDS_MINT_USAGE =
  'kovo.mint("booleanOperands", { format?: "numeric" | "alphanumeric" })'

const mintOptsMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.mint("booleanOperands"): ${problem}`,
    BOOLEAN_OPERANDS_MINT_USAGE,
  )

/** Validate optional `kovo.mint("booleanOperands", opts?)` arguments; unknown keys or formats fail closed. */
export function normalizeBooleanOperandsMintOpts(scriptOpts?: Record<string, unknown>): {
  readonly format: BooleanOperandFormat
} {
  if (scriptOpts === undefined) return { format: 'numeric' }
  const mintOpts = snapshotRealmInput(scriptOpts, 'opts', NO_REALM_HANDLES, mintOptsMisuse)
  if (!isPlainObject(mintOpts)) throw mintOptsMisuse('options must be a plain object')
  const unknownKeys = Object.keys(mintOpts).filter(k => k !== 'format')
  if (unknownKeys.length > 0)
    throw mintOptsMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  if (mintOpts['format'] === undefined) return { format: 'numeric' }
  if (!isBooleanOperandFormat(mintOpts['format']))
    throw mintOptsMisuse(`unsupported format "${String(mintOpts['format'])}"`)
  return { format: mintOpts['format'] }
}

/** Mirrors of host errors handed into the VM realm (mirror -> original). `instanceof` on a host error class sees
 *  through its mirror, so host classification of a script-thrown/rejected host error survives the realm membrane. */
const HOST_ERROR_OF_MIRROR = new WeakMap<object, unknown>()

function seeThroughHasInstance(this: unknown, value: unknown): boolean {
  const original =
    value !== null && typeof value === 'object' ? HOST_ERROR_OF_MIRROR.get(value) : undefined
  return Function.prototype[Symbol.hasInstance].call(this, original ?? value)
}

/** A `kovo.*` call-shape error; the host maps it to its `reasonCode` (default `sandbox_api_misuse`). */
export class ProveSandboxApiMisuseError extends TypeError {
  static override [Symbol.hasInstance](value: unknown): boolean {
    return seeThroughHasInstance.call(this, value)
  }
  readonly reasonCode: string
  constructor(problem: string, usage: string, reasonCode = 'sandbox_api_misuse') {
    super(`${problem}. Usage: ${usage}`)
    this.name = 'ProveSandboxApiMisuseError'
    this.reasonCode = reasonCode
  }
}

export interface ProveHttpRequest extends ProveWireBody {
  readonly method?: string | undefined
  readonly url: string
  readonly headers?: NonNullable<HeaderBag> | undefined
  readonly body?: string | undefined
  readonly json?: unknown
  readonly skipOrigin?: boolean | undefined
  /** `omit`: no host-bound anti-forgery token / same-origin `Origin` (absent = `auto`). */
  readonly csrf?: RuntimeCsrfMode | undefined
  readonly role?: string | undefined
}

interface NormalizedProveHttpCall {
  readonly persona: string
  readonly req: ProveHttpRequest
  /** The caller's explore-only redirect request (the host decides whether it is allowed). */
  readonly followRedirects: boolean
}

/** Every option key a `kovo.http` request object may carry; anything else is a misuse (never silently dropped). */
const KOVO_HTTP_OPTIONS = {
  url: true,
  method: true,
  headers: true,
  query: true,
  cookies: true,
  body: true,
  json: true,
  form: true,
  bodyBase64: true,
  multipart: true,
  skipOrigin: true,
  csrf: true,
  role: true,
  followRedirects: true,
}
export const KOVO_HTTP_OPTION_KEYS: ReadonlySet<string> = new Set(Object.keys(KOVO_HTTP_OPTIONS))

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

function misuse(problem: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(`kovo.http: ${problem}`, KOVO_HTTP_USAGE)
}

function isSet(raw: Record<string, unknown>, key: string): boolean {
  return raw[key] !== undefined && raw[key] !== null
}

function optionalString(raw: Record<string, unknown>, key: string): string | undefined {
  const val = raw[key]
  if (val === undefined || val === null) return undefined
  if (typeof val !== 'string') throw misuse(`"${key}" must be a string`)
  return val
}

function isPrimitive(v: unknown): v is string | number | boolean | bigint {
  return ['string', 'number', 'boolean', 'bigint'].includes(typeof v)
}

/** The host instance behind a sandbox-realm `URLSearchParams` shim, or a host `URLSearchParams` itself. Trap-free on
 *  any value: a registry lookup, then one `isProxy`-guarded prototype step (never `instanceof`, whose prototype walk
 *  runs a script `getPrototypeOf` trap on the host queue). */
function hostSearchParamsOf(v: unknown): URLSearchParams | undefined {
  if (v === null || typeof v !== 'object') return undefined
  const shimHost = SEARCH_PARAMS_OF_SHIM.get(v)
  if (shimHost !== undefined) return shimHost
  return !isProxy(v) && Reflect.getPrototypeOf(v) === URLSearchParams.prototype
    ? (v as URLSearchParams)
    : undefined
}

/** `v` and every link of its prototype chain are non-Proxy objects, so any later chain walk (`instanceof`) is
 *  trap-free. Finite: an ordinary chain cannot cycle, and the walk stops at the first Proxy. */
function hasProxyFreeChain(v: object): boolean {
  for (let link: object | null = v; link !== null; link = Reflect.getPrototypeOf(link)) {
    if (isProxy(link)) return false
  }
  return true
}

/** Shared-encoder / byte-body refusals surface as `sandbox_api_misuse` (or the byte refusal's own reason). */
function asMisuse<T>(fn: () => T): T {
  try {
    return fn()
  } catch (err) {
    if (err instanceof RequestCarrierError) throw misuse(err.problem)
    if (err instanceof ProveHttpBodyError) {
      throw new ProveSandboxApiMisuseError(
        `kovo.http: ${err.message}`,
        KOVO_HTTP_USAGE,
        err.reasonCode,
      )
    }
    throw err
  }
}

/** `cookies` join any script-set `cookie` header; persona session cookies stay owned by the transport. */
function applyCookies(headers: Record<string, string>, cookies: unknown): void {
  if (cookies === undefined || cookies === null) return
  if (!isPlainObject(cookies)) throw misuse('"cookies" must be a plain object of name -> value')
  const pairs: string[] = []
  for (const [k, v] of Object.entries(cookies)) {
    if (!isPrimitive(v)) throw misuse(`"cookies.${k}" must be a string, number, or boolean`)
    pairs.push(`${k}=${String(v)}`)
  }
  if (pairs.length === 0) return
  const key = headerKeyOf(headers, 'cookie') ?? 'cookie'
  headers[key] = [headers[key], ...pairs].filter(Boolean).join('; ')
}

/** Exactly one body carrier via the shared `encodeRequestBody`: `json` stays structured (the host serializes it);
 *  binary carriers go through the one `binaryCarrierBodyOf` projection. */
function normalizeBody(
  raw: Record<string, unknown>,
  headers: Record<string, string>,
  byteBodies: boolean,
): { readonly body?: string; readonly wire?: ProveWireBody } {
  return asMisuse(() =>
    encodeRequestBody(realmBodyCarrierOf(raw, headers), headers, {
      binary: r => binaryCarrierBodyOf(r, byteBodies),
      searchParams: hostSearchParamsOf,
      serializeJson: false,
    }),
  )
}

/** `'METHOD /path'` url-string sugar folded with optional 3rd-argument options; the url is passed exactly once. */
function urlStringRequest(url: string, options: Record<string, unknown>): Record<string, unknown> {
  if ('url' in options || 'path' in options) {
    throw misuse('pass the url once: as the 2nd argument, not also as options.url / options.path')
  }
  const { method, url: target } = parseMethodAndUrl(url) ?? { method: null, url }
  if (method === null) return { ...options, url }
  if (isSet(options, 'method') && String(options['method']).toUpperCase() !== method) {
    throw misuse(
      `method given twice: "${method}" in the url string and "${String(options['method'])}"`,
    )
  }
  return { ...options, url: target, method }
}

/** `(persona, METHOD, url, options?)`: a bare method token 2nd, a verb-free url 3rd (a method given twice is misuse). */
function methodUrlRequest(args: readonly unknown[]): Record<string, unknown> {
  const [, method, url, options = {}] = args
  if (
    typeof method !== 'string' ||
    parseMethodAndUrl(`${method} /`)?.url !== '/' ||
    parseMethodAndUrl(String(url))
  )
    throw misuse('expected (persona, METHOD, url, options?) with a bare method and a verb-free url')
  if (!isPlainObject(options)) throw misuse('the 4th argument must be an options object')
  return urlStringRequest(`${method} ${String(url)}`, options)
}

/** `{ path }` is the request-object alias of `{ url }` (one of the two, never both). */
function urlFromPathAlias(raw: Record<string, unknown>): Record<string, unknown> {
  if (!('path' in raw)) return raw
  if ('url' in raw) throw misuse('pass the url once: "url" or its alias "path", not both')
  const { path, ...rest } = raw
  return { ...rest, url: path }
}

/** Resolve the accepted call shapes into `(persona, request object)`; anything else is a usage misuse. */
function requestShapeOf(args: readonly unknown[]): {
  readonly persona: unknown
  readonly raw: Record<string, unknown>
} {
  const [first, second, third] = args
  if (args.length > 4) throw misuse(`expected at most 4 arguments, got ${args.length}`)
  if (typeof first === 'string') {
    if (typeof third === 'string') return { persona: first, raw: methodUrlRequest(args) }
    if (args.length === 4) throw misuse('a 4th argument needs (persona, METHOD, url, options)')
    if (args.length === 3) {
      if (typeof second !== 'string') throw misuse('a 3rd options argument needs a url string 2nd')
      if (!isPlainObject(third)) throw misuse('the 3rd argument must be an options object')
      return { persona: first, raw: urlStringRequest(second, third) }
    }
    if (typeof second === 'string') return { persona: first, raw: urlStringRequest(second, {}) }
    if (isPlainObject(second)) return { persona: first, raw: second }
    throw misuse('second argument must be a url string or a request object')
  }
  if (isPlainObject(first) && args.length <= 1) {
    const { persona, ...raw } = first
    return { persona, raw }
  }
  throw misuse(
    'expected (persona, url, options?), (persona, req), or a single request object with persona',
  )
}

/** The one `kovo.http` normalizer (text-only transport): `(persona, url | 'METHOD /path', init?)`, `(persona, METHOD,
 *  url, init?)`, `(persona, urlOrReq)`, `({ persona, url, ... })`. Unknown keys, conflicting carriers, 5+ args: misuse. */
export function normalizeProveHttpCall(...args: unknown[]): NormalizedProveHttpCall {
  return normalizeHttpArgs(args, false)
}
/** `normalizeProveHttpCall` for a byte-capable transport: binary carriers ride as a structured `ProveWireBody`. */
export function normalizeProveByteHttpCall(...args: unknown[]): NormalizedProveHttpCall {
  return normalizeHttpArgs(args, true)
}

/** A request-object key whose value may name a realm handle (`args[i].body` / `.query` / `.form`). */
type HandleCarrier = 'body' | 'query' | 'form'

/** How the membrane treats a value at a request-object path: a handle a host registry resolves, or a plain copy. */
type CarrierHandle =
  | { readonly kind: 'search_params' }
  | { readonly kind: 'realm_binary' }
  | { readonly kind: 'copy'; readonly why: 'not_a_carrier' | 'unregistered' | 'proxy_in_chain' }

function handleCarrierOf(path: readonly RealmSnapshotKey[]): HandleCarrier | undefined {
  if (path.length !== 2) return undefined
  const key = path[1]
  return key === 'body' || key === 'query' || key === 'form' ? key : undefined
}

/** The one handle-admission decision, in trap-free order: the carrier key, then registry membership (`hostSearchParamsOf` /
 *  a `WeakMap` lookup never runs script code), then a Proxy-free prototype chain (the snapshot policy and host encoders walk it
 *  next). No script code runs on the host queue for any value at any path. */
function carrierHandleOf(v: object, path: readonly RealmSnapshotKey[]): CarrierHandle {
  const carrier = handleCarrierOf(path)
  if (carrier === undefined) return { kind: 'copy', why: 'not_a_carrier' }
  let resolved: CarrierHandle
  switch (carrier) {
    case 'body':
      resolved =
        hostSearchParamsOf(v) !== undefined
          ? { kind: 'search_params' }
          : isRealmBinaryShim(v)
            ? { kind: 'realm_binary' }
            : { kind: 'copy', why: 'unregistered' }
      break
    case 'query':
    case 'form':
      resolved =
        hostSearchParamsOf(v) !== undefined
          ? { kind: 'search_params' }
          : { kind: 'copy', why: 'unregistered' }
      break
    default:
      return assertNever(carrier, 'kovo.http handle carrier')
  }
  if (resolved.kind !== 'copy' && !hasProxyFreeChain(v))
    return { kind: 'copy', why: 'proxy_in_chain' }
  return resolved
}

/** Only a carrier's own host registry admits a handle by reference: params for every carrier, a realm `Blob` /
 *  `FormData` for `body` alone; every other value becomes a plain copy. */
const HTTP_CARRIER_HANDLES = realmShimHandles((v, path) => {
  const handle = carrierHandleOf(v, path)
  switch (handle.kind) {
    case 'search_params':
    case 'realm_binary':
      return true
    case 'copy':
      return false
    default:
      return assertNever(handle, 'kovo.http carrier handle')
  }
})

function normalizeHttpArgs(scriptArgs: unknown[], byteBodies: boolean): NormalizedProveHttpCall {
  // Normalizing runs on the host queue, outside the realm watchdog: only host-owned data is ever coerced below.
  const args = snapshotRealmInput(scriptArgs, 'args', HTTP_CARRIER_HANDLES, misuse) as unknown[]
  // Trailing `undefined`s are absent arguments (the host forwards optional parameters positionally).
  let argc = args.length
  while (argc > 1 && args[argc - 1] === undefined) argc--
  const { persona, raw: shaped } = requestShapeOf(args.slice(0, argc))
  if (typeof persona !== 'string' || persona.trim().length === 0) {
    throw misuse('persona must be a non-empty string')
  }
  const raw = urlFromPathAlias(shaped)
  const unknownKeys = Object.keys(raw).filter(k => !KOVO_HTTP_OPTION_KEYS.has(k))
  if (unknownKeys.length > 0) throw misuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const rawUrl = raw['url']
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0)
    throw misuse('url must be a non-empty string')
  const url = isSet(raw, 'query')
    ? withQueryParams(
        rawUrl,
        asMisuse(() => searchParamsOf('query', raw['query'], hostSearchParamsOf)),
      )
    : rawUrl
  const rawHeaders = raw['headers']
  if (rawHeaders !== undefined && rawHeaders !== null && !isPlainObject(rawHeaders)) {
    throw misuse('"headers" must be a plain object')
  }
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders ?? {})) {
    // Only a host primitive is ever coerced; a record (a structured mint, a nested object, a function stand-in) never
    // is (its `toString` / `valueOf` would run here): name the field to send instead.
    if (v === null || v === undefined || isPrimitive(v)) headers[k] = String(v)
    else throw misuse(`"headers.${k}" must be a string, number, or boolean`)
  }
  applyCookies(headers, raw['cookies'])
  const { body, wire } = normalizeBody(raw, headers, byteBodies)
  const method = optionalString(raw, 'method')
  const role = optionalString(raw, 'role')
  for (const key of ['skipOrigin', 'followRedirects']) {
    if (isSet(raw, key) && typeof raw[key] !== 'boolean') throw misuse(`"${key}" must be a boolean`)
  }
  const skipOrigin = raw['skipOrigin']
  const csrf = raw['csrf']
  if (isSet(raw, 'csrf') && csrf !== 'auto' && csrf !== 'omit')
    throw misuse("\"csrf\" must be 'auto' or 'omit'")
  assertNoForgedMintHandle(url, 'url')
  for (const v of Object.values(headers)) assertNoForgedMintHandle(v, 'a header')
  if (body !== undefined) assertNoForgedMintHandle(body, 'the body')
  forEachJsonText(raw['json'], t => assertNoForgedMintHandle(t, 'the json body'), new Set())
  if (wire) {
    assertNoForgedMintHandle(proveWireBodyTranscript(wire), 'the body')
    assertNoForgedMintHandle(proveWireBodyHandleCarrier(wire), 'the body')
  }
  return {
    persona,
    followRedirects: raw['followRedirects'] === true,
    req: {
      url,
      headers,
      ...(method !== undefined ? { method } : {}),
      ...(body !== undefined ? { body } : {}),
      ...wire,
      ...(raw['json'] !== undefined ? { json: raw['json'] } : {}),
      ...(typeof skipOrigin === 'boolean' ? { skipOrigin } : {}),
      ...(csrf === 'auto' || csrf === 'omit' ? { csrf } : {}),
      ...(role !== undefined ? { role } : {}),
    },
  }
}

/** The host's opaque mint-handle grammar (`prove-handle-subst.ts`), anchored at one index. */
const MINT_HANDLE_PREFIX = '__KOVO_MINT_'
const MINT_HANDLE_AT_RE = /__KOVO_MINT_[a-f0-9]{16}__/y
const FORGED_HANDLE_USAGE =
  'const h = kovo.mint(kind); send h exactly as returned (never type or edit __KOVO_MINT_ text)'

/** Fail-closed custody guard on script-authored wire text: every `__KOVO_MINT_` occurrence must be a verbatim host
 *  handle. A typed placeholder (`__KOVO_MINT_x__`) or an edited handle is never substituted, so it would otherwise reach
 *  the wire as literal text posing as a mint; it raises `sandbox_api_misuse` before any request is sent. */
export function assertNoForgedMintHandle(text: string, field: string): void {
  const p = MINT_HANDLE_PREFIX
  for (let at = text.indexOf(p); at !== -1; at = text.indexOf(p, at + p.length)) {
    MINT_HANDLE_AT_RE.lastIndex = at
    if (!MINT_HANDLE_AT_RE.test(text)) {
      throw new ProveSandboxApiMisuseError(
        `${field} carries a ${p}... token kovo.mint never returned (an unminted placeholder or an edited handle)`,
        FORGED_HANDLE_USAGE,
      )
    }
  }
}

/** Every string key and leaf of a script `json` body (cycle-safe: the host serializer reports cycles itself). */
function forEachJsonText(value: unknown, visit: (text: string) => void, seen: Set<object>): void {
  if (typeof value === 'string') return visit(value)
  if (value === null || typeof value !== 'object' || seen.has(value)) return
  seen.add(value)
  for (const [key, v] of Object.entries(value)) {
    visit(key)
    forEachJsonText(v, visit, seen)
  }
}

/** JSON, else an XML-typed document or a `text/csv` / TSV table (header-keyed row records; shared wire codecs), else a
 *  `text/x-component` RSC Flight data row. The media type is the only XML / CSV / Flight signal: a row-framed
 *  `text/plain` / `application/octet-stream` body is never sniffed. */
export function parseStructuredProveResponse(
  body: string | undefined,
  headers: NonNullable<HeaderBag>,
): unknown {
  const json = tryParseJson(body)
  if (json !== undefined || typeof body !== 'string') return json
  return (
    decodeXmlWireBody(headers, body) ??
    decodeCsvWireBody(headers, body) ??
    extractNextActionFlightData(headers, body)
  )
}

/** Host `URLSearchParams` behind each sandbox-realm `URLSearchParams` shim (read by the `kovo.http` normalizer). */
const SEARCH_PARAMS_OF_SHIM = new WeakMap<object, URLSearchParams>()

/** Sandbox-realm toolkit, compiled inside each context. Everything the script can reach is built from the
 *  realm's OWN intrinsics, so `x.constructor.constructor` always lands on the realm `Function`, which
 *  `codeGeneration.strings: false` disables. Host functions only ever live in closures of these helpers. */
const REALM_TOOLKIT_SOURCE = `'use strict';
(bridge) => {
  const O = Object
  const ADOPT = {}
  let adopted
  const wrapHost = call => (...args) => call(args)
  const makeError = (typeErr, name, message, stack, extra) => {
    const e = typeErr ? new TypeError(message) : new Error(message)
    O.defineProperty(e, 'name', { value: name, writable: true, configurable: true })
    if (typeof stack === 'string') O.defineProperty(e, 'stack', { value: stack, writable: true, configurable: true })
    for (const k of O.keys(extra)) e[k] = extra[k]
    return e
  }
  const pairs = h => bridge.pairs(h).map(([k, v]) => [k, v])
  class URLSearchParams {
    #h
    constructor(init) {
      if (init === ADOPT) { this.#h = adopted; adopted = undefined } else this.#h = bridge.newParams(init)
      bridge.registerParams(this, this.#h)
    }
    get size() { return bridge.get(this.#h, 'size') }
    append(k, v) { bridge.call(this.#h, 'append', [String(k), String(v)]) }
    delete(k, v) { bridge.call(this.#h, 'delete', v === undefined ? [String(k)] : [String(k), String(v)]) }
    get(k) { return bridge.call(this.#h, 'get', [String(k)]) }
    getAll(k) { return [...bridge.call(this.#h, 'getAll', [String(k)])] }
    has(k, v) { return bridge.call(this.#h, 'has', v === undefined ? [String(k)] : [String(k), String(v)]) }
    set(k, v) { bridge.call(this.#h, 'set', [String(k), String(v)]) }
    sort() { bridge.call(this.#h, 'sort', []) }
    toString() { return bridge.call(this.#h, 'toString', []) }
    entries() { return pairs(this.#h)[Symbol.iterator]() }
    keys() { return pairs(this.#h).map(p => p[0])[Symbol.iterator]() }
    values() { return pairs(this.#h).map(p => p[1])[Symbol.iterator]() }
    forEach(cb, thisArg) { for (const [k, v] of pairs(this.#h)) cb.call(thisArg, v, k, this) }
    [Symbol.iterator]() { return this.entries() }
  }
  const URL_PARTS = ['href', 'protocol', 'username', 'password', 'host', 'hostname', 'port', 'pathname', 'search', 'hash']
  class URL {
    #sp
    constructor(url, base) { bridge.newUrl(this, String(url), base === undefined ? undefined : String(base)) }
    static canParse(url, base) { return bridge.canParseUrl(String(url), base === undefined ? undefined : String(base)) }
    get origin() { return bridge.urlPart(this, 'origin') }
    get searchParams() {
      if (!this.#sp) { adopted = bridge.urlParams(this); this.#sp = new URLSearchParams(ADOPT) }
      return this.#sp
    }
    toString() { return bridge.urlPart(this, 'href') }
    toJSON() { return bridge.urlPart(this, 'href') }
  }
  for (const part of URL_PARTS) {
    O.defineProperty(URL.prototype, part, {
      get() { return bridge.urlPart(this, part) },
      set(v) { bridge.urlPart(this, part, String(v)) },
      configurable: true,
    })
  }
  class TextEncoder {
    get encoding() { return 'utf-8' }
    encode(input = '') { return new Uint8Array(bridge.encode(String(input))) }
  }
  class TextDecoder {
    #h
    constructor(label = 'utf-8', opts) {
      this.#h = bridge.newDecoder(String(label), { fatal: !!(opts && opts.fatal), ignoreBOM: !!(opts && opts.ignoreBOM) })
    }
    get encoding() { return bridge.get(this.#h, 'encoding') }
    decode(input, opts) { return bridge.call(this.#h, 'decode', input === undefined ? [] : [input, { stream: !!(opts && opts.stream) }]) }
  }
  const btoa = s => bridge.btoa(String(s))
  const atob = s => bridge.atob(String(s))
  const poison = name => function () { throw bridge.poison(name) }
  // A response view fails fast on a member it lacks. Inherited members and the generic serializer probes
  // (promise \`then\`, JSON \`toJSON\`, error-shape \`name\`/\`message\` read by host value formatting) read through.
  const passThrough = new Set(['then', 'toJSON', 'name', 'message'])
  const guardView = (copy, shape) => new Proxy(copy, {
    get(t, k, r) {
      if (typeof k !== 'string' || k in t || passThrough.has(k)) return Reflect.get(t, k, r)
      throw bridge.viewMisuse(k, shape)
    },
  })
  for (const C of [Promise, Promise.prototype]) O.freeze(C)
  O.preventExtensions(O.prototype)
  return {
    wrapHost, makeError, guardView,
    newObject: () => ({}),
    newArray: () => [],
    newBytes: bytes => new Uint8Array(bytes),
    newDate: ms => new Date(ms),
    newUrl: href => new URL(href),
    Promise,
    ObjectProto: O.prototype,
    FunctionProto: Function.prototype,
    globals: { URL, URLSearchParams, TextEncoder, TextDecoder, btoa, atob, fetch: poison('fetch'), WebSocket: poison('WebSocket') },
  }
}`

interface RealmToolkit {
  readonly wrapHost: (call: (args: unknown[]) => unknown) => (...args: unknown[]) => unknown
  readonly makeError: (
    typeErr: boolean,
    name: string,
    message: string,
    stack: string | undefined,
    extra: object,
  ) => object
  readonly guardView: (copy: object, shape: string) => object
  readonly newObject: () => Record<string, unknown>
  readonly newArray: () => unknown[]
  readonly newBytes: (bytes: Uint8Array) => Uint8Array
  readonly newDate: (ms: number) => Date
  readonly newUrl: (href: string) => object
  readonly Promise: PromiseConstructor
  readonly ObjectProto: object
  readonly FunctionProto: object
  readonly globals: Record<string, unknown>
}

/** Host intrinsic error constructors are never patched (only host-defined error classes learn mirrors). */
const HOST_INTRINSIC_ERRORS: ReadonlySet<unknown> = new Set([
  Error,
  TypeError,
  RangeError,
  SyntaxError,
  ReferenceError,
  EvalError,
  URIError,
  AggregateError,
  globalThis.DOMException,
])

/** Host-realm membership by prototype chain. A null-prototype chain is realm-ambiguous: inert data may be copied, but a
 *  promise or function is host-realm ONLY when its chain reaches the host `Object.prototype` (a script can strip the
 *  prototype of its own promise / function, which must never be driven by host resolvers or host-arg callbacks). */
function isHostRealmValue(v: object, tk: RealmToolkit): boolean {
  for (
    let p = Object.getPrototypeOf(v) as object | null;
    p !== null;
    p = Object.getPrototypeOf(p) as object | null
  ) {
    if (p === tk.ObjectProto || p === tk.FunctionProto) return false
    if (p === Object.prototype) return true
  }
  return typeof v !== 'function' && !isPromise(v)
}

/** Host -> sandbox value membrane: primitives pass; host functions become realm arrows; promises become realm
 *  promises; errors become realm mirrors (see-through `instanceof` host-side); data objects / arrays / bytes are
 *  copied into realm objects (frozen when the source was). Realm values pass through untouched. */
function createRealmMembrane(tk: RealmToolkit, drainRealm: () => void, shims: Set<unknown>) {
  const [seen, hostMethods] = [new WeakMap<object, unknown>(), new WeakSet<object>()]
  /** Guarded realm response view -> its plain realm copy (host code reads the copy, never the fail-fast trap). */
  const unguarded = new WeakMap<object, object>()
  // Captured before any script runs (realm `Promise.prototype` is frozen): script code cannot swap either `then`.
  const [hostThen, realmThen] = [Promise.prototype.then, tk.Promise.prototype.then]
  const toRealmError = (err: unknown): unknown => {
    if (!(err instanceof Error)) return toRealm(err)
    const ctor = (err as { constructor?: unknown }).constructor
    if (
      typeof ctor === 'function' &&
      !HOST_INTRINSIC_ERRORS.has(ctor) &&
      !Object.prototype.hasOwnProperty.call(ctor, Symbol.hasInstance)
    ) {
      // Host error classes learn to recognize their realm mirrors (host classification is by `instanceof`).
      Object.defineProperty(ctor, Symbol.hasInstance, {
        value: seeThroughHasInstance,
        configurable: true,
      })
    }
    const extra = tk.newObject()
    for (const [k, v] of Object.entries(err)) if (isPrimitive(v) || v === null) extra[k] = v
    const mirror = tk.makeError(err instanceof TypeError, err.name, err.message, err.stack, extra)
    HOST_ERROR_OF_MIRROR.set(mirror, err)
    return mirror
  }
  const wrapFn = (fn: (...a: unknown[]) => unknown) =>
    tk.wrapHost(args => {
      let out: unknown
      try {
        out = fn(...args.map(toHostArg))
      } catch (err) {
        throw toRealmError(err)
      }
      return toRealm(out)
    })
  // Realm data args become host copies under the realm watchdog; realm shim instances keep their registry identity.
  const argIdentity = realmArgumentIdentity(v => unguarded.get(v) ?? v, shims, hostMethods)
  // Realm callbacks handed to the host resolve thenables INSIDE the realm (a script thenable never sees host resolving
  // functions) and receive host arguments as realm views (`toRealm`: no host function ever reaches script code);
  const toHostArg = (arg: unknown): unknown =>
    typeof arg === 'function'
      ? (...a: unknown[]) => {
          drainRealm() // a host-entered callback's realm microtasks run in the next bounded drain
          const out = (arg as (...x: unknown[]) => unknown)(...a.map(toRealm))
          return out !== null && (typeof out === 'object' || typeof out === 'function')
            ? tk.Promise.resolve(out)
            : out
        }
      : arg !== null && typeof arg === 'object'
        ? materializeRealmArgument(arg, argIdentity)
        : arg
  function toRealm(v: unknown): unknown {
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return v
    const promise = isPromise(v)
    if (!promise && !isHostRealmValue(v, tk)) return v
    const cached = seen.get(v)
    if (cached !== undefined) return cached
    let out: unknown
    if (promise) {
      // Never `v.then` (a realm promise may carry a script-owned `then`): the captured intrinsic `then` of the
      // promise's own realm, with callbacks of that realm, so no host function ever reaches script code.
      const host = isHostRealmValue(v, tk)
      out = new tk.Promise((resolve, reject) => {
        const onValue = (r: unknown) => (resolve(toRealm(r)), drainRealm())
        const onError = (e: unknown) => (reject(toRealmError(e)), drainRealm())
        if (host) hostThen.call(v, onValue, onError)
        else
          realmThen.call(
            v,
            tk.wrapHost(a => onValue(a[0])),
            tk.wrapHost(a => onError(a[0])),
          )
      })
    } else if (v instanceof Error || isNativeError(v)) {
      return toRealmError(v)
    } else if (typeof v === 'function') {
      const fn = wrapFn(v as (...a: unknown[]) => unknown)
      hostMethods.add(fn)
      // A callable host namespace (`kovo.mint(kind)` + typed `kovo.mint.*`) carries its own enumerable members.
      seen.set(v, fn)
      const members = Object.keys(v)
      for (const key of members) Reflect.set(fn, key, toRealm(Reflect.get(v, key)))
      out = members.length > 0 && Object.isFrozen(v) ? Object.freeze(fn) : fn
    } else if (isUint8Array(v)) {
      out = tk.newBytes(v)
    } else if (v instanceof Date) {
      out = tk.newDate(v.getTime())
    } else if (v instanceof URL) {
      out = tk.newUrl(v.href)
    } else {
      const copy = Array.isArray(v) ? tk.newArray() : tk.newObject()
      seen.set(v, copy)
      for (const key of Object.keys(v)) {
        ;(copy as Record<string, unknown>)[key] = toRealm((v as Record<string, unknown>)[key])
      }
      // A host record's coercion guard (structured mints) crosses as a wrapped realm arrow, still non-enumerable.
      const coerce = Object.getOwnPropertyDescriptor(v, Symbol.toPrimitive)?.value as unknown
      if (typeof coerce === 'function')
        Object.defineProperty(copy, Symbol.toPrimitive, { value: toRealm(coerce) })
      // Non-enumerable host methods (fetch-style response `headers.get` / `forEach`) cross as non-enumerable wrapped
      // realm arrows, so key enumeration of the copy still lists only the record's data.
      for (const key of Object.getOwnPropertyNames(v)) {
        const desc = Object.getOwnPropertyDescriptor(v, key)
        if (desc && !desc.enumerable && typeof desc.value === 'function')
          Object.defineProperty(copy, key, { value: toRealm(desc.value) })
      }
      out = Object.isFrozen(v) ? Object.freeze(copy) : copy
      if (isProveResponseView(v)) {
        const guarded = tk.guardView(out as object, responseViewShapeOf(v))
        unguarded.set(guarded, out as object)
        out = guarded
      }
      noteRealmCopy(out as object, v)
    }
    seen.set(v, out)
    return out
  }
  return { toRealm, toRealmError }
}

/** Every own key of the `kovo.http` response view (`satisfies`: a view key added without listing it fails tsc). */
const RESPONSE_VIEW_KEYS = Object.keys({
  status: 0,
  ok: 0,
  headers: 0,
  body: 0,
  text: 0,
  bodyTruncated: 0,
  exchangeId: 0,
  location: 0,
  cookies: 0,
  header: 0,
  json: 0,
  match: 0,
  input: 0,
  meta: 0,
} satisfies Record<keyof ProveResponseView, 0>)
const isProveResponseView = (v: object): boolean =>
  RESPONSE_VIEW_KEYS.every(k => Object.prototype.propertyIsEnumerable.call(v, k))

/** `data fields ...; methods ...` of a response view, read from the view itself (never a hand-kept list). */
function responseViewShapeOf(v: object): string {
  const keys = Object.keys(v)
  const isFn = (k: string) => typeof (v as Record<string, unknown>)[k] === 'function'
  const fields = keys.filter(k => !isFn(k)).map(k => `r.${k}`)
  const methods = keys.filter(isFn).map(k => `r.${k}()`)
  return `data fields (values, never call them): ${fields.join(', ')}; methods: ${methods.join(', ')}`
}

/** A script read of a member the `kovo.http` response view does not have. */
function responseViewMisuse(key: string, shape: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(
    `kovo.http response has no member "${key}" (test presence with '${key}' in r)`,
    shape,
  )
}

function poisonedGlobalError(name: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(
    `${name} is not available in proof scripts; send through kovo.users (owner.fetch) / kovo.http, sockets via kovo.ws`,
    KOVO_FETCH_USAGE,
  )
}

/** Host side of the realm shims: every value it returns is a primitive or a realm value. */
function realmShimBridge(membrane: ReturnType<typeof createRealmMembrane>) {
  const guard = realmGuard(membrane)
  const URL_OF_SHIM = new WeakMap<object, URL>()
  const hostUrlOf = (shim: object): URL => {
    const host = URL_OF_SHIM.get(shim)
    if (!host) throw new TypeError('URL accessor called on a non-URL receiver')
    return host
  }
  return {
    newParams: (init: unknown) => {
      try {
        const host = hostSearchParamsOf(init)
        return new URLSearchParams(
          host ?? (init as ConstructorParameters<typeof URLSearchParams>[0]),
        )
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    registerParams: (shim: object, host: URLSearchParams) => {
      SEARCH_PARAMS_OF_SHIM.set(shim, host)
    },
    newUrl: (shim: object, url: string, base?: string) => {
      try {
        URL_OF_SHIM.set(shim, new URL(url, base))
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    canParseUrl: guard((url: string, base?: string) => URL.canParse(url, base)),
    urlPart: guard((shim: object, part: string, next?: string) => {
      const host = hostUrlOf(shim)
      if (next !== undefined) Reflect.set(host, part, next)
      return Reflect.get(host, part) as unknown
    }),
    /** Raw host params, handed only to realm-closure `#private` storage (never returned to the script). */
    urlParams: (shim: object) => {
      try {
        return hostUrlOf(shim).searchParams
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    get: guard((target: object, key: string) => (target as Record<string, unknown>)[key]),
    call: guard((target: object, method: string, args: unknown[]) =>
      (target as Record<string, (...a: unknown[]) => unknown>)[method]!(...args),
    ),
    pairs: guard((params: URLSearchParams) => [...params.entries()]),
    encode: guard((text: string) => new TextEncoder().encode(text)),
    newDecoder: (label: string, opts: { fatal: boolean; ignoreBOM: boolean }) => {
      try {
        return new TextDecoder(label, { fatal: opts.fatal, ignoreBOM: opts.ignoreBOM })
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    },
    btoa: guard((text: string) => btoa(text)),
    atob: guard((text: string) => atob(text)),
    poison: (name: string) => membrane.toRealmError(poisonedGlobalError(name)),
    viewMisuse: (key: string, shape: string) =>
      membrane.toRealmError(responseViewMisuse(key, shape)),
  }
}

/** Host functions a round exposes as script globals beside `kovo` (each crosses the realm membrane like a `kovo.*` member). */
export interface ProveScriptGlobals {
  /** `afterEach(fn)`: a LIFO post-settlement cleanup whose failures become `cleanup_warnings` (`prove-host-sandbox.ts`). */
  readonly afterEach: (fn: unknown) => void
}

/** Inert script globals for a names-only realm (the scope lint): present by name, never called. */
export const INERT_PROVE_SCRIPT_GLOBALS: ProveScriptGlobals = Object.freeze({
  afterEach: () => undefined,
})

/** Proof-script sandbox: a contextified global (`openProveRealm`: strict options, own microtask queue drained under `clock`;
 *  a later `createContext` returns it unchanged) with a membrane-wrapped `kovo`, buffered `console`, realm shims (`URL`, `URLSearchParams`,
 *  `TextEncoder` / `TextDecoder`, `btoa` / `atob`), `Buffer` / `Blob` / `File`, read-only `DOMParser` + form-aware `FormData`
 *  (`installProveDomRealm`), poisoned `fetch` / `WebSocket`; no `require` / timers / I/O / `process`, realm-own intrinsics. */
export function buildProveSandboxGlobals(
  kovo: object,
  /** Buffered, bounded `console` (`buildProveConsole`): never writes to the host's stdout / stderr. */
  consoleApi: object,
  clock: ProveRoundClock,
  scriptGlobals: ProveScriptGlobals,
): Context {
  const { realm: sandbox, drain } = openProveRealm(clock)
  // The realm shims call the bridge only at script time; it is filled in once the membrane exists.
  const bridge: Record<string, unknown> = {}
  const factory = new Script(REALM_TOOLKIT_SOURCE, {
    filename: 'kovo-sandbox-realm.js',
  }).runInContext(sandbox) as (b: object) => RealmToolkit
  const tk = factory(bridge)
  const shims = new Set<unknown>()
  const membrane = createRealmMembrane(tk, drain, shims)
  Object.assign(bridge, realmShimBridge(membrane))
  sandbox['kovo'] = membrane.toRealm(kovo)
  sandbox['console'] = membrane.toRealm(consoleApi)
  sandbox['afterEach'] = membrane.toRealm(scriptGlobals.afterEach)
  const binary = installProveDomRealm(sandbox, membrane, installProveBinaryRealm(sandbox, membrane))
  for (const [name, value] of Object.entries({ ...tk.globals, ...binary })) sandbox[name] = value
  for (const g of Object.values(sandbox)) {
    if (typeof g !== 'function' || g.prototype === null || typeof g.prototype !== 'object') continue
    shims.add(g.prototype)
    registerRealmShimPrototype(g.prototype as object)
  }
  return sandbox
}

/** One host diagnostic note a round recorded (e.g. the settlement auto-matrix summary). */
export interface ProveScriptNote {
  readonly label: string
  readonly detail?: string
}

/** Record a non-failing host diagnostic note (latest detail per label wins, so a repeated note updates in place
 *  instead of growing the round's state). */
export function recordProveNote(
  notes: Map<string, ProveScriptNote>,
  label: string,
  detail?: unknown,
): void {
  const text =
    detail === undefined
      ? undefined
      : clipUtf8(formatProveValue(detail), PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
  notes.delete(label)
  notes.set(label, text === undefined ? { label } : { label, detail: text })
}
