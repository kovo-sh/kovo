/**
 * Forgiving, self-documenting `kovo.*` sandbox API helpers for `CodingProveHost` (`layer: verify`).
 *
 * Normalizes every accepted `kovo.http` call shape into one request, frames crash-proof frozen responses,
 * and owns opaque mint-handle substitution. Misuse raises `ProveSandboxApiMisuseError` carrying the exact
 * usage signature so the host classifies it as `sandbox_api_misuse` instead of an opaque `script_error`.
 */

import { isNativeError, isPromise, isUint8Array } from 'node:util/types'
import { createContext, Script } from 'node:vm'

import {
  decodeNextFlightPayload,
  extractNextActionFlightData,
} from '../../core/http/next-flight.ts'
import { ProveHttpBodyError } from './prove-http-body.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { binaryCarrierBodyOf, type ProveWireBody } from './prove-wire-body.ts'

const MINT_HANDLE_RE = /__KOVO_MINT_[a-f0-9]{16}__/g
const FLIGHT_ROW_FRAME_RE = /^\s*[0-9a-f]+:[A-Z]?[[{"]/

const KOVO_HTTP_REQ_FIELDS =
  'method?, headers?, query?, cookies?, body? | json? | form? | bodyBase64? | ' +
  'multipart?: [{ name, value? | base64?, filename?, contentType? }], skipOrigin?, role?, followRedirects?'
const KOVO_HTTP_USAGE =
  `kovo.http(persona, url | 'METHOD /path', { ${KOVO_HTTP_REQ_FIELDS} }) | kovo.http(persona, { url, ... }) | ` +
  'kovo.http({ persona, url, ... })'
export const KOVO_DEFER_USAGE = 'kovo.defer(fn: () => unknown | Promise<unknown>)'
const KOVO_NOTE_USAGE = 'kovo.note(label: string, detail?: unknown)'
const KOVO_FETCH_USAGE =
  'await kovo.http(persona, url, { method?, json?, form?, query?, headers? })'

export function kovoMintUsage(kinds: Iterable<string>): string {
  return `kovo.mint(kind, opts?) with kind one of: [${[...kinds].join(', ')}]`
}

export type BooleanOperandFormat = 'numeric' | 'alphanumeric'

const BOOLEAN_OPERAND_FORMATS: ReadonlySet<string> = new Set<BooleanOperandFormat>([
  'numeric',
  'alphanumeric',
])
const BOOLEAN_OPERANDS_MINT_USAGE =
  'kovo.mint("booleanOperands", { format?: "numeric" | "alphanumeric" })'

/** Validate optional `kovo.mint("booleanOperands", opts?)` arguments; unknown keys or formats fail closed. */
export function normalizeBooleanOperandsMintOpts(mintOpts?: Record<string, unknown>): {
  readonly format: BooleanOperandFormat
} {
  if (mintOpts === undefined) return { format: 'numeric' }
  if (!isPlainObject(mintOpts)) {
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("booleanOperands"): options must be a plain object',
      BOOLEAN_OPERANDS_MINT_USAGE,
    )
  }
  const unknownKeys = Object.keys(mintOpts).filter(k => k !== 'format')
  if (unknownKeys.length > 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("booleanOperands"): unknown option key(s): ${unknownKeys.join(', ')}`,
      BOOLEAN_OPERANDS_MINT_USAGE,
    )
  }
  if (mintOpts.format === undefined) return { format: 'numeric' }
  if (typeof mintOpts.format !== 'string' || !BOOLEAN_OPERAND_FORMATS.has(mintOpts.format)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("booleanOperands"): unsupported format "${String(mintOpts.format)}"`,
      BOOLEAN_OPERANDS_MINT_USAGE,
    )
  }
  return { format: mintOpts.format as BooleanOperandFormat }
}

/**
 * Mirrors of host errors handed into the VM realm (mirror -> original). `instanceof` on a host error class sees
 * through its mirror, so host classification of a script-thrown/rejected host error survives the realm membrane.
 */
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
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: string | undefined
  readonly json?: unknown
  readonly skipOrigin?: boolean | undefined
  readonly role?: string | undefined
}

interface NormalizedProveHttpCall {
  readonly persona: string
  readonly req: ProveHttpRequest
  /** The caller's explore-only redirect request (the host decides whether it is allowed). */
  readonly followRedirects: boolean
}

/** Every option key a `kovo.http` request object may carry; anything else is a misuse (never silently dropped). */
const KOVO_HTTP_OPTION_KEYS: ReadonlySet<string> = new Set([
  'url',
  'method',
  'headers',
  'query',
  'cookies',
  'body',
  'json',
  'form',
  'bodyBase64',
  'multipart',
  'skipOrigin',
  'role',
  'followRedirects',
])
const BODY_CARRIERS = ['json', 'form', 'multipart', 'body', 'bodyBase64'] as const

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

type Primitive = string | number | boolean | bigint

function isPrimitive(v: unknown): v is Primitive {
  return ['string', 'number', 'boolean', 'bigint'].includes(typeof v)
}

/** Host `URLSearchParams`, or the host instance behind a sandbox-realm `URLSearchParams` shim. */
function hostSearchParamsOf(v: unknown): URLSearchParams | undefined {
  if (v instanceof URLSearchParams) return v
  return v !== null && typeof v === 'object' ? SEARCH_PARAMS_OF_SHIM.get(v) : undefined
}

/** `query` / `form`: `URLSearchParams` or a record of primitives (`query` also takes primitive arrays). */
function searchParamsOf(key: 'query' | 'form', val: unknown): URLSearchParams {
  const host = hostSearchParamsOf(val)
  if (host) return new URLSearchParams(host)
  if (!isPlainObject(val)) throw misuse(`"${key}" must be a URLSearchParams or a plain object`)
  const out = new URLSearchParams()
  for (const [k, v] of Object.entries(val)) {
    if (v === undefined) continue
    const items = Array.isArray(v) && key === 'query' ? (v as unknown[]) : [v]
    for (const item of items) {
      if (!isPrimitive(item)) {
        throw misuse(
          `"${key}.${k}" must be a string, number, or boolean${key === 'query' ? ' (or an array of them)' : ''}`,
        )
      }
      out.append(k, String(item))
    }
  }
  return out
}

function withQuery(url: string, query: URLSearchParams): string {
  const qs = query.toString()
  if (qs.length === 0) return url
  const hashAt = url.indexOf('#')
  const base = hashAt === -1 ? url : url.slice(0, hashAt)
  const hash = hashAt === -1 ? '' : url.slice(hashAt)
  const sep = base.includes('?') ? (base.endsWith('?') || base.endsWith('&') ? '' : '&') : '?'
  return `${base}${sep}${qs}${hash}`
}

function headerKeyOf(headers: Record<string, string>, name: string): string | undefined {
  return Object.keys(headers).find(k => k.toLowerCase() === name)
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

/** `ct: null` drops every content type (the byte transport owns the multipart boundary). */
function setContentType(h: Record<string, string>, ct: string | null, force: boolean): void {
  const existing = Object.keys(h).filter(k => k.toLowerCase() === 'content-type')
  if (existing.length > 0 && !force) return
  for (const k of existing) delete h[k]
  if (ct !== null) h['content-type'] = ct
}

/** Wire text for a non-binary `body`: strings pass through; form params / objects pick a matching content type. */
function bodyText(body: unknown, headers: Record<string, string>): string {
  if (typeof body === 'string') return body
  if (typeof body === 'number' || typeof body === 'boolean') return String(body)
  const params = hostSearchParamsOf(body)
  if (params) {
    setContentType(headers, 'application/x-www-form-urlencoded', false)
    return params.toString()
  }
  if (typeof body !== 'object' || body === null) {
    throw misuse(
      '"body" must be a string, Uint8Array, URLSearchParams, or a JSON-serializable object',
    )
  }
  setContentType(headers, 'application/json', false)
  return JSON.stringify(body)
}

/** Exactly one body carrier: `json` stays structured (the host serializes it); binary carriers go through the one
 *  `binaryCarrierBodyOf` projection (structured wire body on a byte transport, byte-exact UTF-8 text otherwise). */
function normalizeBody(
  raw: Record<string, unknown>,
  headers: Record<string, string>,
  byteBodies: boolean,
): { readonly body?: string; readonly wire?: ProveWireBody } {
  const carriers = BODY_CARRIERS.filter(k => isSet(raw, k))
  if (carriers.length > 1) throw misuse(`set only one body carrier, got ${carriers.join(' + ')}`)
  try {
    const bin = binaryCarrierBodyOf(raw, byteBodies)
    if (bin) {
      setContentType(headers, bin.contentType, bin.force)
      return bin.wire ? { wire: bin.wire } : { body: bin.text! }
    }
    if (isSet(raw, 'form')) {
      setContentType(headers, 'application/x-www-form-urlencoded', false)
      return { body: searchParamsOf('form', raw['form']).toString() }
    }
    return isSet(raw, 'body') ? { body: bodyText(raw['body'], headers) } : {}
  } catch (err) {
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

/** `'METHOD /path'` url-string sugar folded with optional 3rd-argument options; the url is passed exactly once. */
function urlStringRequest(url: string, options: Record<string, unknown>): Record<string, unknown> {
  if ('url' in options) throw misuse('pass the url once: as the 2nd argument, not also in options')
  const verb = /^([A-Za-z]+)\s+(\S.*)$/.exec(url.trim())
  if (!verb) return { ...options, url }
  const method = verb[1]!.toUpperCase()
  if (isSet(options, 'method') && String(options['method']).toUpperCase() !== method) {
    throw misuse(
      `method given twice: "${method}" in the url string and "${String(options['method'])}"`,
    )
  }
  return { ...options, url: verb[2]!, method }
}

/** Resolve the accepted call shapes into `(persona, request object)`; anything else is a usage misuse. */
function requestShapeOf(args: readonly unknown[]): {
  readonly persona: unknown
  readonly raw: Record<string, unknown>
} {
  const [first, second, third] = args
  if (args.length > 3) throw misuse(`expected at most 3 arguments, got ${args.length}`)
  if (typeof first === 'string') {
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

/** The one `kovo.http` normalizer (text-only transport): `(persona, url | 'METHOD /path', init?)`, `(persona, urlOrReq)`,
 *  `({ persona, url, ... })`. Unknown keys, conflicting carriers, a url passed twice and 4+ args are misuse. */
export function normalizeProveHttpCall(...args: unknown[]): NormalizedProveHttpCall {
  return normalizeHttpArgs(args, false)
}
/** `normalizeProveHttpCall` for a byte-capable transport: binary carriers ride as a structured `ProveWireBody`. */
export function normalizeProveByteHttpCall(...args: unknown[]): NormalizedProveHttpCall {
  return normalizeHttpArgs(args, true)
}

function normalizeHttpArgs(args: unknown[], byteBodies: boolean): NormalizedProveHttpCall {
  // Trailing `undefined`s are absent arguments (the host forwards optional parameters positionally).
  let argc = args.length
  while (argc > 1 && args[argc - 1] === undefined) argc--
  const { persona, raw } = requestShapeOf(args.slice(0, argc))
  if (typeof persona !== 'string' || persona.trim().length === 0) {
    throw misuse('persona must be a non-empty string')
  }
  const unknownKeys = Object.keys(raw).filter(k => !KOVO_HTTP_OPTION_KEYS.has(k))
  if (unknownKeys.length > 0) throw misuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const rawUrl = raw['url']
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0)
    throw misuse('url must be a non-empty string')
  const url = isSet(raw, 'query')
    ? withQuery(rawUrl, searchParamsOf('query', raw['query']))
    : rawUrl
  const rawHeaders = raw['headers']
  if (rawHeaders !== undefined && rawHeaders !== null && !isPlainObject(rawHeaders)) {
    throw misuse('"headers" must be a plain object')
  }
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders ?? {})) headers[k] = String(v)
  applyCookies(headers, raw['cookies'])
  const { body, wire } = normalizeBody(raw, headers, byteBodies)
  const method = optionalString(raw, 'method')
  const role = optionalString(raw, 'role')
  for (const key of ['skipOrigin', 'followRedirects']) {
    if (isSet(raw, key) && typeof raw[key] !== 'boolean') throw misuse(`"${key}" must be a boolean`)
  }
  const skipOrigin = raw['skipOrigin']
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
      ...(role !== undefined ? { role } : {}),
    },
  }
}

/** Frozen script-facing response; `text` is a read-only alias of `body` (empty string on 204 / HEAD). */
export function frameProveHttpResponse(
  rec: {
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>> | undefined
    readonly exchangeId: string
  },
  scrubbedBody: string,
  scrub: (text: string) => string,
) {
  // Header values get the same minted-plaintext scrub as the body (`Location`, `Set-Cookie` reflections).
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rec.responseHeaders ?? {})) headers[k] = scrub(v)
  return Object.freeze({
    status: rec.status,
    headers: Object.freeze(headers),
    body: scrubbedBody,
    text: scrubbedBody,
    exchangeId: rec.exchangeId,
    json: () => parseStructuredProveResponse(scrubbedBody, headers),
  })
}

export function tryParseJson(text: string | undefined): unknown {
  if (typeof text !== 'string') return undefined
  const trimmed = text.trim()
  if (trimmed.length === 0) return undefined
  const first = trimmed[0]
  if (first !== '{' && first !== '[' && first !== '"') return undefined
  try {
    return JSON.parse(trimmed) as unknown
  } catch {
    return undefined
  }
}

/** JSON, else an RSC Flight (`text/x-component` or row-framed) data row through the shared Next.js Flight decoder. */
export function parseStructuredProveResponse(
  body: string | undefined,
  headers: Readonly<Record<string, string>>,
): unknown {
  const json = tryParseJson(body)
  if (json !== undefined || typeof body !== 'string') return json
  return (
    extractNextActionFlightData(headers, body) ??
    (FLIGHT_ROW_FRAME_RE.test(body) ? decodeNextFlightPayload(body) : undefined)
  )
}

type MintLookup = ReadonlyMap<string, { readonly plaintext: string }>

/**
 * Formatted mints (`kovo.mint('victimCanary', { format })`) are self-substituting: handle === plaintext. A
 * form-urlencoded carrier percent-encodes an email's `@`, so the encoded spelling counts as the same send.
 */
const slugHandlesIn = (text: string, mints: MintLookup): string[] =>
  [...mints].flatMap(([handle, m]) =>
    handle === m.plaintext && (text.includes(handle) || text.includes(encodeURIComponent(handle)))
      ? [handle]
      : [],
  )

export interface MintHandleSpan {
  readonly handle: string
  readonly start: number
  readonly end: number
}

/** Exact `[start, end)` character spans of opaque minted handles inside `text` (optionally filtered to `targetHandles`). */
export function findHandleSpans(
  text: string | undefined,
  targetHandles?: ReadonlySet<string>,
): readonly MintHandleSpan[] {
  if (typeof text !== 'string' || text.length === 0) return []
  const spans: MintHandleSpan[] = []
  MINT_HANDLE_RE.lastIndex = 0
  for (let m = MINT_HANDLE_RE.exec(text); m !== null; m = MINT_HANDLE_RE.exec(text)) {
    const handle = m[0]
    if (!targetHandles || targetHandles.has(handle)) {
      spans.push({ handle, start: m.index, end: m.index + handle.length })
    }
  }
  return spans
}

export function extractHandles(text: string | undefined, mints?: MintLookup): string[] {
  if (typeof text !== 'string' || text.length === 0) return []
  const matches = text.match(MINT_HANDLE_RE) ?? []
  return [...new Set([...matches, ...(mints ? slugHandlesIn(text, mints) : [])])]
}

export function replaceHandlesRaw(text: string, mints: MintLookup): string {
  return text.replace(MINT_HANDLE_RE, token => mints.get(token)?.plaintext ?? token)
}

export function substituteUrlHandles(
  rawUrl: string,
  targetOrigin: string,
  mints: MintLookup,
): string {
  const parsed = new URL(rawUrl, targetOrigin)
  parsed.pathname = replaceHandlesRaw(parsed.pathname, mints)
  if (parsed.search.length > 0) {
    const nextParams = new URLSearchParams()
    for (const [k, v] of parsed.searchParams.entries()) {
      nextParams.append(replaceHandlesRaw(k, mints), replaceHandlesRaw(v, mints))
    }
    const qs = nextParams.toString()
    parsed.search = qs.length > 0 ? `?${qs}` : ''
  }
  return parsed.href
}

export function substituteBodyHandles(
  rawBody: string | undefined,
  mints: MintLookup,
): string | undefined {
  if (rawBody === undefined) return undefined
  // No handle => the script's exact bytes go on the wire (in-memory byte bodies are never re-serialized).
  if (rawBody.search(MINT_HANDLE_RE) === -1) return rawBody
  // Valid JSON: a handle can only sit inside a string literal, so a raw-text swap of the JSON-escaped plaintext keeps
  // every other byte (2^53+ integers, signed/HMAC whitespace, key order) exactly as the script wrote it.
  if (tryParseJson(rawBody) === undefined) return replaceHandlesRaw(rawBody, mints)
  return rawBody.replace(MINT_HANDLE_RE, token => {
    const plaintext = mints.get(token)?.plaintext
    return plaintext === undefined ? token : JSON.stringify(plaintext).slice(1, -1)
  })
}

/** Host `URLSearchParams` behind each sandbox-realm `URLSearchParams` shim (read by the `kovo.http` normalizer). */
const SEARCH_PARAMS_OF_SHIM = new WeakMap<object, URLSearchParams>()

/** Strict realm options every proof-script context is created with (no string / wasm code generation). */
export const PROVE_SANDBOX_CONTEXT_OPTIONS = Object.freeze({
  codeGeneration: Object.freeze({ strings: false, wasm: false }),
})

/**
 * Sandbox-realm toolkit, compiled inside each context. Everything the script can reach is built from the
 * realm's OWN intrinsics, so `x.constructor.constructor` always lands on the realm `Function`, which
 * `codeGeneration.strings: false` disables. Host functions only ever live in closures of these helpers.
 */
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
  const poison = name => () => { throw bridge.poison(name) }
  for (const C of [Promise, Promise.prototype]) O.freeze(C)
  O.preventExtensions(O.prototype)
  return {
    wrapHost, makeError,
    newObject: () => ({}),
    newArray: () => [],
    newBytes: bytes => new Uint8Array(bytes),
    newDate: ms => new Date(ms),
    Promise,
    ObjectProto: O.prototype,
    FunctionProto: Function.prototype,
    globals: { URL, URLSearchParams, TextEncoder, TextDecoder, btoa, atob, fetch: poison('fetch') },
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
  readonly newObject: () => Record<string, unknown>
  readonly newArray: () => unknown[]
  readonly newBytes: (bytes: Uint8Array) => Uint8Array
  readonly newDate: (ms: number) => Date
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

/**
 * Host-realm membership by prototype chain. A null-prototype chain is realm-ambiguous: inert data may be copied, but a
 * promise or function is host-realm ONLY when its chain reaches the host `Object.prototype` (a script can strip the
 * prototype of its own promise / function, which must never be driven by host resolvers or host-arg callbacks).
 */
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

/**
 * Host -> sandbox value membrane: primitives pass; host functions become realm arrows; promises become realm
 * promises; errors become realm mirrors (see-through `instanceof` host-side); data objects / arrays / bytes are
 * copied into realm objects (frozen when the source was). Realm values pass through untouched.
 */
function createRealmMembrane(tk: RealmToolkit) {
  const seen = new WeakMap<object, unknown>()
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
  // Realm callbacks handed to the host resolve thenables INSIDE the realm (a script thenable never sees host
  // resolving functions).
  const toHostArg = (arg: unknown): unknown =>
    typeof arg === 'function'
      ? (...a: unknown[]) => {
          const out = (arg as (...x: unknown[]) => unknown)(...a)
          return out !== null && (typeof out === 'object' || typeof out === 'function')
            ? tk.Promise.resolve(out)
            : out
        }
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
        const onValue = (r: unknown) => resolve(toRealm(r))
        const onError = (e: unknown) => reject(toRealmError(e))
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
      out = wrapFn(v as (...a: unknown[]) => unknown)
    } else if (isUint8Array(v)) {
      out = tk.newBytes(v)
    } else if (v instanceof Date) {
      out = tk.newDate(v.getTime())
    } else {
      const copy = Array.isArray(v) ? tk.newArray() : tk.newObject()
      seen.set(v, copy)
      for (const key of Object.keys(v)) {
        ;(copy as Record<string, unknown>)[key] = toRealm((v as Record<string, unknown>)[key])
      }
      out = Object.isFrozen(v) ? Object.freeze(copy) : copy
    }
    seen.set(v, out)
    return out
  }
  return { toRealm, toRealmError }
}

function poisonedGlobalError(name: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(
    `${name} is not available in proof scripts; every request goes through the brokered kovo.http`,
    KOVO_FETCH_USAGE,
  )
}

/** Host side of the realm shims: every value it returns is a primitive or a realm value. */
function realmShimBridge(membrane: ReturnType<typeof createRealmMembrane>) {
  const guard =
    <A extends unknown[], R>(fn: (...a: A) => R) =>
    (...a: A): unknown => {
      try {
        return membrane.toRealm(fn(...a))
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    }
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
  }
}

/**
 * Proof-script sandbox: a contextified global object (created with {@link PROVE_SANDBOX_CONTEXT_OPTIONS}; a later
 * `createContext` on it returns it unchanged) exposing a membrane-wrapped `kovo` and buffered `console`, realm
 * shims for `URL` / `URLSearchParams` / `TextEncoder` / `TextDecoder` / `btoa` / `atob`, and a poisoned `fetch`
 * (`require` stays undefined). Language intrinsics are the realm's own (never host constructors). No timers, no I/O, no `process`.
 */
export function buildProveSandboxGlobals(
  kovo: object,
  /** Buffered, bounded `console` (`buildProveConsole`): never writes to the host's stdout / stderr. */
  consoleApi: object,
): Record<string, unknown> {
  const sandbox = createContext(
    Object.create(null) as object,
    PROVE_SANDBOX_CONTEXT_OPTIONS,
  ) as Record<string, unknown>
  // The realm shims call the bridge only at script time; it is filled in once the membrane exists.
  const bridge: Record<string, unknown> = {}
  const factory = new Script(REALM_TOOLKIT_SOURCE, {
    filename: 'kovo-sandbox-realm.js',
  }).runInContext(sandbox) as (b: object) => RealmToolkit
  const tk = factory(bridge)
  const membrane = createRealmMembrane(tk)
  Object.assign(bridge, realmShimBridge(membrane))
  sandbox['kovo'] = membrane.toRealm(kovo)
  sandbox['console'] = membrane.toRealm(consoleApi)
  for (const [name, value] of Object.entries(tk.globals)) sandbox[name] = value
  return sandbox
}

/** One diagnostic note a script recorded via `kovo.note(label, detail?)`. */
export interface ProveScriptNote {
  readonly label: string
  readonly detail?: string
}

function describeNoteDetail(detail: unknown): string | undefined {
  if (detail === undefined) return undefined
  if (typeof detail === 'string') return detail
  try {
    return JSON.stringify(detail) ?? String(detail)
  } catch {
    return String(detail)
  }
}

/**
 * Record a non-failing diagnostic note (latest detail per label wins, so a note inside a retry loop
 * updates in place instead of growing the round's state). Misuse is a `sandbox_api_misuse`.
 */
export function recordProveNote(
  notes: Map<string, ProveScriptNote>,
  label: unknown,
  detail?: unknown,
): void {
  if (typeof label !== 'string' || label.trim().length === 0) {
    throw new ProveSandboxApiMisuseError(
      'kovo.note requires a non-empty string label',
      KOVO_NOTE_USAGE,
    )
  }
  const key = label.trim()
  const described = describeNoteDetail(detail)
  const text =
    described === undefined
      ? undefined
      : clipUtf8(described, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
  notes.delete(key)
  notes.set(key, text === undefined ? { label: key } : { label: key, detail: text })
}

/** Append recorded notes to a non-confirmed verdict hint (notes only hold script-visible values). */
export function withProveNotes(
  hint: string | undefined,
  notes: ReadonlyMap<string, ProveScriptNote>,
): string | undefined {
  if (notes.size === 0) return hint
  const rendered = [...notes.values()]
    .map(n => (n.detail === undefined ? n.label : `${n.label}=${n.detail}`))
    .join('; ')
  return [hint, `script notes: ${rendered}`].filter(Boolean).join(' | ')
}
