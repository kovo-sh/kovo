/**
 * Forgiving, self-documenting `kovo.*` sandbox API helpers for `CodingProveHost` (`layer: verify`).
 *
 * Normalizes every accepted `kovo.http` call shape into one request (mint handles: `prove-handle-subst.ts`, re-exported).
 * Misuse raises `ProveSandboxApiMisuseError` carrying the exact usage signature so the host classifies it as `sandbox_api_misuse` instead of an opaque `script_error`.
 */

import type { RuntimeCsrfMode } from '../../core/ports/kovo-scan-runtime.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { decodeCsvWireBody } from '../../core/http/csv-wire-codec.ts'
import { decodeXmlWireBody } from '../../core/http/xml-wire-codec.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { ProveHttpBodyError } from './prove-http-body.ts'
import { formatProveValue } from './prove-console.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { realmHeadersJoinedPairsOf } from './prove-realm-fetch-web.ts'
import {
  carrierSearchParamsOf,
  HTTP_CARRIER_HANDLES,
  realmBodyCarrierOf,
} from './prove-form-carriers.ts'
import { snapshotRealmInput } from './prove-realm-snapshot.ts'
import {
  binaryCarrierBodyOf,
  proveWireBodyHandleCarrier,
  proveWireBodyTranscript,
  type ProveWireBody,
} from './prove-wire-body.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import type { SdkMintKind } from './oracle-spec-registry.ts'
import { parseMethodAndUrl } from './prove-request-targets.ts'
import { isPrimitive, ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'
import {
  encodeRequestBody,
  headerKeyOf,
  RequestCarrierError,
  searchParamsOf,
  withQueryParams,
} from '../../protocol/request-body-encoder.ts'

export * from './prove-handle-subst.ts'
export { ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'
export {
  buildProveSandboxGlobals,
  type ProveScriptGlobals,
} from './prove-sandbox-realm-membrane.ts'

const KOVO_HTTP_REQ_FIELDS =
  'method?, headers?, query?, cookies?, body? | json? | form? | bodyBase64? | ' +
  "multipart?: [{ name, value? | base64?, filename?, contentType? }], skipOrigin?, csrf?: 'omit', followRedirects?"
const KOVO_HTTP_USAGE =
  `kovo.http(persona, url | 'METHOD /path', { ${KOVO_HTTP_REQ_FIELDS} }) | kovo.http(persona, METHOD, url, options?) | ` +
  'kovo.http(persona, { url (or path), ... }) | ' +
  'kovo.http({ persona, url, ... })'

export function kovoMintUsage(kinds: Iterable<string>): string {
  return `kovo.mint(kind, opts?) with kind one of: [${[...kinds].join(', ')}]`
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
  /** Host-owned settlement tag of a host arm send (never script-supplied: `kovo.http` takes no `role` option). */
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

/** Shared-encoder / byte-body refusals surface as `sandbox_api_misuse` (or the byte refusal's own reason). */
export function asMisuse<T>(fn: () => T): T {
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
      searchParams: carrierSearchParamsOf,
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
  if (Object.hasOwn(raw, 'role'))
    throw misuse('no role option: slots are kovo.diff arms or kovo.bind({ <slot>: res })')
  const unknownKeys = Object.keys(raw).filter(k => !KOVO_HTTP_OPTION_KEYS.has(k))
  if (unknownKeys.length > 0) throw misuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const rawUrl = raw['url']
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0)
    throw misuse('url must be a non-empty string')
  const url = isSet(raw, 'query')
    ? withQueryParams(
        rawUrl,
        asMisuse(() => searchParamsOf('query', raw['query'], carrierSearchParamsOf)),
      )
    : rawUrl
  // A realm `Headers` (kept by `HTTP_CARRIER_HANDLES`) resolves to its host-owned list, for every caller alike.
  const rawHeaders = raw['headers']
  const realmHeaders = realmHeadersJoinedPairsOf(rawHeaders)
  if (
    realmHeaders === undefined &&
    rawHeaders !== undefined &&
    rawHeaders !== null &&
    !isPlainObject(rawHeaders)
  ) {
    throw misuse('"headers" must be a plain object')
  }
  const headers: Record<string, string> = {}
  for (const [k, v] of realmHeaders ?? Object.entries(rawHeaders ?? {})) {
    // Only a host primitive is ever coerced; a record (a structured mint, a nested object, a function stand-in) never
    // is (its `toString` / `valueOf` would run here): name the field to send instead.
    if (v === null || v === undefined || isPrimitive(v)) headers[k] = String(v)
    else throw misuse(`"headers.${k}" must be a string, number, or boolean`)
  }
  applyCookies(headers, raw['cookies'])
  const { body, wire } = normalizeBody(raw, headers, byteBodies)
  const method = optionalString(raw, 'method')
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
    },
  }
}

/** The host's opaque mint-handle grammar (`prove-handle-subst.ts`), anchored at one index. */
const MINT_HANDLE_PREFIX = '__KOVO_MINT_'
const MINT_HANDLE_AT_RE = /__KOVO_MINT_[a-f0-9]{16,}__/y
/** The slug-shaped canary a script that needs a short / path-safe value mints instead of editing a handle. */
const SLUG_MINT_KIND: SdkMintKind = 'victimCanary'
const SLUG_MINT_FORMAT: ProveCanaryFormat = 'slug'
const FORGED_HANDLE_USAGE =
  'const h = kovo.mint(kind); send h exactly as returned (never type or edit __KOVO_MINT_ text: ' +
  'h.slice(), h.replace(), h.toLowerCase() or any other edit of h invalidates it; embedding h whole is fine); ' +
  `for a short, path-safe value mint kovo.mint('${SLUG_MINT_KIND}', { format: '${SLUG_MINT_FORMAT}' })`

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
