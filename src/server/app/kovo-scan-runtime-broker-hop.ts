/**
 * Hosted `KovoScanRuntime` broker hop primitives: canonical-egress single-hop execution with safe `> 2 MiB`
 * truncation, per-hop request headers (persona wire + cookie / CSRF jars + Origin), bounded in-scope redirect
 * resolution, and recording each hop into the run's fact log / role-denial ledger / wire vault / coverage frontier.
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import {
  EgressDeniedError,
  egressFetch,
  egressRawHttp1,
  resolveAndValidateHost,
} from '../boundary/egress/gateway.ts'
import type { CapturedWireVault } from '../engine/captured-wire-vault.ts'
import type { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import type { ResponseExchange } from '../discovery/blackbox/response-frontier-extractor.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { RoleName } from '../oracle-invariants.ts'
import type { RuntimePersonaWire } from './kovo-scan-runtime-adapter.ts'
import { hostedJarKey } from './kovo-scan-runtime-wire-body.ts'

/** Response header carrying the host fact-log exchange id an engine passes back as `kernel.prove` evidence. */
export const RUNTIME_EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Response header set when an oversized (`> 2 MiB`) response body was safely truncated instead of throwing. */
export const RUNTIME_TRUNCATED_HEADER = 'x-kovo-truncated'

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024
export const REDIRECT_HOP_DEPTH = 5

function headersToRecord(h: Headers): Record<string, string> {
  const out: Record<string, string> = {}
  h.forEach((v, k) => {
    if (k !== 'set-cookie') out[k] = v
  })
  return out
}

function incomingHeadersToRecord(
  h: Readonly<Record<string, string | string[] | undefined>>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) {
    const lower = k.toLowerCase()
    if (lower === 'set-cookie' || v === undefined) continue
    out[lower] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}

export function cookieHeader(jar: ReadonlyMap<string, string>): string | null {
  return jar.size === 0 ? null : [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
}

function truncateUtf8(body: string, maxBytes: number): { text: string; truncated: boolean } {
  const buf = Buffer.from(body, 'utf8')
  if (buf.byteLength <= maxBytes) return { text: body, truncated: false }
  return { text: buf.subarray(0, maxBytes).toString('utf8'), truncated: true }
}

export async function executeSingleHop(params: {
  readonly fetchImpl: typeof fetch
  readonly usingDefaultEgress: boolean
  readonly egressPolicy: {
    readonly allowedOrigins: string[]
    readonly allowedPrivateHosts: string[]
    readonly followRedirects: false
    readonly maxResponseBytes: number
  }
  readonly url: URL
  readonly method: string
  readonly headers: Record<string, string>
  readonly body: string | Buffer | undefined
  readonly signal?: AbortSignal
}): Promise<{
  status: number
  respHeaders: Record<string, string>
  setCookies: string[]
  body: string
  truncated: boolean
}> {
  const { fetchImpl, usingDefaultEgress, egressPolicy, url, method, headers, body, signal } = params
  try {
    const res = await fetchImpl(url, {
      method,
      headers,
      // In-memory bytes go out verbatim (an owned `ArrayBuffer` view, as `fetch` requires).
      body: typeof body === 'string' || body === undefined ? body : new Uint8Array(body),
      redirect: 'manual',
      ...(signal ? { signal } : {}),
    })
    const rawBody = await res.text()
    const { text, truncated } = truncateUtf8(rawBody, MAX_RESPONSE_BYTES)
    const respHeaders = headersToRecord(res.headers)
    if (truncated) respHeaders[RUNTIME_TRUNCATED_HEADER] = '1'
    return {
      status: res.status,
      respHeaders,
      setCookies: res.headers.getSetCookie(),
      body: text,
      truncated,
    }
  } catch (err) {
    if (err instanceof EgressDeniedError && err.code === 'response_too_large') {
      if (usingDefaultEgress) {
        // The request already reached the target and its status was never observed: only a replay-safe read is
        // re-sent; a write fails closed (never sent twice, never given a fabricated status).
        if (!isReplaySafeReadMethod(method)) throw err
        const validated = await resolveAndValidateHost(url.href, egressPolicy, method)
        const raw = await egressRawHttp1(validated.url, validated.addresses[0]!, {
          method,
          headers,
          body,
          readBody: true,
          maxBodyBytes: MAX_RESPONSE_BYTES,
        })
        const respHeaders = incomingHeadersToRecord(raw.headers)
        respHeaders[RUNTIME_TRUNCATED_HEADER] = 'response_too_large'
        const rawSetCookie = raw.headers['set-cookie']
        const setCookies = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : rawSetCookie
            ? [rawSetCookie]
            : []
        return {
          status: raw.status,
          respHeaders,
          setCookies,
          body: raw.body,
          truncated: true,
        }
      }
      return {
        status: 200,
        respHeaders: { [RUNTIME_TRUNCATED_HEADER]: 'response_too_large' },
        setCookies: [],
        body: '',
        truncated: true,
      }
    }
    throw err
  }
}

/** Default dialer: the canonical EgressGateway pinned to the in-scope origins (metadata blocked, manual redirects). */
export function runtimeEgress(
  allowedOrigins: readonly string[],
  injected: typeof fetch | undefined,
) {
  const egressPolicy = {
    allowedOrigins: [...allowedOrigins],
    allowedPrivateHosts: [...new Set(allowedOrigins.map(o => new URL(o).hostname))],
    followRedirects: false as const,
    maxResponseBytes: MAX_RESPONSE_BYTES,
  }
  const fetchImpl: typeof fetch =
    injected ??
    ((input, init) => egressFetch(input instanceof Request ? input.url : input, init, egressPolicy))
  return { egressPolicy, usingDefaultEgress: injected === undefined, fetchImpl }
}

/** Run-owned hosted jars keyed by {@link hostedJarKey}: cookie name -> value and CSRF header name -> value. */
export interface HostedJarStores {
  readonly cookies: Map<string, Map<string, string>>
  readonly csrf: Map<string, Map<string, string>>
}

/** One persona send's live jar pair (shared by HTTP hops, `kovo.ws` upgrades and the browser cookie mirror). */
export interface HostedPersonaJars {
  readonly cookies: Map<string, string>
  readonly csrf: Map<string, string>
}

function storeJar(
  store: Map<string, Map<string, string>>,
  key: string,
  seed: () => Map<string, string>,
) {
  let jar = store.get(key)
  if (!jar) store.set(key, (jar = seed()))
  return jar
}

/**
 * The persona's jar pair: its shared run jar (cookies lazily re-seeded from its wire cookies while empty), or — for a
 * round `session` — a jar pair SNAPSHOTTED on first use from the persona's live shared run jars, so a `--prove` round
 * starts from the session cookies / CSRF tokens the run is actually riding, not stale configured cookies + empty CSRF.
 */
export function hostedPersonaJars(
  stores: HostedJarStores,
  persona: string,
  session: string | undefined,
  wire: RuntimePersonaWire | undefined,
): HostedPersonaJars {
  const cookies = storeJar(stores.cookies, persona, () => new Map())
  if (cookies.size === 0) Object.entries(wire?.cookies ?? {}).forEach(([k, v]) => cookies.set(k, v))
  const csrf = storeJar(stores.csrf, persona, () => new Map())
  if (session === undefined) return { cookies, csrf }
  const key = hostedJarKey(persona, session)
  return {
    cookies: storeJar(stores.cookies, key, () => new Map(cookies)),
    csrf: storeJar(stores.csrf, key, () => new Map(csrf)),
  }
}

export function normalizeAllowedOrigins(
  targetOrigin: string,
  extra?: readonly string[],
): { readonly allowedOrigins: readonly string[]; readonly allowedOriginSet: ReadonlySet<string> } {
  const allowedOriginSet = new Set<string>([targetOrigin])
  for (const rawAllowed of extra ?? []) {
    allowedOriginSet.add(new URL(rawAllowed).origin)
  }
  return { allowedOrigins: Object.freeze([...allowedOriginSet]), allowedOriginSet }
}

export function buildHopRequestHeaders(params: {
  readonly wireHeaders?: Readonly<Record<string, string>>
  readonly customHeaders: Readonly<Record<string, string>>
  readonly cookie: string | null
  readonly csrfJar: ReadonlyMap<string, string>
  readonly method: string
  readonly origin: string
  readonly skipOrigin?: boolean
}): Record<string, string> {
  const headers: Record<string, string> = { ...params.wireHeaders, ...params.customHeaders }
  if (params.cookie !== null && headers.cookie === undefined) headers.cookie = params.cookie
  if (!isReplaySafeReadMethod(params.method)) {
    for (const [name, value] of params.csrfJar) headers[name] ??= value
    const hasCookieHeader =
      params.cookie !== null ||
      Object.keys(headers).some(k => k.toLowerCase() === 'cookie' && headers[k]!.trim().length > 0)
    const hasOriginHeader = Object.keys(headers).some(k => k.toLowerCase() === 'origin')
    if (hasCookieHeader && !params.skipOrigin && !hasOriginHeader) {
      headers.origin = params.origin
    }
  }
  return headers
}

interface RedirectHopState {
  readonly url: URL
  readonly method: string
  readonly body: string | Buffer | undefined
  readonly customHeaders: Record<string, string>
}

/**
 * Resolves the next in-scope redirect hop, or null when the response is not a followable redirect.
 * Applies the 303 / POST-301/302 method rewrite (drops body and entity headers). Off-scope or
 * unparseable `Location` targets stop the chain and bump `broker.cross_origin_redirect_stopped`.
 */
export function resolveRedirectHop(
  params: RedirectHopState & {
    status: number
    location: string | undefined
    allowedOriginSet: ReadonlySet<string>
    bump: (name: string) => void
  },
): RedirectHopState | null {
  const { status, location, method } = params
  if (!REDIRECT_STATUSES.has(status) || !location) return null
  let nextUrl: URL | null = null
  try {
    nextUrl = new URL(location, params.url)
  } catch {
    nextUrl = null
  }
  if (!nextUrl || !params.allowedOriginSet.has(nextUrl.origin)) {
    params.bump('broker.cross_origin_redirect_stopped')
    return null
  }
  params.bump('broker.redirects_followed')
  if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
    const cleaned: Record<string, string> = {}
    for (const [k, v] of Object.entries(params.customHeaders)) {
      const lower = k.toLowerCase()
      if (lower === 'content-type' || lower === 'content-length') continue
      cleaned[k] = v
    }
    return { url: nextUrl, method: 'GET', body: undefined, customHeaders: cleaned }
  }
  return { url: nextUrl, method, body: params.body, customHeaders: params.customHeaders }
}

/** Record one broker hop into the fact log, role-denial ledger, wire vault, and coverage discovery frontier. */
export function recordRuntimeHop(
  run: {
    readonly factLog: HostFactLog
    readonly recordedIds: Set<string>
    readonly ledger: LiveRoleDenialLedger
    readonly vault: CapturedWireVault
    readonly observe: (exchange: ResponseExchange) => void
    readonly now: () => number
  },
  hop: {
    readonly exchangeId: string
    readonly url: URL
    readonly method: string
    readonly headers: Record<string, string>
    readonly body: string | undefined
    readonly res: {
      readonly status: number
      readonly respHeaders: Record<string, string>
      readonly body: string
    }
    readonly persona: string
    readonly wire: RuntimePersonaWire | undefined
    readonly tenant: string | null
    readonly actorPrivilege: RoleName | null
    readonly startedAt: number
  },
): void {
  const { exchangeId, url, method, headers, res, persona, tenant, actorPrivilege } = hop
  const pathAndQuery = `${url.pathname}${url.search}`
  const status = res.status
  const common = {
    exchangeId,
    origin: url.origin,
    method,
    pathAndQuery,
    status,
    requestHeaders: headers,
  }
  const requestBody = hop.body ?? null
  run.factLog.recordExchange({
    ...common,
    op: 'http',
    url: url.href,
    rawRequestBody: requestBody,
    responseHeaders: res.respHeaders,
    rawResponseBody: res.body,
    actor: persona,
    actorTenant: tenant,
    ...(actorPrivilege ? { actorPrivilege } : {}),
    startedAt: hop.startedAt,
    endedAt: run.now(),
  })
  run.recordedIds.add(exchangeId)
  const ledgerEx = {
    credKey: hop.wire ? persona : null,
    tenant,
    requestBody,
    responseBody: res.body,
  }
  run.ledger.recordExchange({ ...common, ...ledgerEx, responseHeaders: res.respHeaders })
  run.vault.record({
    origin: url.origin,
    method,
    path: pathAndQuery,
    requestHeaders: headers,
    requestBody: hop.body,
    responseStatus: status,
    responseHeaders: res.respHeaders,
    responseBody: res.body,
    personaLabel: persona,
    hostExchangeId: exchangeId,
  })
  run.observe({ url: url.href, method, status, headers: res.respHeaders, body: res.body })
}
