/**
 * Observed auth-header bookkeeping for `browser_session` personas (capture + headless refresh).
 *
 * Multi-origin apps (app. + api. siblings) send different auth headers per origin; flattening them
 * into one last-origin-wins map attaches the wrong credential to sibling origins. These helpers keep
 * a per-origin map (`observedHeadersByOrigin`) beside the legacy flat `observedHeaders` map, which is
 * still written for backward compatibility with single-map bundles.
 */
import { CREDENTIAL_HEADERS, isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { decodeJwtPayloadObject } from './persona-auth-tokens.ts'

type HeaderMap = Record<string, string>
type HeadersByOrigin = Record<string, HeaderMap>

function hasAuthorization(headers: HeaderMap | undefined): boolean {
  return Boolean(headers && Object.keys(headers).some(name => name.toLowerCase() === 'authorization'))
}

/**
 * Capture-time header maps. `orderedOrigins` lists first-party app origins with `primaryOrigin` last
 * (it wins the flat map). The per-origin map is emitted only when 2+ origins observed headers, so a
 * single-origin capture keeps the exact legacy single-map bundle shape.
 */
export function buildObservedHeaderMaps(
  bucketsByOrigin: ReadonlyMap<string, HeaderMap>,
  orderedOrigins: readonly string[],
  primaryOrigin: string,
  storageJwt: () => string | null,
): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const observedHeaders: HeaderMap = {}
  const byOrigin: HeadersByOrigin = {}
  for (const origin of orderedOrigins) {
    const bucket = bucketsByOrigin.get(origin)
    if (!bucket || !Object.keys(bucket).length) continue
    Object.assign(observedHeaders, bucket)
    byOrigin[origin] = { ...bucket }
  }
  const multiOrigin = Object.keys(byOrigin).length >= 2
  if (!hasAuthorization(observedHeaders) || (multiOrigin && !hasAuthorization(byOrigin[primaryOrigin]))) {
    const jwt = storageJwt()
    if (jwt) {
      if (!hasAuthorization(observedHeaders)) observedHeaders.Authorization = `Bearer ${jwt}`
      if (multiOrigin && !hasAuthorization(byOrigin[primaryOrigin])) {
        byOrigin[primaryOrigin] = { ...(byOrigin[primaryOrigin] ?? {}), Authorization: `Bearer ${jwt}` }
      }
    }
  }
  return { observedHeaders, ...(multiOrigin ? { observedHeadersByOrigin: byOrigin } : {}) }
}

/** A JWT bearer-class value whose `exp` claim is at or before `nowMs` (opaque / exp-less values are never "expired"). */
function isExpiredJwtValue(value: string, nowMs: number): boolean {
  const token = /^Bearer\s+(\S+)$/i.exec(value.trim())?.[1] ?? value.trim()
  if (token.split('.').length !== 3) return false
  const exp = decodeJwtPayloadObject(token)?.exp
  return typeof exp === 'number' && Number.isFinite(exp) && exp * 1000 <= nowMs
}

/**
 * Drop prior headers that can no longer be wire truth before they shadow fresh material: bearer-class credential
 * headers whose JWT `exp <= nowMs`, and every prior anti-forgery replay header (a CSRF token is bound to the session
 * that minted it: one the refresh re-observed comes back from the fresh map under its fresh spelling; one it did not
 * re-observe is dropped). Header classes come from the shared credential-header vocabulary.
 */
function pruneStalePriorHeaders(prior: HeaderMap, nowMs: number): HeaderMap {
  const out: HeaderMap = {}
  for (const [name, value] of Object.entries(prior)) {
    const lower = name.toLowerCase()
    const bearerClass = lower !== 'cookie' && CREDENTIAL_HEADERS.has(lower)
    const antiForgery = !CREDENTIAL_HEADERS.has(lower) && isSessionCaptureHeader(lower)
    if (antiForgery || (bearerClass && isExpiredJwtValue(value, nowMs))) continue
    out[name] = value
  }
  return out
}

/**
 * Refresh-time merge: fresh headers win per origin over prior ones and prior per-origin buckets for
 * origins not re-observed are preserved (never dropped on refresh). A legacy single-map prior bundle
 * upgrades to a per-origin map only when the refresh observed 2+ origins, seeding the target origin
 * from the prior flat map so it keeps its credential. Prior bearers expired at `nowMs` and prior CSRF headers
 * not re-observed are dropped first, so a dead wire bearer never shadows a fresh storage token
 * (`storageJwt` receives the pruned prior target headers).
 */
export function mergeRefreshObservedHeaders(params: {
  targetOrigin: string
  nowMs: number
  priorObservedHeaders?: HeaderMap | undefined
  priorObservedHeadersByOrigin?: HeadersByOrigin | undefined
  freshObservedHeaders: HeaderMap
  freshObservedHeadersByOrigin: HeadersByOrigin
  storageJwt: (priorTargetHeaders: HeaderMap | undefined) => string | null
}): { observedHeaders: HeaderMap; observedHeadersByOrigin?: HeadersByOrigin } {
  const fresh = params.freshObservedHeadersByOrigin
  const priorFlat = params.priorObservedHeaders
    ? pruneStalePriorHeaders(params.priorObservedHeaders, params.nowMs)
    : undefined
  const prior: HeadersByOrigin = {}
  for (const [origin, headers] of Object.entries(params.priorObservedHeadersByOrigin ?? {})) {
    prior[origin] = pruneStalePriorHeaders(headers, params.nowMs)
  }
  const observedHeaders: HeaderMap = { ...(priorFlat ?? {}), ...params.freshObservedHeaders }
  const hadPerOrigin = Object.keys(prior).length > 0
  const perOrigin = hadPerOrigin || Object.keys(fresh).length >= 2
  const byOrigin: HeadersByOrigin = {}
  if (perOrigin) {
    if (!hadPerOrigin && Object.keys(priorFlat ?? {}).length) {
      byOrigin[params.targetOrigin] = { ...priorFlat }
    }
    for (const [origin, headers] of Object.entries(prior)) byOrigin[origin] = { ...headers }
    for (const [origin, headers] of Object.entries(fresh)) byOrigin[origin] = { ...(byOrigin[origin] ?? {}), ...headers }
  }
  const freshTargetAuth = hasAuthorization(params.freshObservedHeaders)
  if (!freshTargetAuth) {
    const jwt = params.storageJwt(prior[params.targetOrigin] ?? priorFlat)
    if (jwt) {
      observedHeaders.Authorization = `Bearer ${jwt}`
      if (perOrigin && !hasAuthorization(fresh[params.targetOrigin])) {
        byOrigin[params.targetOrigin] = { ...(byOrigin[params.targetOrigin] ?? {}), Authorization: `Bearer ${jwt}` }
      }
    }
  }
  return { observedHeaders, ...(perOrigin && Object.keys(byOrigin).length ? { observedHeadersByOrigin: byOrigin } : {}) }
}

/**
 * Observe auth headers on persona (non-IdP) origins, kept per origin plus a flat last-wins map.
 *
 * Scope is the exact canonical origin (scheme + host + non-default port, via the shared `normalizeScopeOrigin`
 * primitive): a host-only match would capture credentials sent to a different port or scheme on the same host
 * (e.g. a same-host IdP on another port, or plaintext `http:` beside an `https:` target) into the target bundle.
 */
export function createTargetRequestObserver(
  observedOrigins: ReadonlySet<string>,
  targetOrigin: string,
): {
  observedHeaders: Record<string, string>
  observedHeadersByOrigin: Record<string, Record<string, string>>
  onRequest: (req: unknown) => void
} {
  const observedHeaders: Record<string, string> = {}
  const observedHeadersByOrigin: Record<string, Record<string, string>> = {}
  const canonicalTarget = normalizeScopeOrigin(targetOrigin)
  if (!canonicalTarget) throw new Error(`createTargetRequestObserver: targetOrigin "${targetOrigin}" is not a valid origin`)
  const scope = new Set<string>([canonicalTarget])
  for (const origin of observedOrigins) {
    const canonical = normalizeScopeOrigin(origin)
    if (!canonical) throw new Error(`createTargetRequestObserver: observed origin "${origin}" is not a valid origin`)
    scope.add(canonical)
  }

  const onRequest = (rawReq: unknown) => {
    if (!rawReq || typeof rawReq !== 'object') return
    const req = rawReq as { url?: () => string; headers?: () => Record<string, string> }
    if (typeof req.url !== 'function' || typeof req.headers !== 'function') return
    const reqOrigin = normalizeScopeOrigin(req.url())
    if (!reqOrigin || !scope.has(reqOrigin)) return

    const hdrs = req.headers()
    for (const [name, value] of Object.entries(hdrs)) {
      if (!isSessionCaptureHeader(name)) continue
      const trimmed = typeof value === 'string' ? value.trim() : ''
      if (!trimmed || /[\r\n\0]/.test(trimmed)) continue
      const canonical = name.toLowerCase() === 'authorization' ? 'Authorization' : name
      observedHeaders[canonical] = trimmed
      ;(observedHeadersByOrigin[reqOrigin] ??= {})[canonical] = trimmed
    }
  }

  return { observedHeaders, observedHeadersByOrigin, onRequest }
}
