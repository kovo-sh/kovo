/**
 * Behavioral session liveness oracle + wire-truth credential precedence (Council 14, Wave 2A).
 *
 * 1. `verifySessionLiveness(probeFn, signature)`: a refreshed browser session is only "refreshed" when
 *    the verify probe classifies it as alive. Login redirects, anonymous login shells, HTTP auth
 *    challenges and typed protocol denials produce a `dead` verdict. MFA / CAPTCHA / lockout
 *    interstitials are a typed `blocked` verdict. Neither may silently downgrade to anonymous.
 * 2. `selectWireTruthCredential(wireCreds, storageCreds)`: per-origin precedence — a wire-observed
 *    bearer-class header (opaque OR JWT) > wire cookies/CSRF > storage tokens, where storage tokens
 *    rank access > unknown > `id_token`. A credential observed for one origin never binds to another.
 */
import { createHash } from 'node:crypto'
import { decodeProtocolResponse, formatOperationKey, semanticHttpStatus } from '../../protocol/index.ts'
import type { DecodedRequest, DecodedResponse, ProtocolResponseInput } from '../../protocol/index.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { bindBearerToOrigin } from './persona-cookie-jar.ts'
import { decodeJwtPayloadObject, isJwtTokenCharCode } from './persona-auth-tokens.ts'
import type { AuthLivenessCalibration } from './spi.ts'

export interface AuthLivenessSignature extends AuthLivenessCalibration {
  verifyMethod: string
  verifyPath: string
}

export type SessionLivenessState =
  | { status: 'alive' }
  | {
      status: 'dead'
      reason: 'redirect_login' | 'login_shell' | 'unauthorized_status'
        | 'graphql_unauthenticated' | 'protocol_unauthenticated' | 'revoked'
    }
  | { status: 'blocked'; reason: 'mfa' | 'captcha' | 'lockout' }
  | { status: 'inconclusive'; reason: 'server_error' | 'unexpected_status' }
type FailedLiveness = Exclude<SessionLivenessState, { status: 'alive' }>

export interface LivenessProbeResult {
  /** Final HTTP status (`undefined` when the transport exposed none). */
  status?: number | undefined
  /** Final URL after redirects / client-side routing; `location` = 3xx target for non-following probes. */
  finalUrl?: string | undefined
  location?: string | undefined
  headers?: Readonly<Record<string, string | string[] | undefined>> | undefined
  /** Raw response body (JSON / GraphQL envelopes) and rendered DOM (SPA shells render client-side). */
  body?: string | undefined
  renderedBody?: string | undefined
}

export type LivenessProbeFn = (method: string, path: string) => Promise<LivenessProbeResult>

/** Physical bound on probe bytes inspected / fingerprinted. */
export const LIVENESS_MAX_BODY_BYTES = 262_144

// These route shapes are checked against parsed HTTP(S) paths, never the raw Location string.
const LOGIN_PATH_RE = /\/(?:log[-_]?in|sign[-_]?in|signon|authenticate|authorize)(?:\.html?)?$/i
const IDP_PATH_RE = /\/(?:session\/new|(?:oidc|openid-connect)\/auth|oauth2?(?:\/[^/]+)?(?:\/v[\d.]+)?\/(?:authorize|auth))$/i
const LOGIN_ACTION_PATH_RE = /\/(?:bin|wiki\/[^/]+)\/login\/[^/]+\/[^/.]+$/i
const LOCAL_AUTH_PATH_RE = /\/(?:auth|sso)$/i
const LOGIN_REDIRECT_QUERY_RE = /[?&](?:session_expired|expired|reauth)=(?:1|true)(?:&|$)/i
const MFA_PATH_RE = /\/(?:mfa|2fa|otp|totp|two[-_]?factor|second[-_]?factor|verify[-_]?(?:device|otp|code))(?:[/?#.]|$)/i
const CAPTCHA_PATH_RE = /\/(?:captcha|challenge|cdn-cgi\/challenge-platform)(?:[/?#.]|$)/i
const LOCKOUT_PATH_RE = /\/(?:locked|lockout|account[-_]?locked)(?:[/?#.]|$)/i
const MFA_BODY_RE = /needs_second_factor|mfa_required|totp_required|autocomplete=["']?one-time-code|enter (?:the |your )?(?:6-digit |verification |authentication |one-time |security )code/i
const CAPTCHA_BODY_RE = /verify (?:you are|you're|that you are) (?:a )?human|complete the (?:captcha|security check)|cf-chl-|cf_chl_opt|captcha_required/i
const LOCKOUT_BODY_RE = /account (?:has been |is )?(?:temporarily )?locked|too many (?:failed )?(?:login |sign-in )?attempts|account_locked/i
const AUTH_CHALLENGE_ERROR_RE = /(?:^|[\s,])error\s*=\s*(?:"([^"]*)"|([^\s,]+))/i
const REVOKED_DESCRIPTION_RE = /(?:^|[\s,])error_description\s*=\s*"token revoked"(?=\s|,|$)/i
const REVOKED_AUTH_CODES: ReadonlySet<unknown> = new Set(['session_revoked', 'token_revoked'])
const EXPIRED_AUTH_CODES = new Set(['session_expired', 'token_expired', 'jwt_expired', 'invalid_token'])
const HTML_DOC_RE = /^\s*(?:<!doctype\s+html|<html[\s>])/i
const PASSWORD_INPUT_RE = /<input\b[^>]*\btype\s*=\s*["']?password\b/gi
const SIGN_IN_TEXT_RE = /\b(?:sign|log)\s?in\b/i
const LOGOUT_TEXT_RE = /\b(?:sign|log)\s?out\b/i
const DATA_REQUEST_PATH_RE = /(?:^|\/)(?:api|graphql|trpc|rpc|v\d+)(?:\/|$|\?)/i
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const RPC_REDIRECT_HEADERS = ['x-action-redirect', 'x-nextjs-redirect'] as const
const PROBE_BASE = 'http://liveness.invalid'

const AUTH_DEAD_REASONS = { 401: 'http_401', 407: 'http_407', 419: 'http_419', 440: 'http_440' } as const
/** HTTP status codes that explicitly challenge or indicate an expired session. */
export const AUTH_DEAD_STATUSES: ReadonlySet<number> = new Set(Object.keys(AUTH_DEAD_REASONS).map(Number))

export interface SessionExpiryRequestContext {
  method?: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: unknown
}

export interface SessionExpiryResponseInput extends LivenessProbeResult, AuthLivenessCalibration {
  status: number
  /** Request that produced the response; enables exact protocol decoding and structural SPA login-shell detection. */
  request?: SessionExpiryRequestContext | null
  /** Calibrated {@link fingerprintLoginShell} of the target's unauthenticated login shell document. */
  loginShellFingerprint?: string | null
}

export type SessionExpiryReason =
  | 'http_401'
  | 'http_407'
  | 'http_419'
  | 'http_440'
  | 'http_403_session_expired'
  | 'login_redirect'
  | 'clerk_signed_out'
  | 'protocol_unauthenticated'
  | 'spa_login_shell'
  | 'rpc_login_redirect'

export interface SessionExpirySignal {
  expired: boolean
  reason: SessionExpiryReason | null
  redirectTarget?: string
}

type AuthStateObservation = LivenessProbeResult & AuthLivenessCalibration & {
  request?: SessionExpiryRequestContext | null
  requestPath?: string
  loginShellFingerprint?: string | null
}

type AuthState = Exclude<SessionLivenessState, { status: 'dead' }> | {
  status: 'dead'
  reason: SessionExpiryReason
  redirectTarget?: string
  revoked?: true
  graphql?: true
}

const capBody = (text: string | undefined): string =>
  !text ? '' : text.length > LIVENESS_MAX_BODY_BYTES ? text.substring(0, LIVENESS_MAX_BODY_BYTES) : text

function httpUrl(raw: string | undefined | null, base = PROBE_BASE): URL | null {
  if (!raw || !URL.canParse(raw, base)) return null
  const url = new URL(raw, base)
  return (url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password ? url : null
}

const normalizedPath = (url: URL): string => url.pathname.replace(/\/+$/, '') || '/'

function matchesLoginPath(target: URL, configured: URL | null, local: boolean): boolean {
  const path = normalizedPath(target)
  const expected = configured && normalizedPath(configured)
  if (configured?.origin === target.origin && expected &&
      (path === expected || (expected !== '/' && path.startsWith(`${expected}/`)))) return true
  return LOGIN_PATH_RE.test(path) || IDP_PATH_RE.test(path) || LOGIN_ACTION_PATH_RE.test(path) ||
    (local && LOCAL_AUTH_PATH_RE.test(path))
}

function isLoginRedirect(target: URL, configured: URL | null, requestOrigin: string): boolean {
  const local = target.origin === requestOrigin
  return matchesLoginPath(target, configured, local) || (local && LOGIN_REDIRECT_QUERY_RE.test(target.search))
}

function flatHeaders(headers: LivenessProbeResult['headers']): Record<string, string> {
  const entries: Array<[string, string]> = []
  for (const [name, value] of Object.entries(headers ?? {})) {
    const first = typeof value === 'string' ? value : value?.[0]
    if (first !== undefined) entries.push([name.toLowerCase(), first])
  }
  return Object.fromEntries(entries)
}

function stableDocument(body: string): string {
  return capBody(body)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script>')
    .replace(/\s(?:nonce|integrity|value|content)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/[A-Za-z0-9+/_=-]{24,}/g, '#')
    .replace(/\d+/g, '0')
    .replace(/\s+/g, ' ')
    .trim()
}

/** Stable body fingerprint for comparing authenticated, anonymous and catch-all responses. */
export function fingerprintLivenessBody(body: string): string {
  return createHash('sha256').update(stableDocument(body)).digest('hex').substring(0, 32)
}

export function fingerprintLoginShell(html: string | null | undefined): string | null {
  return typeof html === 'string' && HTML_DOC_RE.test(html) ? fingerprintLivenessBody(html) : null
}

function isDataRequest(req: SessionExpiryRequestContext): boolean {
  const method = (req.method ?? 'GET').toUpperCase()
  if (method !== 'GET' && method !== 'HEAD') return true
  const accept = flatHeaders(req.headers).accept ?? ''
  return (/json/i.test(accept) && !/html/i.test(accept)) || DATA_REQUEST_PATH_RE.test(req.pathAndQuery)
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null
}

function parseBody(body: string): unknown {
  try { return JSON.parse(body) as unknown } catch { return null } // No typed JSON evidence.
}

/** Without a captured request, the envelope shape supplies only the codec and batch bit. */
function envelopeRequest(json: unknown): DecodedRequest | null {
  const items = Array.isArray(json) ? json : [json]
  if (!items.length) return null
  const transport = items.every(it => Array.isArray(asRecord(it)?.errors)) ? 'graphql'
    : items.every(it => asRecord(asRecord(it)?.error)) ? 'trpc' : null
  if (!transport) return null
  const key = { transport, origin: '', method: 'GET', pathTemplate: '/', opId: '' } as const
  return {
    transport, key, opId: key.opId, operationKey: formatOperationKey(key),
    isBatch: Array.isArray(json), isReadOperation: false, args: {}, argSlots: [],
  }
}

function decodeAuthEnvelope(
  response: ProtocolResponseInput,
  request: SessionExpiryRequestContext | null | undefined,
  origin: string,
): DecodedResponse | null {
  if (request) {
    const { pathAndQuery, ...context } = request
    return decodeProtocolResponse({ ...context, origin, path: pathAndQuery }, response)
  }
  const body = response.body?.trimStart()
  if (!body || !/^[[{]/.test(body)) return null
  const json = parseBody(body)
  const envelope = envelopeRequest(json)
  return envelope ? decodeProtocolResponse(envelope, { ...response, json }) : null
}

function blockedAuthState(
  status: number | undefined,
  movedPath: string,
  body: string,
  rendered: string,
): Extract<AuthState, { status: 'blocked' }> | null {
  if (status === 423 || LOCKOUT_PATH_RE.test(movedPath)) return { status: 'blocked', reason: 'lockout' }
  if (MFA_PATH_RE.test(movedPath)) return { status: 'blocked', reason: 'mfa' }
  if (CAPTCHA_PATH_RE.test(movedPath)) return { status: 'blocked', reason: 'captcha' }
  if (movedPath || (status ?? 200) >= 400 || !LOGOUT_TEXT_RE.test(rendered)) {
    const text = body === rendered ? body : `${body}\n${rendered}`
    if (CAPTCHA_BODY_RE.test(text)) return { status: 'blocked', reason: 'captcha' }
    if (MFA_BODY_RE.test(text)) return { status: 'blocked', reason: 'mfa' }
    if (LOCKOUT_BODY_RE.test(text)) return { status: 'blocked', reason: 'lockout' }
  }
  return null
}

function isLoginShell(input: AuthStateObservation, rendered: string): boolean {
  const anonymous = input.loginShellFp ?? input.loginShellFingerprint
  if (rendered && (anonymous || input.authenticatedBodyFp || input.spaCatchallFp)) {
    const observed = fingerprintLivenessBody(rendered)
    if (observed === input.authenticatedBodyFp || observed === input.spaCatchallFp) return false
    if (observed === anonymous) return true
  }
  const passwords = rendered.match(PASSWORD_INPUT_RE)?.length ?? 0
  if (HTML_DOC_RE.test(rendered) && input.request && isDataRequest(input.request)) return passwords > 0
  return Boolean(input.requestPath && passwords === 1 && SIGN_IN_TEXT_RE.test(rendered) && !LOGOUT_TEXT_RE.test(rendered))
}

/** Classify a response against the authenticated status and anonymous login signature when available. */
export function classifyAuthState(input: AuthStateObservation): AuthState {
  const { status } = input
  const headers = flatHeaders(input.headers)
  const requestOrigin = httpUrl(input.requestOrigin)?.origin
  const requested = httpUrl(input.request?.pathAndQuery ?? input.requestPath, requestOrigin)
  const base = requestOrigin ?? requested?.origin ?? PROBE_BASE
  const final = httpUrl(input.finalUrl, base)
  const login = httpUrl(input.loginUrl, base)
  const explicitLocation = input.location ?? (status !== undefined && REDIRECT_STATUSES.has(status) ? headers.location : undefined)
  const location = explicitLocation?.trim()
  const landed = location ? httpUrl(location, final?.href ?? requested?.href ?? base) : final
  const moved = landed && (Boolean(location) || !requested || normalizedPath(landed) !== normalizedPath(requested) ||
    landed.search !== requested.search || (base !== PROBE_BASE && landed.origin !== base))
  const body = capBody(input.body)
  const rendered = capBody(input.renderedBody) || body

  const blocked = blockedAuthState(status, moved ? landed.pathname : '', body, rendered)
  if (blocked) return blocked
  // The final status of a followed cross-origin hop belongs to the destination.
  const redirectOrigin = location ? final?.origin ?? base : base
  const loginRedirect = moved && isLoginRedirect(landed, login, redirectOrigin)
  if (!location && final && base !== PROBE_BASE && final.origin !== base) {
    if (loginRedirect) return { status: 'dead', reason: 'login_redirect', redirectTarget: final.href }
    if (status !== undefined && status >= 400) return { status: 'inconclusive', reason: 'unexpected_status' }
    return { status: 'alive' }
  }
  // A provider's explicit wire status is preserved for callers that distinguish an intentional sign-out.
  if (headers['x-clerk-auth-status']?.trim().toLowerCase() === 'signed-out') {
    return { status: 'dead', reason: 'clerk_signed_out' }
  }
  const challenge = headers['www-authenticate'] ?? ''
  const challengeError = AUTH_CHALLENGE_ERROR_RE.exec(challenge)
  const challengeCode = (challengeError?.[1] ?? challengeError?.[2])?.toLowerCase()
  const denial = (status === 401 || status === 403) && body.length === input.body?.length
    ? asRecord(parseBody(body)) : null
  const code = denial?.error ?? denial?.code ?? denial?.error_code
  const revoked = (status === 401 || status === 403) &&
    (REVOKED_AUTH_CODES.has(code) || REVOKED_AUTH_CODES.has(challengeCode) || REVOKED_DESCRIPTION_RE.test(challenge))
  if (status !== undefined && AUTH_DEAD_STATUSES.has(status)) {
    return { status: 'dead', reason: AUTH_DEAD_REASONS[status as keyof typeof AUTH_DEAD_REASONS], ...(revoked ? { revoked } : {}) }
  }
  if (status === 403) {
    const matchedAnonymous = input.expectedStatus !== undefined && input.expectedStatus >= 200 &&
      input.expectedStatus < 400 && input.anonymousStatus === status
    if (revoked || challengeCode === 'invalid_token' || (typeof code === 'string' && EXPIRED_AUTH_CODES.has(code)) || matchedAnonymous) {
      return { status: 'dead', reason: 'http_403_session_expired', ...(revoked ? { revoked } : {}) }
    }
  }

  if (loginRedirect) {
    return { status: 'dead', reason: 'login_redirect', redirectTarget: location ?? landed.href }
  }

  if (status === undefined || (status >= 200 && status < 300)) {
    if ((!requested || !matchesLoginPath(requested, login, true)) && (!moved || landed.origin === base)) {
      if (isLoginShell(input, rendered)) return { status: 'dead', reason: 'spa_login_shell' }
      if (input.request) {
        for (const name of RPC_REDIRECT_HEADERS) {
          const raw = headers[name]?.split(';')[0]?.trim()
          const target = httpUrl(raw, requested?.href ?? base)
          if (raw && target && isLoginRedirect(target, login, base)) {
            return { status: 'dead', reason: 'rpc_login_redirect', redirectTarget: raw }
          }
        }
      }
    }
    const decoded = body.length === (input.body?.length ?? 0)
      ? decodeAuthEnvelope({ status: status ?? 200, headers, body }, input.request, base) : null
    const headerRedirect = decoded?.denialReason === 'auth_redirect' && RPC_REDIRECT_HEADERS.some(name => Boolean(headers[name]))
    if (!headerRedirect && decoded?.transport !== 'rest' && decoded?.outcome === 'denied' && !decoded.hasSubstantiveData &&
        semanticHttpStatus(status ?? 200, decoded) === 401) {
      return { status: 'dead', reason: 'protocol_unauthenticated', ...(decoded.transport === 'graphql' ? { graphql: true } : {}) }
    }
  }

  if (status !== undefined && status >= 500) return { status: 'inconclusive', reason: 'server_error' }
  if (status !== undefined && status >= 400 && input.expectedStatus !== undefined && status !== input.expectedStatus) {
    return { status: 'inconclusive', reason: 'unexpected_status' }
  }
  return { status: 'alive' }
}

/** Preserve the existing browser refresh verdict names over the shared classification. */
export function classifyLivenessProbe(probe: LivenessProbeResult, signature: AuthLivenessSignature): SessionLivenessState {
  const verdict = classifyAuthState({ ...probe, ...signature, requestPath: signature.verifyPath })
  if (verdict.status !== 'dead') return verdict
  if (verdict.revoked) return { status: 'dead', reason: 'revoked' }
  switch (verdict.reason) {
    case 'login_redirect':
    case 'rpc_login_redirect': return { status: 'dead', reason: 'redirect_login' }
    case 'spa_login_shell': return { status: 'dead', reason: 'login_shell' }
    case 'protocol_unauthenticated':
      return { status: 'dead', reason: verdict.graphql ? 'graphql_unauthenticated' : 'protocol_unauthenticated' }
    default: return { status: 'dead', reason: 'unauthorized_status' }
  }
}

/**
 * Probe the verify endpoint and classify the session. `isRevoked` (vault revocation epoch) is checked
 * before AND after the probe, so a revocation that lands mid-probe still fails closed.
 */
export async function verifySessionLiveness(
  probeFn: LivenessProbeFn,
  signature: AuthLivenessSignature,
  isRevoked?: () => boolean,
): Promise<SessionLivenessState> {
  if (isRevoked?.()) return { status: 'dead', reason: 'revoked' }
  const probe = await probeFn(signature.verifyMethod, signature.verifyPath)
  if (isRevoked?.()) return { status: 'dead', reason: 'revoked' }
  return classifyLivenessProbe(probe, signature)
}

export type SessionLivenessFailureCode = 'SESSION_DEAD' | 'SESSION_BLOCKED' | 'SESSION_INCONCLUSIVE'

/** Typed refusal: a refresh whose liveness probe was not `alive` never reports `refreshed`. */
export class SessionLivenessError extends Error {
  readonly verdict: FailedLiveness
  readonly code: SessionLivenessFailureCode
  constructor(verdict: FailedLiveness) {
    super(`Browser session refresh refused: liveness probe ${verdict.status} (${verdict.reason}).`)
    this.name = 'SessionLivenessError'
    this.verdict = verdict
    this.code = verdict.status === 'dead' ? 'SESSION_DEAD' : verdict.status === 'blocked' ? 'SESSION_BLOCKED' : 'SESSION_INCONCLUSIVE'
  }
}

/** Validate a refresh verify path (relative, `/`-rooted) and bound its length. */
export function normalizeVerifyPath(raw?: string): string {
  const trimmed = (raw ?? '/').trim()
  if (!trimmed) return '/'
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) throw new Error('verifyPath must be a relative path starting with "/".')
  return trimmed.substring(0, 512)
}

interface NavigationRequest {
  url?(): string
  redirectedFrom?(): NavigationRequest | null
}

function initialNavigationOrigin(request: NavigationRequest | undefined): string | undefined {
  const visited = new Set<NavigationRequest>()
  for (let hop = request; hop && !visited.has(hop); ) {
    visited.add(hop)
    const previous = hop.redirectedFrom?.()
    if (!previous) return httpUrl(hop.url?.())?.origin
    hop = previous
  }
  return undefined
}

/**
 * Classify an already-settled refresh navigation (no second request) and throw `SessionLivenessError`
 * unless the session is provably alive. Unreadable bodies (redirect hops, detached frames) carry no
 * evidence; URL + status still apply.
 */
export async function assertBrowserSessionLive(params: {
  page: { url(): string; content?(): Promise<string> }
  navResponse: unknown
  verifyPath: string
  isRevoked?: (() => boolean) | undefined
  signature?: Partial<AuthLivenessSignature>
}): Promise<void> {
  const { page } = params
  const response = (params.navResponse && typeof params.navResponse === 'object' ? params.navResponse : {}) as {
    status?(): number
    headers?(): Record<string, string>
    text?(): Promise<string>
    request?(): NavigationRequest
  }
  const probeFn: LivenessProbeFn = async () => ({
    status: typeof response.status === 'function' ? response.status() : undefined,
    finalUrl: page.url(),
    headers: typeof response.headers === 'function' ? response.headers() : undefined,
    body: typeof response.text === 'function' ? await response.text().catch(() => undefined) : undefined,
    renderedBody: typeof page.content === 'function' ? await page.content().catch(() => undefined) : undefined,
  })
  const signature: AuthLivenessSignature = {
    verifyMethod: 'GET', requestOrigin: initialNavigationOrigin(response.request?.()),
    ...params.signature, verifyPath: params.verifyPath,
  }
  const verdict = await verifySessionLiveness(probeFn, signature, params.isRevoked)
  if (verdict.status !== 'alive') throw new SessionLivenessError(verdict)
}

export type StorageTokenKind = 'access' | 'unknown' | 'id'
export interface StorageTokenCandidate { origin: string; keyPath: string; value: string; kind: StorageTokenKind }

export type WireTruthCredential =
  | { origin: string; source: 'wire_bearer'; headers: Record<string, string>; token: string; tokenShape: 'jwt' | 'opaque' }
  | { origin: string; source: 'wire_session'; headers: Record<string, string> }
  | { origin: string; source: 'storage_token'; headers: { Authorization: string }; token: string; kind: StorageTokenKind }

const WIRE_BEARER_HEADER_RE = /^(?:authorization|x-api-key|x-auth-token|x-access-token)$/i
const WIRE_SESSION_HEADER_RE = /^(?:cookie|x-csrf-token|x-xsrf-token)$/i
const OPAQUE_TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,8192}$/
const KIND_RANK: Record<StorageTokenKind, number> = { access: 0, unknown: 1, id: 2 }
const byKindRank = (a: StorageTokenCandidate, b: StorageTokenCandidate) => KIND_RANK[a.kind] - KIND_RANK[b.kind]
/** JSON nesting walked inside one storage value. */
const MAX_STORAGE_SCAN_DEPTH = 3
/** Storage values larger than this are never parsed for tokens. */
const MAX_STORAGE_VALUE_BYTES = 65_536

function isJwtShaped(value: string): boolean {
  if (value.length <= 40 || value.length >= 8192 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0]!.length < 8 || parts[1]!.length < 8) return false
  for (let index = 0; index < value.length; index += 1) {
    if (!isJwtTokenCharCode(value.charCodeAt(index))) return false
  }
  return true
}

const bearerTokenOf = (value: string): string | null => /^Bearer\s+(\S+)$/i.exec(value.trim())?.[1] ?? null

/** Claims (`token_use` / `typ`) beat key names; `scope`/`scp` marks access, `nonce` without scope marks ID. */
export function classifyStorageToken(keyPath: string, value: string): StorageTokenKind {
  const claims = isJwtShaped(value) ? decodeJwtPayloadObject(value) : null
  const use = String(claims?.token_use ?? claims?.typ ?? '').toLowerCase()
  if (use === 'id') return 'id'
  if (use === 'access' || use === 'at+jwt') return 'access'
  const segments = keyPath.split(/[^A-Za-z0-9_-]+/).filter(Boolean)
  const keyIs = (flat: string, camel: RegExp) => segments.some(seg => seg.replace(/[-_]/g, '').toLowerCase() === flat || camel.test(seg))
  if (keyIs('idtoken', /[a-z]IdToken$/)) return 'id'
  if (keyIs('accesstoken', /[a-z]AccessToken$/)) return 'access'
  if (claims && (claims.scope !== undefined || claims.scp !== undefined)) return 'access'
  return claims && claims.nonce !== undefined ? 'id' : 'unknown'
}

/** JWTs under any key, plus opaque values only under an explicit access-token key; best kind first. */
export function collectStorageTokenCandidates(origin: string, entries: Iterable<readonly [string, string]>): StorageTokenCandidate[] {
  const out = new Map<string, StorageTokenCandidate>()
  const push = (keyPath: string, value: string) => {
    const kind = classifyStorageToken(keyPath, value)
    const prior = out.get(value)
    if (!prior || KIND_RANK[kind] < KIND_RANK[prior.kind]) out.set(value, { origin, keyPath, value, kind })
  }
  const visit = (value: unknown, keyPath: string, depth: number): void => {
    if (depth > MAX_STORAGE_SCAN_DEPTH || value === null || value === undefined) return
    if (Array.isArray(value)) return value.forEach((item, index) => visit(item, `${keyPath}[${index}]`, depth + 1))
    if (typeof value === 'object') {
      for (const [key, nested] of Object.entries(value as Record<string, unknown>)) visit(nested, `${keyPath}.${key}`, depth + 1)
      return
    }
    if (typeof value !== 'string') return
    const trimmed = value.trim()
    if (isJwtShaped(trimmed)) return push(keyPath, trimmed)
    if (classifyStorageToken(keyPath, '') === 'access' && OPAQUE_TOKEN_RE.test(trimmed)) return push(keyPath, trimmed)
    if (/^[{["]/.test(trimmed) && trimmed.length <= MAX_STORAGE_VALUE_BYTES) {
      try { visit(JSON.parse(trimmed), keyPath, depth + 1) } catch { /* plain string, not JSON */ }
    }
  }
  for (const [key, value] of entries) {
    if (typeof value === 'string' && value.length <= MAX_STORAGE_VALUE_BYTES) visit(value, key, 0)
  }
  return [...out.values()].sort(byKindRank)
}

/** Storage token candidates of `storageState`, restricted to the given origins. */
export function storageStateTokenCandidates(storageState: PlaywrightStorageState, origins: ReadonlySet<string>): StorageTokenCandidate[] {
  return storageState.origins
    .filter(entry => origins.has(entry.origin))
    .flatMap(entry => collectStorageTokenCandidates(entry.origin, entry.localStorage.map(item => [item.name, item.value] as const)))
}

/** Per-origin precedence: wire bearer-class header > wire cookies/CSRF > best-ranked storage token. */
export function selectWireTruthCredential(
  wireCreds: Readonly<Record<string, Readonly<Record<string, string>>>>,
  storageCreds: readonly StorageTokenCandidate[],
): Map<string, WireTruthCredential> {
  const out = new Map<string, WireTruthCredential>()
  for (const [origin, raw] of Object.entries(wireCreds)) {
    const headers = Object.fromEntries(Object.entries(raw).filter(([, value]) => typeof value === 'string' && value.trim().length > 0))
    const bearer = Object.entries(headers).find(([name]) => WIRE_BEARER_HEADER_RE.test(name))
    if (bearer) {
      const token = bearerTokenOf(bearer[1]) ?? bearer[1].trim()
      out.set(origin, { origin, source: 'wire_bearer', headers, token, tokenShape: isJwtShaped(token) ? 'jwt' : 'opaque' })
    } else if (Object.keys(headers).some(name => WIRE_SESSION_HEADER_RE.test(name))) {
      out.set(origin, { origin, source: 'wire_session', headers })
    }
  }
  for (const { origin, value: token, kind } of [...storageCreds].sort(byKindRank)) {
    if (!out.has(origin)) out.set(origin, { origin, source: 'storage_token', headers: { Authorization: `Bearer ${token}` }, token, kind })
  }
  return out
}

/**
 * Refresh-time storage fallback for `targetOrigin`: `null` whenever a wire-observed bearer (fresh, or a
 * prior one that did not originate from storage) exists, so storage — least of all an `id_token` —
 * never overwrites wire truth. A prior bearer copied from storage is refreshed from fresh storage.
 */
export function wireTruthStorageBearer(params: {
  targetOrigin: string
  priorHeaders?: Readonly<Record<string, string>> | undefined
  freshHeaders: Readonly<Record<string, string>>
  priorStorage: PlaywrightStorageState
  freshStorage: PlaywrightStorageState
  origins: ReadonlySet<string>
}): string | null {
  const priorStorageTokens = new Set(storageStateTokenCandidates(params.priorStorage, params.origins).map(c => c.value))
  const priorBearer = Object.entries(params.priorHeaders ?? {}).find(([name]) => name.toLowerCase() === 'authorization')
  const priorFromStorage = Boolean(priorBearer && priorStorageTokens.has(bearerTokenOf(priorBearer[1]) ?? ''))
  const wire: Record<string, string> = priorFromStorage
    ? Object.fromEntries(Object.entries(params.freshHeaders).filter(([name]) => WIRE_BEARER_HEADER_RE.test(name)))
    : { ...params.priorHeaders, ...params.freshHeaders }
  const storage = storageStateTokenCandidates(params.freshStorage, new Set([params.targetOrigin]))
  const pick = selectWireTruthCredential({ [params.targetOrigin]: wire }, storage).get(params.targetOrigin)
  return pick?.source === 'storage_token' ? pick.token : null
}

/**
 * Login-time: record a wire `Authorization: Bearer` (opaque or JWT) per in-scope origin. Returns the
 * token (any origin) so callers can still scrub it; out-of-scope origins never contribute a credential.
 */
export function observeWireBearer(
  sink: Map<string, Record<string, string>>,
  reqUrl: string,
  headers: Record<string, string> | undefined,
  inScope: (origin: string) => boolean,
): string | null {
  const token = bearerTokenOf(headers?.authorization ?? headers?.Authorization ?? '')
  if (!token || !OPAQUE_TOKEN_RE.test(token)) return null
  const origin = URL.canParse(reqUrl) ? new URL(reqUrl).origin : null
  if (origin && inScope(origin)) sink.set(origin, { ...sink.get(origin), Authorization: `Bearer ${token}` })
  return token
}

/** Dump `localStorage` + `sessionStorage` of the current page as storage token candidates. */
export async function harvestStorageTokenCandidates(page: {
  url(): string
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
}): Promise<StorageTokenCandidate[]> {
  const pageUrl = page.url()
  if (!URL.canParse(pageUrl)) return [] // no page origin: storage tokens cannot be bound to any origin
  const entries = await page.evaluate(() => {
    const dump: Array<[string, string]> = []
    for (const read of [() => window.localStorage, () => window.sessionStorage]) {
      let store: Storage
      try { store = read() } catch { continue }
      for (let i = 0; i < store.length; i += 1) {
        const key = store.key(i)
        const value = key ? store.getItem(key) : null
        if (key && value && value.length <= 65_536) dump.push([key, value])
      }
    }
    return dump
  }).catch(() => [] as Array<[string, string]>) // storage blocked on opaque origins: cookie-only login stays valid
  return Array.isArray(entries) ? collectStorageTokenCandidates(new URL(pageUrl).origin, entries) : []
}

/**
 * Per-origin login bearers: each origin keeps its own wire-truth credential. `primary` (bearer-only
 * sessions) prefers the target origin's pick, then any wire bearer, then any storage token.
 */
export function selectLoginWireTruthBearers(
  targetOrigin: string,
  wireByOrigin: ReadonlyMap<string, Record<string, string>>,
  storage: readonly StorageTokenCandidate[],
): { primary: string | null; byOrigin: Map<string, string>; storageTokens: string[] } {
  const picks = [...selectWireTruthCredential(Object.fromEntries(wireByOrigin), storage).values()]
  const tokenPicks = picks.flatMap(pick => (pick.source === 'wire_session' ? [] : [pick]))
  const byOrigin = new Map(tokenPicks.map(pick => [pick.origin, pick.token] as const))
  const fallback = tokenPicks.find(pick => pick.source === 'wire_bearer') ?? tokenPicks[0]
  return { primary: byOrigin.get(targetOrigin) ?? fallback?.token ?? null, byOrigin, storageTokens: storage.map(c => c.value) }
}

/** Bind each origin's own login bearer to that origin's header bucket (never cross-origin). */
export function bindWireTruthBearers(
  headersByOrigin: Map<string, Record<string, string>>,
  byOrigin: ReadonlyMap<string, string>,
  inScope: (origin: string) => boolean,
): Map<string, Record<string, string>> {
  for (const [origin, token] of byOrigin) if (inScope(origin)) bindBearerToOrigin(headersByOrigin, origin, token)
  return headersByOrigin
}

/** Typed result of one re-auth attempt; callers branch on `kind`, never on a swallowed boolean. */
export type ReauthOutcome =
  | { readonly kind: 'refreshed' }
  | { readonly kind: 'already_fresh' }
  | { readonly kind: 'skipped'; readonly reason: 'aborted' | 'kill_switch' | 'no_handler' | 'paced' | 'circuit_open' | 'logged_out' }
  | { readonly kind: 'failed'; readonly reason: 'refresh_failed' | 'handler_threw' | 'kill_switch_tripped'; readonly errorClass?: string }

/** True only when the caller may retry with a fresh credential. */
export function reauthSucceeded(outcome: ReauthOutcome): boolean {
  return outcome.kind === 'refreshed' || outcome.kind === 'already_fresh'
}

/** Map a session-pool refresh outcome onto the typed {@link ReauthOutcome} (`unknown` entry = no refresh handler). */
export function poolRefreshToReauthOutcome(
  outcome: 'refreshed' | 'already-fresh' | 'paced' | 'circuit-open' | 'failed' | 'logged-out' | 'unknown',
): ReauthOutcome {
  switch (outcome) {
    case 'refreshed': return { kind: 'refreshed' }
    case 'already-fresh': return { kind: 'already_fresh' }
    case 'paced': return { kind: 'skipped', reason: 'paced' }
    case 'circuit-open': return { kind: 'skipped', reason: 'circuit_open' }
    case 'logged-out': return { kind: 'skipped', reason: 'logged_out' }
    case 'unknown': return { kind: 'skipped', reason: 'no_handler' }
    default: return { kind: 'failed', reason: 'refresh_failed' }
  }
}

/** Secret-free error class label (constructor name / typed `code`), never the message. */
export function reauthErrorClass(err: unknown): string {
  if (err && typeof err === 'object') {
    const code = (err as { code?: unknown }).code
    if (typeof code === 'string' && /^[A-Z0-9_]{2,64}$/.test(code)) return code
    const name = (err as { name?: unknown }).name
    if (typeof name === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(name)) return name
  }
  return 'unknown'
}

// kovo-cap: PersonaSessionKeeper bounds (known-good templates LRU-evicted and counted; soft-200 refresh pacing window)
export const PERSONA_SESSION_KEEPER_LIMITS = Object.freeze({
  maxTemplates: 4_096,
  minSoftRefreshIntervalMs: 5_000,
  consecutiveFailureThreshold: 3,
})

/** What flagged the expiry: a status / redirect / envelope signal (`status`) or the request-context soft-200 RPC check. */
export type KeeperRefreshTrigger = 'status' | 'soft200'

export interface KeeperGateDecision {
  readonly refresh: boolean
  readonly reason: 'status_expiry' | 'known_good_template' | 'consecutive_failures' | 'first_seen_template' | 'paced' | 'joined_in_flight'
  /** Consecutive auth failures of the persona since its last success / refresh. */
  readonly consecutive: number
}

export interface PersonaSessionKeeperStats {
  readonly successes: number
  readonly authFailures: number
  readonly unexpectedFailures: number
  readonly refreshes: number
  readonly joined: number
  readonly paced: number
  readonly evictedTemplates: number
}

/**
 * C26 `PersonaSessionKeeper`: per-persona session health across a run. It remembers which `(persona, route template)`
 * pairs answered `2xx` without an expiry signal, counts consecutive auth failures per persona, and single-flights the
 * refresh: concurrent expiries of one persona share ONE in-flight re-auth. A status-class expiry (401 / login redirect /
 * protocol UNAUTHENTICATED) always refreshes (the persona-auth contract); a request-context soft-200 RPC expiry refreshes
 * only when it is unexpected — on a previously-`2xx` template, or after `consecutiveFailureThreshold` failures — and at
 * most once per `minSoftRefreshIntervalMs` (no soft-200 reauth storm). Persona keys are run-scoped by the caller.
 */
export class PersonaSessionKeeper {
  private readonly knownGood = new Map<string, true>()
  private readonly failures = new Map<string, number>()
  private readonly lastSoftRefresh = new Map<string, number>()
  private readonly inflight = new Map<string, Promise<unknown>>()
  private readonly counters = {
    successes: 0, authFailures: 0, unexpectedFailures: 0, refreshes: 0, joined: 0, paced: 0, evictedTemplates: 0,
  }
  private readonly now: () => number
  private readonly limits: typeof PERSONA_SESSION_KEEPER_LIMITS

  constructor(options: { readonly now?: () => number; readonly limits?: Partial<typeof PERSONA_SESSION_KEEPER_LIMITS> } = {}) {
    this.now = options.now ?? Date.now
    this.limits = { ...PERSONA_SESSION_KEEPER_LIMITS, ...options.limits }
  }

  /** A `2xx` answer without an expiry signal: the template is known-good for the persona; its failure streak resets. */
  noteSuccess(personaKey: string, template: string): void {
    this.counters.successes += 1
    this.failures.delete(personaKey)
    const key = `${personaKey}\0${template}`
    this.knownGood.delete(key)
    this.knownGood.set(key, true)
    for (const k of this.knownGood.keys()) {
      if (this.knownGood.size <= this.limits.maxTemplates) break
      this.knownGood.delete(k)
      this.counters.evictedTemplates += 1
    }
  }

  /** Record one auth failure and decide whether it may trigger a refresh. */
  gate(personaKey: string, template: string, trigger: KeeperRefreshTrigger): KeeperGateDecision {
    const consecutive = (this.failures.get(personaKey) ?? 0) + 1
    this.failures.set(personaKey, consecutive)
    this.counters.authFailures += 1
    const knownGood = this.knownGood.has(`${personaKey}\0${template}`)
    if (knownGood) this.counters.unexpectedFailures += 1
    if (trigger === 'status') return { refresh: true, reason: 'status_expiry', consecutive }
    if (this.inflight.has(personaKey)) return { refresh: true, reason: 'joined_in_flight', consecutive }
    const unexpected = knownGood || consecutive >= this.limits.consecutiveFailureThreshold
    if (!unexpected) return { refresh: false, reason: 'first_seen_template', consecutive }
    const last = this.lastSoftRefresh.get(personaKey)
    if (last !== undefined && this.now() - last < this.limits.minSoftRefreshIntervalMs) {
      this.counters.paced += 1
      return { refresh: false, reason: 'paced', consecutive }
    }
    this.lastSoftRefresh.set(personaKey, this.now())
    return { refresh: true, reason: knownGood ? 'known_good_template' : 'consecutive_failures', consecutive }
  }

  /** Single-flight refresh: concurrent callers for one persona join the in-flight attempt instead of re-authing again. */
  async refresh<T extends { readonly ok: boolean }>(
    personaKey: string,
    run: () => Promise<T>,
  ): Promise<{ readonly result: T; readonly joined: boolean }> {
    const pending = this.inflight.get(personaKey) as Promise<T> | undefined
    if (pending) {
      this.counters.joined += 1
      return { result: await pending, joined: true }
    }
    const started = run()
    this.inflight.set(personaKey, started)
    this.counters.refreshes += 1
    try {
      const result = await started
      if (result.ok) this.failures.delete(personaKey)
      return { result, joined: false }
    } finally {
      this.inflight.delete(personaKey)
    }
  }

  /** Release every entry of one run (`runKey` prefix of the run-scoped persona keys); called from broker `disposeRun`. */
  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const map of [this.knownGood, this.failures, this.lastSoftRefresh, this.inflight])
      for (const key of [...map.keys()]) if (key.startsWith(prefix)) map.delete(key)
  }

  stats(): PersonaSessionKeeperStats {
    return { ...this.counters }
  }
}
