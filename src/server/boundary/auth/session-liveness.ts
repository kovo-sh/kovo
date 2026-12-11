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
import { z } from 'zod'
import { PERSONA_SESSION_KEEPER_LIMITS, SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { bearerChallengeErrors } from './http-auth-challenge.ts'
import { decodeProtocolResponse, formatOperationKey } from '../../protocol/operation-ir.ts'
import { semanticHttpStatus } from '../../protocol/investigator-status.ts'
import type { DecodedRequest, DecodedResponse, ProtocolResponseInput } from '../../protocol/operation-ir.ts'
import type { BrowserLivenessCalibration, PlaywrightStorageState } from '../custody/vault-types.ts'
import { bindBearerToOrigin } from './persona-cookie-jar.ts'
import { decodeJwtPayloadObject, isJwtTokenCharCode } from './persona-auth-tokens.ts'
import type { AuthLivenessCalibration } from './spi.ts'
import type { SessionLivenessEvidence } from './session-liveness-refusal.ts'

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
  | { status: 'inconclusive'; reason: 'server_error' | 'unexpected_status' | 'incomplete_evidence' | 'privilege_drift' }
type FailedLiveness = Exclude<SessionLivenessState, { status: 'alive' }>

export interface LivenessProbeResult {
  /** Final HTTP status (`undefined` when the transport exposed none). */
  status?: number | undefined
  request?: SessionExpiryRequestContext | null | undefined
  /** Final URL after redirects / client-side routing; `location` = 3xx target for non-following probes. */
  finalUrl?: string | undefined
  location?: string | undefined
  headers?: Readonly<Record<string, string | string[] | undefined>> | undefined
  /** Wire response body. A prefix or failed read cannot establish liveness. */
  body?: string | undefined
  bodyIncomplete?: boolean | undefined
}

export type LivenessProbeFn = (method: string, path: string) => Promise<LivenessProbeResult>

/** Existing probe body limit, checked against the registered character budget. */
export const LIVENESS_MAX_BODY_BYTES: typeof SESSION_LIVENESS_BUDGET.maxBodyChars = 262_144

const WIRE_AUTH_ERROR = z.enum([
  'session_revoked', 'token_revoked', 'session_expired', 'token_expired', 'jwt_expired', 'invalid_token',
  'needs_second_factor', 'mfa_required', 'totp_required', 'captcha_required', 'account_locked',
])
type WireAuthError = z.infer<typeof WIRE_AUTH_ERROR>
const WIRE_AUTH_ERROR_ENVELOPE = z.strictObject({
  ok: z.literal(false).optional(),
  error: WIRE_AUTH_ERROR.optional(),
  code: WIRE_AUTH_ERROR.optional(),
  error_code: WIRE_AUTH_ERROR.optional(),
  message: z.string().optional(),
  error_description: z.string().optional(),
})
const BLOCKED_AUTH_CODES = {
  needs_second_factor: 'mfa', mfa_required: 'mfa', totp_required: 'mfa',
  captcha_required: 'captcha', account_locked: 'lockout',
} as const satisfies Partial<Record<WireAuthError, 'mfa' | 'captcha' | 'lockout'>>
const HTML_DOC_RE = /^\s*(?:<!doctype\s+html|<html[\s>])/i
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const RPC_REDIRECT_HEADERS = ['x-action-redirect', 'x-nextjs-redirect'] as const
const PROBE_BASE = 'http://liveness.invalid'
const AUTH_DEAD_REASONS = { 401: 'http_401', 407: 'http_407', 419: 'http_419', 440: 'http_440' } as const

export interface SessionExpiryRequestContext {
  method?: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: unknown
}

export interface SessionExpiryResponseInput extends LivenessProbeResult, AuthLivenessCalibration {
  status: number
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
  blocked?: Extract<SessionLivenessState, { status: 'blocked' }>['reason']
  inconclusive?: Extract<SessionLivenessState, { status: 'inconclusive' }>['reason']
}

type AuthStateObservation = LivenessProbeResult & AuthLivenessCalibration & {
  loginShellFingerprint?: string | null
  verificationPath?: string
}

type AuthState = Exclude<SessionLivenessState, { status: 'dead' }> | {
  status: 'dead'
  reason: SessionExpiryReason
  redirectTarget?: string
  revoked?: true
  graphql?: true
}

const evidenceBody = (text: string | undefined): string | undefined =>
  text !== undefined && text.length <= LIVENESS_MAX_BODY_BYTES ? text : undefined

function httpUrl(raw: string | undefined | null, base = PROBE_BASE): URL | null {
  if (!raw || !URL.canParse(raw, base)) return null
  const url = new URL(raw, base)
  return (url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password ? url : null
}

export function matchesLoginUrl(target: URL, configured: URL | null): boolean {
  if (!configured || target.origin !== configured.origin ||
      target.pathname !== configured.pathname || target.hash !== configured.hash) return false
  return [...new Set(configured.searchParams.keys())].every(key => {
    const expected = configured.searchParams.getAll(key)
    const values = target.searchParams.getAll(key)
    return expected.length === values.length && expected.every((value, index) => values[index] === value)
  })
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
  return body
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script>')
    .replace(/\s(?:nonce|integrity|value|content)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/[A-Za-z0-9+/_=-]{24,}/g, '#')
    .replace(/\d+/g, '0')
    .replace(/\s+/g, ' ')
    .trim()
}

function fingerprintLivenessBody(body: string): string {
  return createHash('sha256').update(stableDocument(body)).digest('hex').substring(0, 32)
}

export function fingerprintLoginShell(html: string | null | undefined): string | null {
  const body = evidenceBody(html ?? undefined)
  return body && HTML_DOC_RE.test(body) ? fingerprintLivenessBody(body) : null
}

export function calibrationForRequest(
  calibration: BrowserLivenessCalibration | undefined,
  method: string,
  url: URL,
  rawTarget = `${url.pathname}${url.search}`,
): AuthLivenessCalibration {
  if (method.toUpperCase() !== 'GET' || calibration?.url !== url.href ||
      rawTarget !== `${url.pathname}${url.search}`) return {}
  const { expectedStatus, anonymousStatus, authenticatedBodyFp, loginShellFp, spaCatchallFp } = calibration
  if (calibration.bodySource !== 'response') {
    return { expectedStatus, anonymousStatus, ...(loginShellFp ? { requiresWireCalibration: true } : {}) }
  }
  return { expectedStatus, anonymousStatus, authenticatedBodyFp, loginShellFp, spaCatchallFp }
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
  const envelope = envelopeRequest(response.json)
  return envelope ? decodeProtocolResponse(envelope, response) : null
}

function readWireAuthError(json: unknown, status: number | undefined): WireAuthError | undefined {
  if (status === undefined || status < 200 || (status >= 300 && status < 400) || status >= 500) return undefined
  const envelope = WIRE_AUTH_ERROR_ENVELOPE.safeParse(json)
  if (!envelope.success) return undefined
  const { ok, error_code, code, error } = envelope.data
  if (status < 300 && ok !== false) return undefined
  const codes = new Set([error_code, code, error].filter(value => value !== undefined))
  return codes.size === 1 ? codes.values().next().value : undefined
}

function matchesAnonymousShell(input: AuthStateObservation, body: string | undefined): boolean {
  const anonymous = input.loginShellFp ?? input.loginShellFingerprint
  if (!body || !anonymous || anonymous === input.authenticatedBodyFp || anonymous === input.spaCatchallFp) return false
  return fingerprintLoginShell(body) === anonymous
}

export type ForbiddenDriftClass = 'not_forbidden' | 'authorization_denial' | 'anonymous_equivalent' | 'privilege_drift'

/**
 * `403` role-downgrade / privilege-drift sentinel: a `403` is drift only on a route the SAME persona is known to be
 * allowed on (`priorSuccess`: a calibrated `2xx` route, or a `2xx` liveness template of this run). A `403` on a route
 * never seen allowed is an ordinary authorization denial; a `403` the anonymous session also receives cannot tell a
 * lost role from a dead session. Status + attested prior outcomes only — never response wording.
 */
export function classifyForbiddenDrift(input: {
  readonly status: number | undefined
  readonly priorSuccess: boolean
  readonly anonymousStatus: number | null
}): ForbiddenDriftClass {
  if (input.status !== 403) return 'not_forbidden'
  if (!input.priorSuccess) return 'authorization_denial'
  return input.anonymousStatus === 403 ? 'anonymous_equivalent' : 'privilege_drift'
}

/** Classify a response against wire evidence and calibrated observations of the same route. */
export function classifyAuthState(input: AuthStateObservation): AuthState {
  const { status } = input
  const headers = flatHeaders(input.headers)
  const requestOrigin = httpUrl(input.requestOrigin)?.origin
  const requested = httpUrl(input.verificationPath ?? input.request?.pathAndQuery, requestOrigin)
  const base = requestOrigin ?? requested?.origin ?? PROBE_BASE
  const final = httpUrl(input.finalUrl, base)
  const login = httpUrl(input.loginUrl, base)
  // A verification route that IS the login page renders `2xx` for a dead session: it can never establish liveness.
  const verifyTarget = login && input.verificationPath !== undefined
    ? httpUrl(input.verificationPath, requestOrigin ?? login.origin) : null
  if (verifyTarget && matchesLoginUrl(verifyTarget, login)) return { status: 'inconclusive', reason: 'incomplete_evidence' }
  const location = (input.location ?? (status !== undefined && REDIRECT_STATUSES.has(status) ? headers.location : undefined))?.trim()
  const landed = location ? httpUrl(location, final?.href ?? requested?.href ?? base) : final
  const moved = landed && (Boolean(location) || !requested || landed.origin !== requested.origin ||
    landed.pathname !== requested.pathname || landed.search !== requested.search || landed.hash !== requested.hash)

  // A followed navigation's HTTP/DOM evidence belongs to its final origin.
  if (input.finalUrl !== undefined && (!final || (base !== PROBE_BASE && final.origin !== base))) {
    return final && moved && matchesLoginUrl(final, login)
      ? { status: 'dead', reason: 'login_redirect', redirectTarget: final.href }
      : { status: 'inconclusive', reason: 'unexpected_status' }
  }

  const body = input.bodyIncomplete ? undefined : evidenceBody(input.body)
  const json = body && /^[[{]/.test(body.trimStart()) ? parseBody(body) : undefined
  const code = readWireAuthError(json, status)
  const onRequestedRoute = !final || !requested ||
    (final.pathname === requested.pathname && final.search === requested.search && final.hash === requested.hash)
  const blocked = code && Object.hasOwn(BLOCKED_AUTH_CODES, code)
    ? BLOCKED_AUTH_CODES[code as keyof typeof BLOCKED_AUTH_CODES] : undefined
  if (blocked || status === 423) return { status: 'blocked', reason: blocked ?? 'lockout' }
  if (headers['x-clerk-auth-status']?.trim().toLowerCase() === 'signed-out') {
    return { status: 'dead', reason: 'clerk_signed_out' }
  }

  const challengeErrors = status === 401 || status === 403 ? bearerChallengeErrors(input.headers ?? {}) : null
  const revoked = code === 'session_revoked' || code === 'token_revoked' ||
    challengeErrors?.has('session_revoked') || challengeErrors?.has('token_revoked')
  if (status !== undefined && Object.hasOwn(AUTH_DEAD_REASONS, status)) {
    const reason = AUTH_DEAD_REASONS[status as keyof typeof AUTH_DEAD_REASONS]
    return { status: 'dead', reason, ...(revoked ? { revoked: true } : {}) }
  }
  if (status === 403) {
    const matchedAnonymous = input.expectedStatus !== undefined && input.expectedStatus >= 200 &&
      input.expectedStatus < 300 && input.anonymousStatus === status && onRequestedRoute
    if (revoked || challengeErrors?.has('invalid_token') || code === 'invalid_token' ||
        code === 'session_expired' || code === 'token_expired' || code === 'jwt_expired' || matchedAnonymous) {
      return { status: 'dead', reason: 'http_403_session_expired', ...(revoked ? { revoked: true } : {}) }
    }
    const calibratedAllowed = input.expectedStatus !== undefined && input.expectedStatus >= 200 &&
      input.expectedStatus < 300 && onRequestedRoute
    const drift = classifyForbiddenDrift({ status, priorSuccess: calibratedAllowed, anonymousStatus: input.anonymousStatus ?? null })
    if (drift === 'privilege_drift') return { status: 'inconclusive', reason: 'privilege_drift' }
  }

  if (moved && matchesLoginUrl(landed, login)) {
    return { status: 'dead', reason: 'login_redirect', redirectTarget: landed.href }
  }

  if (status === undefined || (status >= 200 && status < 300)) {
    if (!requested || !matchesLoginUrl(requested, login)) {
      if (onRequestedRoute && matchesAnonymousShell(input, body)) {
        return { status: 'dead', reason: 'spa_login_shell' }
      }
      if (requested) {
        for (const name of RPC_REDIRECT_HEADERS) {
          const header = headers[name]
          const raw = name === 'x-action-redirect' ? header?.replace(/;(?:push|replace)$/, '') : header
          const target = httpUrl(raw?.trim(), requested?.href ?? base)
          if (target && matchesLoginUrl(target, login)) {
            return { status: 'dead', reason: 'rpc_login_redirect', redirectTarget: target.href }
          }
        }
      }
    }

    // Infer a protocol from the envelope only when there is no captured request.
    const response = { status: status ?? 200, headers, ...(body !== undefined ? { body } : {}), json }
    const decoded = json ? decodeAuthEnvelope(response, input.request, base) : null
    if (decoded?.denialReason !== 'auth_redirect' && decoded?.transport !== 'rest' &&
        decoded?.outcome === 'denied' && !decoded.hasSubstantiveData && semanticHttpStatus(status ?? 200, decoded) === 401) {
      return { status: 'dead', reason: 'protocol_unauthenticated', ...(decoded.transport === 'graphql' ? { graphql: true } : {}) }
    }
  }

  if (status !== undefined && status >= 500) return { status: 'inconclusive', reason: 'server_error' }
  if (status === undefined || status < 200 || status >= 300) return { status: 'inconclusive', reason: 'unexpected_status' }
  if ((input.verificationPath !== undefined && !onRequestedRoute) ||
      (input.expectedStatus !== undefined && (status !== input.expectedStatus || !onRequestedRoute))) {
    return { status: 'inconclusive', reason: 'unexpected_status' }
  }
  if (input.bodyIncomplete || (input.body !== undefined && body === undefined) || input.requiresWireCalibration ||
      (body === undefined && onRequestedRoute && (input.loginShellFp || input.loginShellFingerprint))) {
    return { status: 'inconclusive', reason: 'incomplete_evidence' }
  }
  return { status: 'alive' }
}

/** Preserve the existing browser refresh verdict names over the shared classification. */
export function classifyLivenessProbe(probe: LivenessProbeResult, signature: AuthLivenessSignature): SessionLivenessState {
  const verdict = classifyAuthState({
    ...probe,
    ...signature,
    verificationPath: signature.verifyPath,
  })
  if (verdict.status !== 'dead') return verdict
  if (verdict.revoked) return { status: 'dead', reason: 'revoked' }
  switch (verdict.reason) {
    case 'login_redirect':
    case 'rpc_login_redirect':
      return { status: 'dead', reason: 'redirect_login' }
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
  /** Secret-free settle evidence (status + landing origin/path); `null` when the refusal had no bound probe. */
  readonly evidence: SessionLivenessEvidence | null
  constructor(verdict: FailedLiveness, evidence: SessionLivenessEvidence | null = null) {
    super(`Browser session refresh refused: liveness probe ${verdict.status} (${verdict.reason}).`)
    this.name = 'SessionLivenessError'
    this.verdict = verdict
    this.evidence = evidence
    this.code = verdict.status === 'dead' ? 'SESSION_DEAD' : verdict.status === 'blocked' ? 'SESSION_BLOCKED' : 'SESSION_INCONCLUSIVE'
  }
}

/** Validate a refresh verify path (relative, `/`-rooted) and bound its length. */
export function normalizeVerifyPath(raw?: string): string {
  const trimmed = (raw ?? '/').trim()
  if (!trimmed) return '/'
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || /[\t\r\n\\]/.test(trimmed)) {
    throw new Error('verifyPath must be a relative path starting with "/".')
  }
  if (trimmed.length > SESSION_LIVENESS_BUDGET.maxVerifyPathChars) {
    throw new Error('verifyPath exceeds the verification path budget.')
  }
  return trimmed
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

/** One JWT-shape predicate (storage scan, wire bearer, login-body discovery): JSON header + decodable object payload. */
export function isJwtShaped(value: string): boolean {
  if (value.length <= 40 || value.length >= 8192 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0]!.length < 8 || parts[1]!.length < 8) return false
  for (let index = 0; index < value.length; index += 1) {
    if (!isJwtTokenCharCode(value.charCodeAt(index))) return false
  }
  return decodeJwtPayloadObject(value) !== null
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

/** What flagged the expiry: a status / redirect / envelope signal (`status`) or the request-context soft-200 RPC check. */
export type KeeperRefreshTrigger = 'status' | 'soft200'

export interface KeeperGateDecision {
  readonly refresh: boolean
  readonly reason: 'status_expiry' | 'known_good_template' | 'consecutive_failures' | 'first_seen_template' | 'paced' | 'joined_in_flight'
  /** Consecutive auth failures of the persona since its last observed success (a refresh alone never resets it). */
  readonly consecutive: number
}

export interface PersonaSessionKeeperStats {
  readonly successes: number
  readonly authFailures: number
  readonly unexpectedFailures: number
  readonly refreshes: number
  readonly joined: number
  readonly paced: number
  readonly omittedTemplates: number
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
    successes: 0, authFailures: 0, unexpectedFailures: 0, refreshes: 0, joined: 0, paced: 0, omittedTemplates: 0,
  }
  private readonly now: () => number
  private readonly limits: typeof PERSONA_SESSION_KEEPER_LIMITS

  constructor(options: { readonly now?: () => number; readonly limits?: Partial<typeof PERSONA_SESSION_KEEPER_LIMITS> } = {}) {
    this.now = options.now ?? Date.now
    this.limits = { ...PERSONA_SESSION_KEEPER_LIMITS, ...options.limits }
  }

  /** A `2xx` answer without an expiry signal: the template is known-good for the persona; its failure streak resets. */
  noteSuccess(personaKey: string, template: string): boolean {
    this.counters.successes += 1
    this.failures.delete(personaKey)
    const key = `${personaKey}\0${template}`
    if (this.knownGood.has(key)) return true
    if (this.knownGood.size >= this.limits.maxTemplates) {
      this.counters.omittedTemplates += 1
      return false
    }
    this.knownGood.set(key, true)
    return true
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
      // A refresh is not a success: the failure streak resets only on an observed `2xx` (`noteSuccess`), so a
      // refreshed session that immediately fails again keeps counting toward the threshold.
      return { result: await started, joined: false }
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
