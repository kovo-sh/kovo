/**
 * Behavioral session liveness oracle + wire-truth credential precedence (Council 14, Wave 2A).
 *
 * 1. `verifySessionLiveness(probeFn, signature)`: a refreshed browser session is only "refreshed" when
 *    the verify probe classifies it as alive. Login redirects, anonymous login shells, HTTP auth
 *    challenges and typed protocol denials produce a `dead` verdict, which never silently downgrades to anonymous.
 *    Body error codes and vendor headers of a live answer are the app's own evidence, never a session verdict.
 * 2. Wire-truth credential precedence (`selectWireTruthCredential` and the storage-token scan) lives in
 *    `session-wire-truth.ts`, re-exported here.
 */
import { createHash } from 'node:crypto'
import { z } from 'zod'
import { PERSONA_SESSION_KEEPER_LIMITS, SESSION_LIVENESS_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { bearerChallengeErrors } from './http-auth-challenge.ts'
import { stableAuthDocument } from './stable-auth-document.ts'
import { joinRunRefreshFlight } from './persona-refresh-flight.ts'
import type { PersonaSessionRefreshOutcome } from './persona-auth-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { decodeProtocolResponse, formatOperationKey } from '../../protocol/operation-ir.ts'
import { semanticHttpStatus } from '../../protocol/investigator-status.ts'
import type { DecodedRequest, DecodedResponse, ProtocolResponseInput } from '../../protocol/operation-ir.ts'
import type { BrowserLivenessCalibration } from '../custody/vault-types.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { immediateRefreshTargetOf } from '../../core/http/html-refresh.ts'
import type { SessionLivenessEvidence } from './session-liveness-refusal.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** Response evidence from the same protected route before expiry and without a session. */
interface AuthLivenessCalibration extends Partial<Omit<BrowserLivenessCalibration, 'url' | 'bodySource'>> {
  requestOrigin?: string | undefined
  loginUrl?: string | null | undefined
  /** The API a JSON login posts to: no page to verify on, yet a redirect to exactly it is a login redirect. */
  loginApiUrl?: string | null | undefined
  /** A saved DOM fingerprint needs recapture before it can establish liveness on this route. */
  requiresWireCalibration?: true
}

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

/**
 * Residual Heuristic (Debt): the login-interstitial codes, read (with `423`) only from a credential response by
 * {@link loginInterstitialOf}, never by a live session verdict. Delete once challenges are classified structurally.
 */
const LOGIN_INTERSTITIAL_CODE = z.enum([
  'needs_second_factor', 'mfa_required', 'totp_required', 'captcha_required', 'account_locked',
])
const LOGIN_INTERSTITIAL_ENVELOPE = z.strictObject({
  ok: z.literal(false).optional(),
  error: LOGIN_INTERSTITIAL_CODE.optional(),
  code: LOGIN_INTERSTITIAL_CODE.optional(),
  error_code: LOGIN_INTERSTITIAL_CODE.optional(),
  message: z.string().optional(),
  error_description: z.string().optional(),
})
export type LoginInterstitial = 'mfa' | 'captcha' | 'lockout'
const LOGIN_INTERSTITIALS = {
  needs_second_factor: 'mfa', mfa_required: 'mfa', totp_required: 'mfa',
  captcha_required: 'captcha', account_locked: 'lockout',
} as const satisfies Record<z.infer<typeof LOGIN_INTERSTITIAL_CODE>, LoginInterstitial>
const HTML_DOC_RE = /^\s*(?:<!doctype\s+html|<html[\s>])/i
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
/**
 * Residual Heuristic (Debt): framework RPC redirect headers, a verdict only when the target is the configured login URL
 * (`matchesLoginUrl`). Delete once the Flight codec exposes its redirect target.
 */
const RPC_REDIRECT_HEADERS = ['x-action-redirect', 'x-nextjs-redirect'] as const
const PROBE_BASE = 'http://liveness.invalid'
const AUTH_DEAD_REASONS = { 401: 'http_401', 419: 'http_419', 440: 'http_440' } as const

export interface SessionExpiryRequestContext {
  method?: string
  pathAndQuery: string
  headers?: HeaderBag
  body?: unknown
}

export interface SessionExpiryResponseInput extends LivenessProbeResult, AuthLivenessCalibration {
  status: number
  /** Calibrated {@link fingerprintLoginShell} of the target's unauthenticated login shell document. */
  loginShellFingerprint?: string | null
}

export type SessionExpiryReason =
  | 'http_401'
  | 'http_419'
  | 'http_440'
  | 'http_403_session_expired'
  | 'login_redirect'
  | 'protocol_unauthenticated'
  | 'spa_login_shell'
  | 'rpc_login_redirect'
  /** The persona's jar generation was killed by a wire-attested session end (`SessionEndTripwire`). */
  | 'session_end_wire'

type InconclusiveReason = Extract<SessionLivenessState, { status: 'inconclusive' }>['reason']

/**
 * Actionable expiry verdict, discriminated on `expired`: an expired session always names its reason and is never
 * also inconclusive. The `?: undefined` slots keep `signal.inconclusive` / `signal.redirectTarget` readable on every
 * arm while making mixed states a compile error.
 */
export type SessionExpirySignal =
  | {
      readonly expired: true
      readonly reason: SessionExpiryReason
      readonly redirectTarget?: string
      readonly inconclusive?: undefined
    }
  | (SessionNotExpired & { readonly inconclusive?: InconclusiveReason; readonly redirectTarget?: undefined })
  /** Not an expiry by itself: the broker settles it against the anonymous first hop of a known-good `GET`. */
  | (SessionNotExpired & { readonly inconclusive: 'unattributed_redirect'; readonly redirectTarget: string })
type SessionNotExpired = { readonly expired: false; readonly reason: null }

type AuthStateObservation = LivenessProbeResult & AuthLivenessCalibration & {
  loginShellFingerprint?: string | null
  verificationPath?: string
}

type AuthState = Exclude<SessionLivenessState, { status: 'dead' }> | UnattributedRedirect | {
  status: 'dead'
  reason: SessionExpiryReason
  redirectTarget?: string
  graphql?: true
}

/**
 * A `3xx`, or a `2xx` with an immediate refresh, away from the requested route whose target is no known login page: an
 * ordinary app redirect or the bounce of a dead session, which only the same request sent signed out can tell apart
 * (`PersonaLivenessGate.probe`).
 */
interface UnattributedRedirect {
  status: 'unattributed_redirect'
  redirectTarget: string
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

function fingerprintLivenessBody(body: string): string {
  return createHash('sha256').update(stableAuthDocument(body, 'fingerprint')).digest('hex').substring(0, 32)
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
  const base = {
    key, opId: key.opId, operationKey: formatOperationKey(key), fidelity: { kind: 'exact' },
    isBatch: Array.isArray(json), subOperations: [], isReadOperation: false, args: {}, argSlots: [],
  } as const
  return transport === 'graphql' ? { ...base, transport, overflow: false }
    : { ...base, transport, routerMount: key.pathTemplate, procedures: [] }
}

function decodeAuthEnvelope(
  response: ProtocolResponseInput,
  request: SessionExpiryRequestContext | null | undefined,
  origin: string,
): DecodedResponse | null {
  if (request) {
    const { pathAndQuery, headers, ...context } = request
    return decodeProtocolResponse({ ...context, headers: headers ?? undefined, origin, path: pathAndQuery }, response)
  }
  const envelope = envelopeRequest(response.json)
  return envelope ? decodeProtocolResponse(envelope, response) : null
}

const typedJson = (body: string | undefined): unknown =>
  body && /^[[{]/.test(body.trimStart()) ? parseBody(body) : undefined

/** MFA / CAPTCHA / lockout interstitial of a credential (sign-in or CSRF prefetch) response; `null` for any other answer. */
export function loginInterstitialOf(status: number, text: string): LoginInterstitial | null {
  if (status === 423) return 'lockout'
  if (status < 200 || (status >= 300 && status < 400) || status >= 500) return null
  const envelope = LOGIN_INTERSTITIAL_ENVELOPE.safeParse(typedJson(evidenceBody(text)))
  if (!envelope.success) return null
  const { ok, error_code, code, error } = envelope.data
  if (status < 300 && ok !== false) return null
  const [only, ...others] = new Set([error_code, code, error].filter(value => value !== undefined))
  return only !== undefined && others.length === 0 ? LOGIN_INTERSTITIALS[only] : null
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
  const loginApi = httpUrl(input.loginApiUrl, base)
  const isLogin = (target: URL): boolean => matchesLoginUrl(target, login) || matchesLoginUrl(target, loginApi)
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
    return final && moved && isLogin(final)
      ? { status: 'dead', reason: 'login_redirect', redirectTarget: final.href }
      : { status: 'inconclusive', reason: 'unexpected_status' }
  }

  const body = input.bodyIncomplete ? undefined : evidenceBody(input.body)
  const json = typedJson(body)
  const onRequestedRoute = !final || !requested ||
    (final.pathname === requested.pathname && final.search === requested.search && final.hash === requested.hash)

  if (status !== undefined && Object.hasOwn(AUTH_DEAD_REASONS, status)) {
    return { status: 'dead', reason: AUTH_DEAD_REASONS[status as keyof typeof AUTH_DEAD_REASONS] }
  }
  if (status === 403) {
    const matchedAnonymous = input.expectedStatus !== undefined && input.expectedStatus >= 200 &&
      input.expectedStatus < 300 && input.anonymousStatus === status && onRequestedRoute
    // RFC 6750 §3.1: `invalid_token` in a Bearer challenge covers expired and revoked tokens. The same word in the
    // body is an ordinary app denial (an invite or reset token) and proves nothing about the session.
    if (matchedAnonymous || bearerChallengeErrors(input.headers ?? {}).has('invalid_token')) {
      return { status: 'dead', reason: 'http_403_session_expired' }
    }
    const calibratedAllowed = input.expectedStatus !== undefined && input.expectedStatus >= 200 &&
      input.expectedStatus < 300 && onRequestedRoute
    const drift = classifyForbiddenDrift({ status, priorSuccess: calibratedAllowed, anonymousStatus: input.anonymousStatus ?? null })
    if (drift === 'privilege_drift') return { status: 'inconclusive', reason: 'privilege_drift' }
  }

  if (moved && isLogin(landed)) {
    return { status: 'dead', reason: 'login_redirect', redirectTarget: landed.href }
  }

  // A `2xx` that orders an immediate refresh navigates like a `3xx`: its target is judged as a `Location` is.
  const refresh = status !== undefined && status >= 200 && status < 300 && onRequestedRoute
    ? httpUrl(immediateRefreshTargetOf(headers, body), requested?.href ?? base) : null
  const refreshedTo = refresh && refresh.href !== requested?.href ? refresh : null

  if (status === undefined || (status >= 200 && status < 300)) {
    if (!requested || !isLogin(requested)) {
      if (refreshedTo && isLogin(refreshedTo)) {
        return { status: 'dead', reason: 'login_redirect', redirectTarget: refreshedTo.href }
      }
      if (onRequestedRoute && matchesAnonymousShell(input, body)) {
        return { status: 'dead', reason: 'spa_login_shell' }
      }
      if (requested) {
        for (const name of RPC_REDIRECT_HEADERS) {
          const header = headers[name]
          const raw = name === 'x-action-redirect' ? header?.replace(/;(?:push|replace)$/, '') : header
          const target = httpUrl(raw?.trim(), requested?.href ?? base)
          if (target && isLogin(target)) {
            return { status: 'dead', reason: 'rpc_login_redirect', redirectTarget: target.href }
          }
        }
      }
    }

    // Infer a protocol from the envelope only when there is no captured request.
    const response = { status: status ?? 200, headers, ...(body !== undefined ? { body } : {}), json }
    const decoded = json ? decodeAuthEnvelope(response, input.request, base) : null
    if (decoded?.outcome === 'denied' && decoded.denial.basis !== 'auth_redirect' && decoded.transport !== 'rest' &&
        !decoded.hasSubstantiveData && semanticHttpStatus(status ?? 200, decoded) === 401) {
      return { status: 'dead', reason: 'protocol_unauthenticated', ...(decoded.transport === 'graphql' ? { graphql: true } : {}) }
    }
  }

  if (status !== undefined && REDIRECT_STATUSES.has(status) && location && moved && landed) {
    return { status: 'unattributed_redirect', redirectTarget: landed.href }
  }
  if (refreshedTo) return { status: 'unattributed_redirect', redirectTarget: refreshedTo.href }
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

/** Actionable expiry of one response, from the same {@link classifyAuthState} the browser refresh uses. */
export function detectSessionExpiry(input: SessionExpiryResponseInput): SessionExpirySignal {
  const verdict = classifyAuthState(input)
  switch (verdict.status) {
    case 'alive': return { expired: false, reason: null }
    case 'inconclusive': return { expired: false, reason: null, inconclusive: verdict.reason }
    case 'unattributed_redirect':
      return { expired: false, reason: null, inconclusive: verdict.status, redirectTarget: verdict.redirectTarget }
    case 'dead': {
      const { reason, redirectTarget } = verdict
      return { expired: true, reason, ...(redirectTarget !== undefined ? { redirectTarget } : {}) }
    }
    default: return assertNever(verdict)
  }
}

/** Preserve the existing browser refresh verdict names over the shared classification. */
export function classifyLivenessProbe(probe: LivenessProbeResult, signature: AuthLivenessSignature): SessionLivenessState {
  const verdict = classifyAuthState({
    ...probe,
    ...signature,
    verificationPath: signature.verifyPath,
  })
  // A browser refresh has no anonymous control of this load, so a redirect nobody can attribute decides nothing.
  if (verdict.status === 'unattributed_redirect') return { status: 'inconclusive', reason: 'unexpected_status' }
  if (verdict.status !== 'dead') return verdict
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

export type SessionLivenessFailureCode = 'SESSION_DEAD' | 'SESSION_INCONCLUSIVE'

/** Typed refusal: a refresh whose liveness probe was not `alive` never reports `refreshed`. */
export class SessionLivenessError extends Error {
  static {
    brandAcrossModuleCopies(this, 'SessionLivenessError')
  }

  readonly verdict: FailedLiveness
  readonly code: SessionLivenessFailureCode
  /** Secret-free settle evidence (status + landing origin/path); `null` when the refusal had no bound probe. */
  readonly evidence: SessionLivenessEvidence | null
  constructor(verdict: FailedLiveness, evidence: SessionLivenessEvidence | null = null) {
    const dropped = evidence?.droppedSecureCookie ? ` ${evidence.droppedSecureCookie}` : ''
    super(`Browser session refresh refused: liveness probe ${verdict.status} (${verdict.reason}).${dropped}`)
    this.name = 'SessionLivenessError'
    this.verdict = verdict
    this.evidence = evidence
    this.code = verdict.status === 'dead' ? 'SESSION_DEAD' : 'SESSION_INCONCLUSIVE'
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

/** Wire-truth credential precedence lives in its own module; re-exported for the auth package's callers. */
export {
  bindWireTruthBearers,
  classifyStorageToken,
  collectStorageTokenCandidates,
  isJwtShaped,
  observeWireBearer,
  selectLoginWireTruthBearers,
  selectWireTruthCredential,
  storageStateTokenCandidates,
  wireTruthStorageBearer,
} from './session-wire-truth.ts'
export type { StorageTokenCandidate, StorageTokenKind, WireTruthCredential } from './session-wire-truth.ts'

type ReauthSkipReason = 'aborted' | 'kill_switch' | 'no_handler' | 'paced' | 'throttled' | 'circuit_open' | 'logged_out'

/**
 * Typed result of one re-auth attempt; callers branch on `kind`, never on a swallowed boolean. Only `refreshed` replaced
 * the credential; `already_fresh`: the rejected request rode an older one; `unchanged`: re-read, same dead bytes;
 * `throttled`: the app lets nobody sign in just now, which says nothing about the account.
 */
export type ReauthOutcome =
  | { readonly kind: 'refreshed' }
  | { readonly kind: 'already_fresh' }
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'skipped'; readonly reason: ReauthSkipReason }
  | { readonly kind: 'failed'; readonly reason: 'refresh_failed' | 'handler_threw' | 'kill_switch_tripped'; readonly errorClass?: string }

/** Map a session-pool refresh outcome onto the typed {@link ReauthOutcome} (`unknown` entry = no refresh handler). */
export function poolRefreshToReauthOutcome(
  outcome: PersonaSessionRefreshOutcome,
): ReauthOutcome {
  switch (outcome) {
    case 'refreshed': return { kind: 'refreshed' }
    case 'already-fresh': return { kind: 'already_fresh' }
    case 'unchanged': return { kind: 'unchanged' }
    case 'aborted': return { kind: 'skipped', reason: 'aborted' }
    case 'paced': return { kind: 'skipped', reason: 'paced' }
    case 'circuit-open': return { kind: 'skipped', reason: 'circuit_open' }
    case 'logged-out': return { kind: 'skipped', reason: 'logged_out' }
    case 'unknown': return { kind: 'skipped', reason: 'no_handler' }
    case 'failed': return { kind: 'failed', reason: 'refresh_failed' }
    default: return assertNever(outcome, 'PersonaSessionRefreshOutcome')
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

/** One {@link PersonaSessionKeeper.refresh} caller's outcome: `aborted` = its own `callerSignal` detached it. */
export type KeeperRefreshResult<T> =
  | { readonly kind: 'settled'; readonly result: T; readonly joined: boolean }
  | { readonly kind: 'aborted'; readonly joined: boolean }

let keeperSeq = 0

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
  private readonly inflight = new Set<string>()
  /** Per-keeper namespace of the process-wide refresh-flight keys (two brokers never join each other's flight). */
  private readonly flightScope = `session_keeper:${(keeperSeq += 1)}`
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

  /**
   * Single-flight refresh on the shared ref-counted {@link joinRunRefreshFlight}: concurrent callers for one persona join
   * the in-flight attempt. `run` gets the flight-owned signal, never a caller's: a caller whose `callerSignal` aborts
   * detaches alone (settles `aborted`) while the refresh runs on for the remaining waiters; the flight aborts only once
   * every waiter detached.
   */
  async refresh<T>(
    personaKey: string,
    run: (flightSignal: AbortSignal) => Promise<T>,
    callerSignal: AbortSignal | undefined,
  ): Promise<KeeperRefreshResult<T>> {
    let started = false
    const task = async ({ signal }: { readonly signal: AbortSignal }): Promise<T> => {
      started = true
      this.inflight.add(personaKey)
      this.counters.refreshes += 1
      try {
        return await run(signal)
      } finally {
        this.inflight.delete(personaKey)
      }
    }
    const flight = joinRunRefreshFlight(`${this.flightScope}\0${personaKey}`, task, {
      ...{ persist: true, runId: undefined, signal: callerSignal },
    })
    // Classified once the flight settles, never at call time: a caller that waited out an earlier (aborted or
    // non-joinable) flight and then ran its own task as leader started the refresh; only a caller whose task never ran
    // joined another caller's flight.
    const settle = (): boolean => {
      const joined = !started
      if (joined) this.counters.joined += 1
      return joined
    }
    try {
      // A refresh is not a success: the failure streak resets only on an observed `2xx` (`noteSuccess`), so a
      // refreshed session that immediately fails again keeps counting toward the threshold.
      const result = await flight
      return { kind: 'settled', result, joined: settle() }
    } catch (err) {
      const joined = settle()
      if (callerSignal?.aborted) return { kind: 'aborted', joined }
      throw err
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
