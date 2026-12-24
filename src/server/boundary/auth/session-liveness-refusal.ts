/**
 * Operator-facing diagnostics for a refused browser-session liveness probe. Evidence is secret-free by construction:
 * the bound document's HTTP status and `origin + pathname` only (never query, fragment, userinfo, headers, or body).
 * Diagnostics never change the verdict; they only explain it.
 */
import { SessionLivenessError } from './session-liveness.ts'

/** Secret-free settle evidence attached to `SessionLivenessError`. */
export interface SessionLivenessEvidence {
  /** Status of the response bound to the settled document; `null` when navigation was unstable or unmatched. */
  readonly httpStatus: number | null
  /** Final landing `origin + pathname`; `null` when the page URL was not an http(s) URL. */
  readonly landingOriginPath: string | null
  /** Verify route `origin + pathname` the probe expected to land on. */
  readonly verifyOriginPath: string | null
  readonly loginUrlConfigured: boolean
  /** Why the browser kept no session cookie over plain HTTP (`droppedSecureCookieReason`); `null` when it dropped none. */
  readonly droppedSecureCookie: string | null
}

/** `origin + pathname` of an absolute http(s) URL; everything else (query, hash, userinfo) is dropped. */
export function sanitizedOriginPath(raw: string | undefined, base?: string): string | null {
  if (!raw || !URL.canParse(raw, base)) return null
  const url = new URL(raw, base)
  return url.protocol === 'http:' || url.protocol === 'https:'
    ? `${url.origin}${url.pathname}`
    : null
}

export function sessionLivenessEvidence(input: {
  status: number | undefined
  finalUrl: string | undefined
  verifyPath: string
  requestOrigin: string
  loginUrl: string | null | undefined
}): SessionLivenessEvidence {
  return {
    httpStatus: input.status ?? null,
    landingOriginPath: sanitizedOriginPath(input.finalUrl),
    verifyOriginPath: sanitizedOriginPath(input.verifyPath, input.requestOrigin),
    loginUrlConfigured: Boolean(input.loginUrl?.trim()),
    droppedSecureCookie: null,
  }
}

function landedClause(evidence: SessionLivenessEvidence): string {
  const where = evidence.landingOriginPath ?? evidence.verifyOriginPath
  const status = evidence.httpStatus === null ? '' : ` (HTTP ${evidence.httpStatus})`
  return where
    ? ` Verify page landed on ${where}${status}.`
    : status
      ? ` Verify page returned${status}.`
      : ''
}

function describeInconclusive(
  err: SessionLivenessError,
  evidence: SessionLivenessEvidence | null,
): string {
  if (!evidence || evidence.httpStatus === null) {
    const last = evidence?.landingOriginPath ? ` Last page: ${evidence.landingOriginPath}.` : ''
    return (
      'Session check inconclusive: navigation was unstable during settle (e.g. a client-side redirect or ' +
      `replaceState), so no HTTP status matched the page.${last} Re-capture this browser session or check the verify URL.`
    )
  }
  const { httpStatus, landingOriginPath, verifyOriginPath } = evidence
  const where = landingOriginPath ?? verifyOriginPath ?? 'the verify URL'
  if (landingOriginPath && verifyOriginPath && landingOriginPath !== verifyOriginPath) {
    return evidence.loginUrlConfigured
      ? `Verify page landed on ${where} (HTTP ${httpStatus}), which is neither the verify route nor the configured ` +
          'login URL. Check the verify URL and login URL, or re-capture this browser session.'
      : `Verify page landed on ${where} (HTTP ${httpStatus}). ` +
          "Set the persona's login URL or re-capture this browser session."
  }
  if (httpStatus < 200 || httpStatus >= 300) {
    return (
      `Session check inconclusive: verify page ${where} returned HTTP ${httpStatus}. ` +
      'Check the verify URL or re-capture this browser session.'
    )
  }
  return (
    `Session check inconclusive (${err.verdict.reason}) at ${where} (HTTP ${httpStatus}). ` +
    'Re-capture this browser session or check the verify URL.'
  )
}

/** Actionable, secret-free explanation of a liveness refusal (verdict unchanged). */
export function describeSessionLivenessRefusal(err: SessionLivenessError): string {
  const dropped = err.evidence?.droppedSecureCookie
  return `${describeVerdict(err)}${dropped ? ` ${dropped}` : ''}`
}

function describeVerdict(err: SessionLivenessError): string {
  const evidence = err.evidence
  switch (err.verdict.status) {
    case 'dead':
      return `Session expired — re-capture this browser session.${evidence ? landedClause(evidence) : ''}`
    case 'blocked':
      return (
        `Sign-in blocked by the app (${err.verdict.reason}). ` +
        `Resolve the account block, then re-capture this browser session.${evidence ? landedClause(evidence) : ''}`
      )
    case 'inconclusive':
      return describeInconclusive(err, evidence)
  }
}

/**
 * True for a typed liveness refusal, including one constructed by another module copy of `session-liveness.ts`
 * (bundler chunk split / realm): matched on the class's own typed `name` + `code` + `verdict`, never on message text.
 */
export function isSessionLivenessError(err: unknown): err is SessionLivenessError {
  if (err instanceof SessionLivenessError) return true
  if (!err || typeof err !== 'object') return false
  const candidate = err as { name?: unknown; code?: unknown; verdict?: unknown }
  const verdict = candidate.verdict as { status?: unknown; reason?: unknown } | null | undefined
  return (
    candidate.name === 'SessionLivenessError' &&
    (candidate.code === 'SESSION_DEAD' ||
      candidate.code === 'SESSION_BLOCKED' ||
      candidate.code === 'SESSION_INCONCLUSIVE') &&
    typeof verdict?.status === 'string' &&
    typeof verdict.reason === 'string'
  )
}

/** Fresh typed refusal (same verdict/code/evidence) carrying the redacted operator-facing message. */
export function sessionLivenessRefusalError(
  err: SessionLivenessError,
  redactMessage: (message: string) => string,
): SessionLivenessError {
  const refusal = new SessionLivenessError(err.verdict, err.evidence ?? null)
  refusal.message = redactMessage(describeSessionLivenessRefusal(refusal))
  return refusal
}

/**
 * The ONE operator-facing error for a failed persona sign-in check: a liveness refusal keeps its typed code/verdict
 * and gets the actionable {@link describeSessionLivenessRefusal} text; anything else keeps its (redacted) message.
 */
export function personaSignInFailureError(
  err: unknown,
  redactMessage: (message: string) => string,
): Error {
  if (isSessionLivenessError(err)) return sessionLivenessRefusalError(err, redactMessage)
  return new Error(redactMessage(err instanceof Error ? err.message : String(err)))
}
