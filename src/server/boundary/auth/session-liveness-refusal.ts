/**
 * Operator-facing diagnostics for a refused browser-session liveness probe. Evidence is secret-free by construction:
 * the bound document's HTTP status and `origin + pathname` only (never query, fragment, userinfo, headers, or body).
 * Diagnostics never change the verdict; they only explain it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { FailedLiveness } from './session-liveness.ts'

/** Secret-free settle evidence of an {@link UnprovenSession}. */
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

type ReasonOf<S extends FailedLiveness['status']> = Extract<FailedLiveness, { status: S }>['reason']

/** What the page of the check showed of a session that it did not show to live. */
export type UnprovenSession = (
  | { readonly kind: 'session_ended'; readonly reason: ReasonOf<'dead'> }
  /** The page opened and does not tell whether the session still stands. */
  | { readonly kind: 'session_undecided'; readonly reason: ReasonOf<'inconclusive'> }
) & {
  readonly message: string
  readonly observation: null
  readonly evidence: SessionLivenessEvidence
}

/** Kovo itself held a renewal back before any browser started: nobody was asked, and nothing was learned of the account. */
export interface HeldRenewal {
  readonly kind: 'renewal_held'
  /** `check_page_changed`: an active run changed the page, which may now hold something that run stored there. */
  readonly why: 'check_page_changed' | 'no_check_page'
  readonly message: string
  readonly observation: null
}

/** Why a captured browser session was not shown to live. */
export type FailedSessionCheck =
  | UnprovenSession
  | HeldRenewal
  /** The app or its provider gave no answer, so nobody judged the session. */
  | { readonly kind: 'session_unchecked'; readonly message: string; readonly observation: null }

/** Why a captured browser session was not renewed; `origin_refused`: Kovo itself kept the browser from the address. */
export type FailedSessionRefresh =
  | FailedSessionCheck
  | { readonly kind: 'origin_refused'; readonly message: string; readonly observation: null }

export function unprovenSession(
  verdict: FailedLiveness,
  evidence: SessionLivenessEvidence,
): UnprovenSession {
  const message = `Browser session refresh refused: liveness probe ${verdict.status} (${verdict.reason}).`
  const said = { message, observation: null, evidence }
  return verdict.status === 'dead'
    ? { kind: 'session_ended', reason: verdict.reason, ...said }
    : { kind: 'session_undecided', reason: verdict.reason, ...said }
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

function describeUndecided(reason: string, evidence: SessionLivenessEvidence): string {
  if (evidence.httpStatus === null) {
    const last = evidence.landingOriginPath ? ` Last page: ${evidence.landingOriginPath}.` : ''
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
    `Session check inconclusive (${reason}) at ${where} (HTTP ${httpStatus}). ` +
    'Re-capture this browser session or check the verify URL.'
  )
}

/** Actionable, secret-free explanation of a liveness refusal (verdict unchanged). */
export function describeSessionLivenessRefusal(failure: UnprovenSession): string {
  const dropped = failure.evidence.droppedSecureCookie
  return `${describeVerdict(failure)}${dropped ? ` ${dropped}` : ''}`
}

function describeVerdict(failure: UnprovenSession): string {
  const { evidence } = failure
  switch (failure.kind) {
    case 'session_ended':
      return `Session expired — re-capture this browser session.${landedClause(evidence)}`
    case 'session_undecided':
      return describeUndecided(failure.reason, evidence)
    default:
      return assertNever(failure)
  }
}

/** The ONE operator-facing error for a persona sign-in check that threw: its message without secrets. */
export function personaSignInFailureError(
  err: unknown,
  redactMessage: (message: string) => string,
): Error {
  return new Error(redactMessage(err instanceof Error ? err.message : String(err)))
}
