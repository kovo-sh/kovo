/**
 * C69-W1-K1-FLOORS-AND-VSI (G4 / G6 / G7, M3): one structural session-boundary classifier (pure k2 leaf).
 *
 * `boundary` — the exchange sits on an authentication boundary: an `unauthenticated` typed outcome (401 / typed
 * envelope denial), a served 2xx record beside an unauthenticated error member (`error` + `servedRefusal`, veto only),
 * an auth-sink redirect, a `WWW-Authenticate` challenge, or an HTML document carrying a
 * credential-entry form (a password input, or a form posting to a sign-in endpoint). `authenticated` — a credentialed
 * request the typed outcome folds `ok` with none of those signals (session liveness). Anything else (a refusal, a
 * not-found, an uncredentialed success) is `UnobservedFact`: neither proven live nor proven expired.
 *
 * No English page-text or plain-text denial word lists (the retired `LOGIN_HTML_RE` title/heading arm and
 * `PLAIN_TEXT_DENIAL_RE`): a renamed or localized page defeats them. The typed-outcome fold is read through the
 * caller's `SessionOutcomeView` (a type import of `typed-outcome.ts` would pull this leaf into the kernel file SCC).
 */
import type { UnobservedFact } from '../ir/types-wire.ts'

/** Structural view of the kernel typed-outcome fold (`support/typed-outcome.ts` `TypedOutcome` is assignable). */
export type SessionOutcomeView =
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'redirect'; readonly redirect: string }
  /** QA-5A51-A: a served 2xx record beside an error member folds `error`; `servedRefusal` keeps the decoded refusal. */
  | {
      readonly kind: 'error'
      readonly servedRefusal: 'none' | 'unauthenticated' | 'forbidden' | 'not_found'
    }
  | {
      readonly kind: 'ok' | 'forbidden' | 'not_found' | 'refused' | 'throttled' | 'ambiguous'
    }

export interface SessionBoundaryExchange {
  readonly outcome: SessionOutcomeView
  /** The request presented a credential (header, persona wire provenance, consumed capability). */
  readonly presentedCredential: boolean
  readonly responseHeaders: Readonly<Record<string, string>> | null | undefined
  readonly body: string | null | undefined
}

export type SessionBoundary =
  | 'authenticated'
  | 'boundary'
  | UnobservedFact<'session_liveness_unobserved'>

const HTML_DOC_RE = /<!doctype\s+html|<html\b|<head\b|<body\b|<form\b/i
/** FIX-C10V8: `auth` is boundary-anchored (`/auth/session`), never an embedded `oauth` / `trakt-oauth` substring. */
const CREDENTIAL_FORM_RE =
  /<input\b[^>]*type\s*=\s*["']?password["']?|<form\b[^>]*action\s*=\s*["'][^"']*(?:login|signin|sign-in|(?<![a-z0-9])auth)/i
const UNOBSERVED: UnobservedFact<'session_liveness_unobserved'> = Object.freeze({
  kind: 'unobserved',
  suffix: 'session_liveness_unobserved',
})

function headerValues(h: SessionBoundaryExchange['responseHeaders'], name: string): string[] {
  return Object.entries(h ?? {})
    .filter(([k, v]) => k.trim().toLowerCase() === name && typeof v === 'string')
    .map(([, v]) => v.trim())
}

/** An HTML document (declared or sniffed) presenting a credential-entry form. */
function isCredentialEntryDocument(ex: SessionBoundaryExchange): boolean {
  const body = typeof ex.body === 'string' ? ex.body : ''
  if (!body.trim()) return false
  const html =
    headerValues(ex.responseHeaders, 'content-type').some(ct =>
      ct.toLowerCase().includes('html'),
    ) || HTML_DOC_RE.test(body)
  return html && CREDENTIAL_FORM_RE.test(body)
}

export function classifySessionBoundary(ex: SessionBoundaryExchange): SessionBoundary {
  const o = ex.outcome
  if (
    o.kind === 'unauthenticated' ||
    // QA-5A51-A (veto polarity): an UNAUTHENTICATED error member beside a served record still marks the boundary.
    (o.kind === 'error' && o.servedRefusal === 'unauthenticated') ||
    (o.kind === 'redirect' && o.redirect === 'auth_sink') ||
    headerValues(ex.responseHeaders, 'www-authenticate').some(v => v.length > 0) ||
    isCredentialEntryDocument(ex)
  )
    return 'boundary'
  return o.kind === 'ok' && ex.presentedCredential ? 'authenticated' : UNOBSERVED
}
