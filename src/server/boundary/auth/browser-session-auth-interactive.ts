/**
 * Interactive login capture helpers: navigation error surfacing, captured origin classification, and capture
 * summaries (split from `browser-session-auth.ts`; request observation lives in `auth-wire-observer.ts`).
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import {
  isMultiTenantPublicSuffix,
  normalizeHostname,
  registrableApex,
} from '../../public-suffix.ts'
import { recordedDomainOf } from '../custody/session-snapshot-codec.ts'
import type { CaptureSnapshot, PlaywrightStorageState } from '../custody/vault.ts'
import {
  cookieMatchesAllowedOrigins,
  isLabCredentialOrigin,
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { CaptureSummary, InteractiveCaptureMetadata } from './browser-session-auth-types.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInGeneration } from './issued-session-header-proof.ts'
import { droppedSecureCookieReason } from './lab-secure-cookie.ts'
import { credentialMintingOrigins } from './observed-custody-manifest.ts'
import type { ObservedCustodyManifest } from './observed-custody-manifest.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

// ---------------------------------------------------------------------------
// Interactive Human Sign-In Egress (Separate from Strict Unattended Refresher)
// ---------------------------------------------------------------------------

export function formatInteractiveNavigationError(err: unknown, attemptedUrl: string): string {
  const raw = err instanceof Error ? err.message : String(err ?? '')
  const firstLine = raw.split('\n')[0]?.trim() || 'Navigation failed.'
  return `Failed to load ${attemptedUrl}: ${firstLine}`
}

export async function detectInteractiveProxyResponseError(
  response: unknown,
  attemptedUrl: string,
): Promise<string | null> {
  if (!response || typeof response !== 'object') return null
  const res = response as {
    status?: () => number
    headers?: () => Record<string, string>
    text?: () => Promise<string>
  }
  const status = typeof res.status === 'function' ? res.status() : 0
  const headers = typeof res.headers === 'function' ? res.headers() : {}
  const deniedCode = Object.entries(headers).find(
    ([k]) => k.toLowerCase() === 'x-kovo-egress-denied',
  )?.[1]
  if (!deniedCode) return null
  const deniedBody = await res.text?.().catch(reportCustodyFailure('response_body'))
  const bodyText = (deniedBody ?? '').trim().slice(0, 220)
  if (deniedCode === 'upstream_error' || status === 502 || status === 504) {
    return `Failed to load ${attemptedUrl}: ${bodyText || 'Upstream connection failed (connection refused or unreachable).'} (HTTP ${status || 502})`
  }
  return `Blocked while loading ${attemptedUrl}: ${bodyText || deniedCode} (HTTP ${status || 403}, x-kovo-egress-denied: ${deniedCode})`
}

/**
 * Classify origins visited/observed during interactive sign-in into:
 * - `verifyOrigin` + `verifyPath`: exact signed-in origin & path (e.g. `https://academy.dyad.sh` + `/dashboard`)
 * - `capturedAppOrigins`: visited first-party app origins (same apex or initial allowlist)
 * - `capturedIdpOrigins`: visited auth/IdP origins approved by the human operator during sign-in
 *
 * An origin whose response minted a credential the app then sent (`custodyManifest`) is an observed auth/IdP origin.
 */
export function classifyInteractiveCapturedOrigins(params: {
  targetOrigin: string
  initialAllowedOrigins?: readonly string[]
  finalUrl: string
  visitedDocOrigins: ReadonlySet<string>
  observedRequestOrigins?: ReadonlySet<string>
  storageState?: PlaywrightStorageState | undefined
  allowLocalLab: boolean
  custodyManifest?: ObservedCustodyManifest | undefined
}): InteractiveCaptureMetadata {
  const minting = credentialMintingOrigins(params.custodyManifest)
  const isCredentialMintingOrigin = (origin: string): boolean => minting.has(origin)
  const {
    targetOrigin,
    initialAllowedOrigins = [],
    finalUrl,
    visitedDocOrigins,
    observedRequestOrigins = new Set<string>(),
    storageState,
    allowLocalLab,
  } = params

  const fallbackOrigin = normalizeScopeOrigin(targetOrigin) ?? targetOrigin
  let verifyOrigin = fallbackOrigin
  let verifyPath = '/'

  const parsedFinal = URL.parse(finalUrl) // an unparsable final URL keeps fallbackOrigin + '/'
  if (parsedFinal?.protocol === 'https:' || (allowLocalLab && parsedFinal?.protocol === 'http:')) {
    const normalizedFinal = validateAndNormalizeOriginEntry(
      parsedFinal.origin,
      allowLocalLab,
      'verifyOrigin',
      false,
    )
    if (normalizedFinal) {
      verifyOrigin = normalizedFinal
      const rawPath = `${parsedFinal.pathname || '/'}${parsedFinal.search || ''}`
      verifyPath =
        rawPath.startsWith('/') && !rawPath.startsWith('//') ? rawPath.slice(0, 512) : '/'
    }
  }

  const initialAppSet = new Set<string>([fallbackOrigin])
  for (const raw of initialAllowedOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'originAllowlist', false)
    if (norm) initialAppSet.add(norm)
  }

  const appApexes = new Set<string>()
  const apexOf = (origin: string): string | null => {
    const host = normalizeHostname(URL.parse(origin)?.hostname ?? '')
    return !host || isMultiTenantPublicSuffix(host) ? null : (registrableApex(host) ?? null)
  }
  const addApex = (origin: string) => {
    const apex = apexOf(origin)
    if (apex) appApexes.add(apex)
  }
  addApex(verifyOrigin)
  for (const o of initialAppSet) addApex(o)

  const isFirstPartyAppOrigin = (origin: string): boolean => {
    if (origin === verifyOrigin) return true
    if (initialAppSet.has(origin)) return true
    const sib = wwwSiblingOrigin(origin)
    if (sib && (sib === verifyOrigin || initialAppSet.has(sib))) return true
    // A same-apex origin the custody manifest observed minting a credential is the app's auth/IdP origin.
    if (isCredentialMintingOrigin(origin)) return false
    const apex = apexOf(origin)
    return apex !== null && appApexes.has(apex)
  }

  const appOriginsSet = new Set<string>([verifyOrigin])
  const idpOriginsSet = new Set<string>()

  const normalizedDocOrigins: string[] = []
  for (const raw of visitedDocOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'visitedOrigins', false)
    if (norm) normalizedDocOrigins.push(norm)
  }

  for (const origin of normalizedDocOrigins) {
    if (isFirstPartyAppOrigin(origin)) {
      appOriginsSet.add(origin)
    } else {
      idpOriginsSet.add(origin)
    }
  }

  // Also detect embedded/XHR auth origins seen during the login flow: any origin the custody manifest
  // observed minting a credential the app then sent.
  const storageOrigins = new Set<string>()
  for (const entry of storageState?.origins ?? []) {
    const norm = validateAndNormalizeOriginEntry(
      entry.origin,
      allowLocalLab,
      'storageOrigins',
      false,
    )
    if (norm) storageOrigins.add(norm)
  }
  const candidateAuthOrigins = new Set<string>([...observedRequestOrigins, ...storageOrigins])
  for (const raw of candidateAuthOrigins) {
    const norm = validateAndNormalizeOriginEntry(raw, allowLocalLab, 'idpOrigins', false)
    if (!norm || appOriginsSet.has(norm)) continue
    if (isCredentialMintingOrigin(norm)) {
      idpOriginsSet.add(norm)
    }
  }

  // Ensure verifyOrigin is always first in capturedAppOrigins.
  const capturedAppOrigins = [
    verifyOrigin,
    ...[...appOriginsSet].filter(o => o !== verifyOrigin).sort(),
  ]
  const capturedIdpOrigins = [...idpOriginsSet].filter(o => !appOriginsSet.has(o)).sort()

  return {
    verifyOrigin,
    verifyPath,
    capturedAppOrigins,
    capturedIdpOrigins,
  }
}

/**
 * A capture keeps the web storage of every origin the unattended refresher may seed: the app origins and identity
 * providers the sign-in captured, and those the operator allowlisted or approved. The session may live on any app origin,
 * not only where the operator ended (`verifyOrigin`), and a provider that keeps its sign-in in web storage renews the
 * app's token only from there. `scopeToPersona` still leaves provider state out of the persona's own session. What any
 * other origin stores is not this session's: it is dropped and named. Cookies stay whole.
 */
export function keepRefreshableOriginStorage(
  state: PlaywrightStorageState,
  { capturedAppOrigins, capturedIdpOrigins, verifyOrigin }: InteractiveCaptureMetadata,
  operatorApprovedOrigins: readonly string[],
): PlaywrightStorageState {
  const refreshable = new Set(
    [...capturedAppOrigins, ...capturedIdpOrigins, ...operatorApprovedOrigins].map(origin =>
      normalizeScopeOrigin(origin),
    ),
  )
  const kept = state.origins.filter(entry => {
    const origin = normalizeScopeOrigin(entry.origin)
    return origin !== null && refreshable.has(origin)
  })
  const dropped = state.origins.filter(entry => !kept.includes(entry)).map(entry => entry.origin)
  if (dropped.length > 0)
    console.info(JSON.stringify({ type: 'auth.capture_storage.dropped', verifyOrigin, dropped }))
  return { ...state, origins: kept }
}

/**
 * Refuse a sign-in by hand that holds no credential of the app (no cookie, auth header or app-origin web storage)
 * because the browser dropped its `Secure` cookie over plain HTTP: the operator reads that reason, not a later
 * "session expired".
 */
export function assertNoSessionLostToSecureCookie(
  capture: CaptureSnapshot,
  { capturedAppOrigins }: InteractiveCaptureMetadata,
  exchanges: readonly CapturedExchange[],
  policy: AuthOriginPolicy,
): void {
  const appOrigins = new Set(capturedAppOrigins)
  const holdsCredential =
    Object.keys(capture.observedHeaders).length > 0 ||
    capture.cookies.some(cookie =>
      cookieMatchesAllowedOrigins(recordedDomainOf(cookie), appOrigins),
    ) ||
    // A session kept in an app origin's web storage is usable as is (`scopeToPersona` admits it).
    Object.entries(capture.origins).some(
      ([origin, { localStorage, sessionStorage, indexedDB }]) =>
        appOrigins.has(origin) &&
        Object.keys(localStorage).length + Object.keys(sessionStorage).length + indexedDB.length >
          0,
    )
  if (holdsCredential) return
  const reason = droppedSecureCookieReason(
    `Browser sign-in on ${capture.targetOrigin}`,
    exchanges,
    whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin)),
  )
  if (reason) throw new Error(reason)
}

export function summarizeCapture(
  capture: CaptureSnapshot,
  metadata: Partial<InteractiveCaptureMetadata> | undefined,
  secondSignIn: SignInGeneration | null,
): CaptureSummary {
  const origins = Object.keys(capture.origins).sort()
  const headerNames = Object.keys(capture.observedHeaders).sort()
  const verifyOrigin = metadata?.verifyOrigin || capture.targetOrigin
  const verifyPath =
    metadata?.verifyPath &&
    metadata.verifyPath.startsWith('/') &&
    !metadata.verifyPath.startsWith('//')
      ? metadata.verifyPath
      : '/'
  const capturedAppOrigins =
    metadata?.capturedAppOrigins && metadata.capturedAppOrigins.length > 0
      ? [...new Set(metadata.capturedAppOrigins)]
      : [verifyOrigin]
  const capturedIdpOrigins = metadata?.capturedIdpOrigins
    ? [...new Set(metadata.capturedIdpOrigins)]
    : []
  return {
    targetOrigin: capture.targetOrigin,
    capturedAt: capture.capturedAt,
    cookieCount: capture.cookies.length,
    originCount: origins.length,
    origins,
    headerNames,
    hasAuthorizationHeader: Boolean(capture.observedHeaders.Authorization),
    verifyOrigin,
    verifyPath,
    capturedAppOrigins,
    capturedIdpOrigins,
    needsSecondSignIn: secondSignIn !== null,
  }
}
