import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { matchesLoginUrl, verifySessionLiveness } from './session-liveness.ts'
import type {
  AuthLivenessSignature,
  LivenessProbeFn,
  LivenessProbeResult,
} from './session-liveness.ts'
import {
  sessionLivenessEvidence,
  unprovenSession,
  type UnprovenSession,
} from './session-liveness-refusal.ts'
import { err, ok, type Result } from '../../core/fx/result.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

export interface BrowserDocumentResponse {
  url(): string
  status(): number
  text?(): Promise<string>
  request(): { isNavigationRequest(): boolean; frame(): unknown; method(): string }
}

export function mainFrameNavigationResponse(
  page: Pick<AuthBrowserPage, 'mainFrame'>,
  value: unknown,
): BrowserDocumentResponse | undefined {
  const response = value as BrowserDocumentResponse
  const request = response.request()
  if (!request.isNavigationRequest() || !page.mainFrame) return undefined
  try {
    return request.frame() === page.mainFrame() ? response : undefined
  } catch {
    // Early navigation requests can lack a Playwright frame and cannot attest the document.
    return undefined
  }
}

function navigationUrl(raw: string | null | undefined, base?: string): URL | undefined {
  return raw && URL.canParse(raw, base) ? new URL(raw, base) : undefined
}

const sameRoute = (a: URL, b: URL): boolean =>
  a.origin === b.origin && a.pathname === b.pathname && a.search === b.search

interface NavigationRequest {
  method?(): string
  headers?(): Record<string, string>
}

/**
 * Classify an already-settled refresh navigation (no second request): a failure unless the session is alive. Bind wire status
 * and body to the current document before classifying.
 */
export async function checkBrowserSessionLive(params: {
  page: { url(): string }
  navResponse: unknown
  verifyPath: string
  isRevoked?: (() => boolean) | undefined
  isNavigationCurrent?: () => boolean
  /**
   * Main-frame document tracking attests the page still shows the document `navResponse` delivered (no newer
   * document response). Only then may a same-document history update keep that document's status.
   */
  isSameDocument?: () => boolean
  signature: Partial<AuthLivenessSignature> & { requestOrigin: string }
}): Promise<Result<void, UnprovenSession>> {
  const { page } = params
  const response = (
    params.navResponse && typeof params.navResponse === 'object' ? params.navResponse : {}
  ) as {
    url?(): string
    status?(): number
    headers?(): Record<string, string>
    text?(): Promise<string>
    request?(): NavigationRequest
  }
  const request = response.request?.()
  const signature: AuthLivenessSignature = {
    verifyMethod: request?.method?.() ?? 'GET',
    ...params.signature,
    verifyPath: params.verifyPath,
  }
  const responseUrl = navigationUrl(response.url?.())
  if (responseUrl) responseUrl.hash = ''
  // The navigation response is the settled page's evidence when the page is still on that response URL (fragment
  // ignored) with no navigation since, or when an attested same document only had its query/fragment rewritten by
  // a history update (an SDK `replaceState` stripping handshake params) on the same origin + pathname. A new
  // document, a route change, or an untracked page never inherits the status.
  const responseBindsDocument = (pageUrl: string): boolean => {
    const documentUrl = navigationUrl(pageUrl)
    if (!documentUrl || !responseUrl) return false
    documentUrl.hash = ''
    const exactUrl =
      documentUrl.href === responseUrl.href && params.isNavigationCurrent?.() !== false
    const historyUpdate =
      params.isSameDocument?.() === true &&
      documentUrl.origin === responseUrl.origin &&
      documentUrl.pathname === responseUrl.pathname
    return exactUrl || historyUpdate
  }
  // A bound document's route evidence is its own response URL when that URL IS the verify route: a client-side
  // query/fragment rewrite of the same document (hydration adding `?tab=…` / `#section`) never moves the verify
  // route's HTTP evidence off it. A rewrite onto the configured login URL still reports the page URL (login landing).
  const verifyRoute = navigationUrl(params.verifyPath, params.signature.requestOrigin)
  const loginUrl = navigationUrl(signature.loginUrl, params.signature.requestOrigin) ?? null
  const routeEvidenceUrl = (pageUrl: string): string => {
    const current = navigationUrl(pageUrl)
    const wireOnVerifyRoute = responseUrl && verifyRoute && sameRoute(responseUrl, verifyRoute)
    return current && wireOnVerifyRoute && !matchesLoginUrl(current, loginUrl)
      ? responseUrl.href
      : pageUrl
  }
  const settled: { probe: LivenessProbeResult | null } = { probe: null }
  const probeFn: LivenessProbeFn = async () => {
    const startingUrl = page.url()
    const belongsToDocument = responseBindsDocument(startingUrl)
    const body = belongsToDocument
      ? await response.text?.().catch(reportCustodyFailure('response_body'))
      : undefined
    const finalUrl = page.url()
    const navigationStable =
      belongsToDocument && finalUrl === startingUrl && responseBindsDocument(finalUrl)
    settled.probe = {
      request:
        navigationStable && request && responseUrl
          ? {
              method: signature.verifyMethod,
              pathAndQuery: `${responseUrl.pathname}${responseUrl.search}`,
              ...(request.headers ? { headers: request.headers() } : {}),
            }
          : undefined,
      status: navigationStable ? response.status?.() : undefined,
      finalUrl: navigationStable ? routeEvidenceUrl(finalUrl) : finalUrl,
      headers: navigationStable ? response.headers?.() : undefined,
      body: navigationStable ? body : undefined,
      bodyIncomplete: body === undefined || !navigationStable,
    }
    return settled.probe
  }
  const verdict = await verifySessionLiveness(probeFn, signature, params.isRevoked)
  if (verdict.status === 'alive') return ok(undefined)
  // Diagnostics only: `origin + pathname` and the bound status, never query/headers/body.
  const evidence = sessionLivenessEvidence({
    status: settled.probe?.status,
    finalUrl: settled.probe?.finalUrl ?? page.url(),
    verifyPath: params.verifyPath,
    requestOrigin: params.signature.requestOrigin,
    loginUrl: signature.loginUrl,
  })
  return err(unprovenSession(verdict, evidence))
}
