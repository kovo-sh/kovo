/**
 * Two ways a lab address gives the sign-in browser nothing.
 *
 * A page asks for it over https, where the lab answers only http (`httpsAskedOfLab`).
 *
 * The sign-in page never opened because its lab app is down. The decision rests only on what the sign-in browser's own
 * gates observed of the page's navigation: its host resolved to no address, or Kovo's egress proxy got no answer from it.
 * A page that did load, and any origin that is not one of the persona's lab origins, is never this.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { SignInResponse } from './sign-in-page-activity.ts'
import { isLabCredentialOrigin, type AuthOriginPolicy } from './auth-origin-policy.ts'

/** The page's own navigation that reached no app, and what was observed of it. */
export interface UnansweredNavigation {
  readonly url: URL
  readonly observed: 'host_unresolved' | 'no_answer'
}

/** Why the sign-in page never opened; `reason` is what an agent branches on. */
export interface LabAppNotRunning {
  readonly reason: 'lab_app_not_running'
  readonly origin: string
  readonly observed: UnansweredNavigation['observed']
}

/** CSP `upgrade-insecure-requests` (W3C): the browser asks for every http address of the page over https instead. */
export function upgradesToHttps(page: Pick<SignInResponse, 'headers'>): boolean {
  return headerCI(page.headers(), 'content-security-policy')
    .split(',')
    .flatMap(policy => policy.split(';'))
    .some(directive => directive.trim().toLowerCase() === 'upgrade-insecure-requests')
}

/**
 * Why a request for `url` cannot be answered when it asks over https for one of the persona's own http lab origins, or null
 * when it is no such request. The name exists there; https does not. `upgraded`: the page's answer carried the rule.
 */
export function httpsAskedOfLab(
  url: URL,
  policy: AuthOriginPolicy,
  upgraded: boolean,
): string | null {
  if (url.protocol !== 'https:' || policy.isExactAllowlisted(url.origin)) return null
  // The upgrade keeps every port but 80, which becomes 443: both are the default, which `host` leaves out.
  const lab = `http://${url.host}`
  if (!whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin))(lab)) return null
  const why = upgraded
    ? "the app's Content-Security-Policy has the rule upgrade-insecure-requests, so the browser asked"
    : 'the page asked, as one with the rule upgrade-insecure-requests in its Content-Security-Policy does,'
  return `${why} for ${url.origin}, but the lab's address ${lab} answers only http`
}

/** The navigation Kovo's egress proxy answered itself because the host gave it no address or no answer, or null. */
export function unansweredNavigation(response: unknown): UnansweredNavigation | null {
  if (typeof response !== 'object' || response === null) return null
  const { url, headers } = response as {
    url?: () => string
    headers?: () => Record<string, string>
  }
  if (typeof url !== 'function' || typeof headers !== 'function') return null
  const at = URL.parse(url.call(response))
  if (at === null) return null
  switch (headerCI(headers.call(response), 'x-kovo-egress-denied')) {
    case 'dns_empty':
      return { url: at, observed: 'host_unresolved' }
    case 'upstream_error':
      return { url: at, observed: 'no_answer' }
    default:
      return null
  }
}

/** The lab app that is down when `navigation` went to one of the persona's own lab origins, or null. */
export function labAppNotRunning(
  navigation: UnansweredNavigation | null,
  policy: AuthOriginPolicy,
): LabAppNotRunning | null {
  if (navigation === null) return null
  const { origin } = navigation.url
  if (!whenCanonicalOrigin(lab => isLabCredentialOrigin(policy, lab))(origin)) return null
  return { reason: 'lab_app_not_running', origin, observed: navigation.observed }
}

function observedText(observed: LabAppNotRunning['observed']): string {
  switch (observed) {
    case 'host_unresolved':
      return 'its host name does not resolve'
    case 'no_answer':
      return 'it did not answer'
    default:
      return assertNever(observed)
  }
}

export function labAppNotRunningMessage({ origin, observed }: LabAppNotRunning): string {
  const why = observedText(observed)
  return `The lab app at ${origin} is not running (${why}). Run \`kovo setup --json\` to restore it.`
}
