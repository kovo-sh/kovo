/**
 * Two ways a lab address gives the sign-in browser nothing.
 *
 * A page asks for it over https, where the lab answers only http (`httpsAskedOfLab`).
 *
 * The sign-in page never opened because its lab app is down. The decision rests only on what the sign-in browser's own
 * gates observed of the page's navigation: its host resolved to no address, or refused the connection. An app that took the
 * connection and gave no answer runs, so it is never this (`unansweredPage`), and neither is a page that did load or
 * any origin that is not one of the persona's lab origins.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { ownAnswerReason, type OwnAnswerReason } from '../egress/gateway-headers.ts'
import { unansweredSignInMessage, type SignInResponder } from './login-observation.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import type { SignInPageLoad } from './sign-in-observation.ts'
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { isLabCredentialOrigin, type AuthOriginPolicy } from './auth-origin-policy.ts'
import { upgradesToHttps } from './lab-secure-cookie.ts'

/** The page's own navigation that reached no app, and what was observed of it. */
export interface UnansweredNavigation {
  readonly url: URL
  readonly observed: 'host_unresolved' | OwnAnswerReason
}

/** Why the sign-in page never opened; `reason` is what an agent branches on. */
export interface LabAppNotRunning {
  readonly reason: 'lab_app_not_running'
  readonly origin: string
  /** `no_answer`: it refused the connection. The CLI of an installed Kovo reads this value. */
  readonly observed: 'host_unresolved' | 'no_answer'
}

/**
 * Asks whether a `<meta>` tag of `page` holds the CSP rule `upgrade-insecure-requests` (W3C): the browser then asks for
 * every http address of the page over https. The rule of a header never gets here (`lab-secure-cookie.ts`). Chromium
 * itself tells which policies it enforces and where each came from, also while a script of the page waits for its request.
 * The one session ends with the context: `detach` would wait for that script, which waits for Kovo's answer.
 */
export function metaTagHttpsRule(
  context: Pick<AuthBrowserContext, 'newCDPSession'>,
  page: AuthBrowserPage,
): () => Promise<boolean> {
  let opening: ReturnType<NonNullable<AuthBrowserContext['newCDPSession']>> | null = null
  return async () => {
    if (context.newCDPSession === undefined) return false
    try {
      const session = await (opening ??= context.newCDPSession(page))
      // The main frame of a page keeps the id of its target for good; without one Chromium tells no policy.
      const { targetInfo } = await session.send('Target.getTargetInfo')
      const { status } = await session.send('Network.getSecurityIsolationStatus', {
        frameId: targetInfo.targetId,
      })
      return (status.csp ?? []).some(
        ({ source, isEnforced, effectiveDirectives }) =>
          source === 'Meta' && isEnforced && effectiveDirectives.split(';').some(upgradesToHttps),
      )
    } catch (err) {
      // The refusal is still told, without naming a rule nobody saw.
      const error = err instanceof Error ? err.name : typeof err
      console.warn(JSON.stringify({ type: 'auth.sign_in_page_policy.unread', error }))
      return false
    }
  }
}

/**
 * Why a request for `url` cannot be answered when it asks over https for one of the persona's own http lab origins, or null
 * when it is no such request. The name exists there; https does not. `metaTagAsks`: {@link metaTagHttpsRule} of the
 * page that sent it, asked only for such a request.
 */
export async function httpsAskedOfLab(
  url: URL,
  policy: AuthOriginPolicy,
  metaTagAsks: () => Promise<boolean>,
): Promise<string | null> {
  if (url.protocol !== 'https:' || policy.isExactAllowlisted(url.origin)) return null
  // The upgrade keeps every port but 80, which becomes 443: both are the default, which `host` leaves out.
  const lab = `http://${url.host}`
  if (!whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin))(lab)) return null
  const why = (await metaTagAsks())
    ? 'a <meta> tag of the page sets a Content-Security-Policy with the rule upgrade-insecure-requests, so the browser asked'
    : 'the sign-in asked'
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
  const said = headers.call(response)
  const own = ownAnswerReason(at.href, said)
  if (own !== null) return { url: at, observed: own }
  return headerCI(said, 'x-kovo-egress-denied') === 'dns_empty'
    ? { url: at, observed: 'host_unresolved' }
    : null
}

/** The lab app that is down when `navigation` went to one of the persona's own lab origins, or null. */
export function labAppNotRunning(
  navigation: UnansweredNavigation | null,
  policy: AuthOriginPolicy,
): LabAppNotRunning | null {
  if (navigation === null) return null
  const { origin } = navigation.url
  if (!whenCanonicalOrigin(lab => isLabCredentialOrigin(policy, lab))(origin)) return null
  switch (navigation.observed) {
    case 'host_unresolved':
      return { reason: 'lab_app_not_running', origin, observed: 'host_unresolved' }
    case 'connection_refused':
      return { reason: 'lab_app_not_running', origin, observed: 'no_answer' }
    case 'time_limit':
    case 'connection_reset':
    case 'unreadable_answer':
    case 'failed':
      return null
    default:
      return assertNever(navigation.observed)
  }
}

/** The sign-in page's address gave no answer although nothing shows that its app is down, and what to say of it. */
interface UnansweredPage {
  readonly message: string
  readonly pageLoad: Exclude<SignInPageLoad, 'finished'>
}

/** What to say of a `navigation` whose app is not known to be down, or null when Kovo's proxy did not answer in its place. */
export function unansweredPage(
  navigation: UnansweredNavigation | null,
  policy: AuthOriginPolicy,
  responderOf: (origin: string) => SignInResponder | null,
): UnansweredPage | null {
  if (navigation === null || navigation.observed === 'host_unresolved') return null
  const { url, observed: why } = navigation
  const askedOf = responderOf(url.origin) ?? 'app'
  const page = sanitizedOriginPath(url.href)
  const said = unansweredSignInMessage({ askedOf, method: 'GET', url: page, why })
  const inLab = whenCanonicalOrigin(lab => isLabCredentialOrigin(policy, lab))(url.origin)
  return {
    message: inLab ? `${said} The app's own log may say why: \`kovo lab logs\`.` : said,
    pageLoad: why === 'time_limit' ? 'timed_out' : 'failed',
  }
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
