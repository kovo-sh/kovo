/**
 * What a failed browser sign-in saw, for the operator (`kovo persona test`): the step it was on, the page it was on,
 * the sign-in page's HTTP status, which sign-in inputs the page rendered, the error answers the app or its identity
 * provider gave to what the browser typed (`login-observation.ts`) and every request Kovo itself refused
 * (`sign-in-blocked-requests.ts`), and the one cause chosen from all that (`sign-in-cause.ts`). Secret-free by construction:
 * `origin + pathname` only (never query, fragment, userinfo, headers, body or any typed value).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { shownAddress } from './login-observation.ts'
import { canStopSignIn } from './sign-in-blocked-requests.ts'
import { unansweredNavigation, type UnansweredNavigation } from './sign-in-lab-reachability.ts'
import type {
  SignInBlockedRequest,
  SignInInputs,
  SignInObservation,
  SignInPageLoad,
  SignInStep,
} from './sign-in-seen.ts'

/** How one opening of the sign-in page went, whichever step asked for it. */
export type PageOpening =
  /** It is still being opened. */
  | { readonly kind: 'not_yet' }
  /** `status`: null when the driver returned no response. */
  | { readonly kind: 'answered'; readonly status: number | null }
  /** Kovo's own proxy answered in the app's place; `status` is that page's. */
  | {
      readonly kind: 'unanswered'
      readonly navigation: UnansweredNavigation
      readonly status: number | null
    }
  | { readonly kind: Exclude<SignInPageLoad, 'finished'> }

/** What the browser's answer to opening the page says. */
export function pageOpening(response: unknown): PageOpening {
  const navigation = unansweredNavigation(response)
  const status = navigationStatus(response)
  return navigation === null
    ? { kind: 'answered', status }
    : { kind: 'unanswered', navigation, status }
}

/** The page load and the app's own status that `opening` shows. */
export function pageLoadOf(
  opening: PageOpening,
): Pick<SignInObservation, 'pageLoad' | 'httpStatus'> {
  switch (opening.kind) {
    case 'not_yet':
      return { pageLoad: 'finished', httpStatus: null }
    case 'answered':
      return { pageLoad: 'finished', httpStatus: opening.status }
    case 'unanswered': {
      const { observed } = opening.navigation
      // Whatever status an app that gave no answer seems to have is Kovo's own proxy's.
      if (observed !== 'host_unresolved')
        return { pageLoad: observed === 'time_limit' ? 'timed_out' : 'failed', httpStatus: null }
      return { pageLoad: 'finished', httpStatus: opening.status }
    }
    case 'timed_out':
    case 'failed':
      return { pageLoad: opening.kind, httpStatus: null }
    default:
      return assertNever(opening)
  }
}

/** The selectors the sign-in strategy looks for, so the observation reports exactly what the strategy searched. */
export interface SignInSelectors {
  readonly identifier: string
  readonly password: string
  readonly oneTimeCode: string
  readonly ssoLink: string
  /** Every other control of the page a sign-in could start at (`provider-control.ts`). */
  readonly controls: readonly string[]
}

/** Until one of these steps is over, the page may still have been waiting for something before it shows a control. */
export const findsControl = (step: SignInStep): boolean =>
  step === 'open_sign_in' || step === 'provider_control'

/** Kovo refused a request of the page that the page may have needed to show its controls. */
export const mayHideControls = ({
  refusedBy,
  resourceType,
  ledNowhere,
}: SignInBlockedRequest): boolean =>
  !ledNowhere &&
  refusedBy !== 'origin_limit' &&
  resourceType !== null &&
  canStopSignIn(resourceType)

/** A Playwright navigation response's status, or null when the driver gave none. */
export function navigationStatus(response: unknown): number | null {
  if (typeof response !== 'object' || response === null || !('status' in response)) return null
  const status = (response as { status: unknown }).status
  const value = typeof status === 'function' ? (status as () => unknown).call(response) : status
  return typeof value === 'number' && Number.isInteger(value) ? value : null
}

/** What a page load that threw `error` came to: Playwright names the error of an exceeded limit `TimeoutError`. */
export function failedOpening(error: unknown): PageOpening {
  return { kind: error instanceof Error && error.name === 'TimeoutError' ? 'timed_out' : 'failed' }
}

/** What the page of a failed sign-in shows. */
export interface SeenPage extends Pick<SignInObservation, 'url' | 'inputs'> {
  /** It could be read, was still to show a control, and showed none at all. */
  readonly showedNone: boolean
}

/** Read the page's current sign-in state for a failure at `step` (`inputs: null` when the page cannot be read). */
export async function observeSignInPage(
  page: Pick<AuthBrowserPage, 'url' | 'locator'>,
  step: SignInStep,
  selectors: SignInSelectors,
  hidden: readonly string[],
): Promise<SeenPage> {
  const present = async (selector: string): Promise<boolean> =>
    (await page.locator(selector).first().count()) > 0
  const read = async (): Promise<SignInInputs> => ({
    identifier: await present(selectors.identifier),
    password: await present(selectors.password),
    oneTimeCode: await present(selectors.oneTimeCode),
    ssoLink: await present(selectors.ssoLink),
  })
  const inputs = await read().catch((error: unknown) => {
    console.warn(
      JSON.stringify({
        type: 'auth.sign_in_observation.unreadable',
        step,
        reason: error instanceof Error ? error.name : typeof error,
      }),
    )
    return null
  })
  const shown = async (): Promise<boolean> => {
    if (inputs === null || Object.values(inputs).some(Boolean)) return true
    for (const selector of selectors.controls) if (await present(selector)) return true
    return false
  }
  // A page that can no longer be read is no page without controls.
  const showedNone = findsControl(step) && !(await shown().catch(() => true))
  return { url: shownAddress(page.url(), hidden), inputs, showedNone }
}

/** The text the page shows; '' for one that can no longer be read. Whoever quotes it hides what may not be shown. */
export async function pageText(page: Pick<AuthBrowserPage, 'evaluate'>): Promise<string> {
  const text = await page
    .evaluate(() => document.body.innerText)
    .catch(reportCustodyFailure('page_settle'))
  return text ?? ''
}

/** When the page showed no control at all, a request Kovo refused is what it lacked: needed, although no sign-in itself. */
export const neededByPage = (
  blocked: readonly SignInBlockedRequest[],
  { showedNone }: Pick<SeenPage, 'showedNone'>,
): SignInBlockedRequest[] =>
  blocked.map(request =>
    showedNone && mayHideControls(request) ? { ...request, needed: true } : request,
  )
