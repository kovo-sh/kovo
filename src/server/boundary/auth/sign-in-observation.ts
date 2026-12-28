/**
 * What a failed browser sign-in saw, for the operator (`kovo persona test`): the step it was on, the page it was on,
 * the sign-in page's HTTP status, which sign-in inputs the page rendered, the error answers the app or its identity
 * provider gave to what the browser typed (`login-observation.ts`) and every request Kovo itself refused
 * (`sign-in-blocked-requests.ts`). Secret-free by construction: `origin + pathname`
 * only (never query, fragment, userinfo, headers, body or any typed value).
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { SignInErrorResponse } from './login-observation.ts'
import { canStopSignIn, type SignInBlockedRequest } from './sign-in-blocked-requests.ts'
import type { LabAppNotRunning } from './sign-in-lab-reachability.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'

/**
 * The browser sign-in step a failure happened on, set when the step starts: opening the sign-in page and finding its
 * form, following the page's control that leads to the lab's sign-in provider (`signInVia: 'sso'`), the identifier step (fill, submit, wait for what follows), the password step, waiting for the
 * account's mail and opening its link (`signInVia: 'mail-link'`, `'mail-code'`), the one-time-code step, or the completion check.
 */
export type SignInStep =
  | 'open_sign_in'
  | 'provider_control'
  | 'identifier'
  | 'password'
  | 'mail'
  | 'one_time_code'
  | 'completion'

/**
 * How opening the sign-in page went, whichever step asked for it: the page load finished (with whatever status), it ran out
 * of the page load limit, or it ended otherwise without a page (a refused or dropped connection).
 */
export type SignInPageLoad = 'finished' | 'timed_out' | 'failed'

/** The sign-in inputs the page rendered (present in the DOM; a one-time-code input only while visible) when the step failed. */
export interface SignInInputs {
  readonly identifier: boolean
  readonly password: boolean
  readonly oneTimeCode: boolean
  readonly ssoLink: boolean
}

export interface SignInObservation {
  readonly step: SignInStep
  /** `origin + pathname` of the page when the step failed; null when the page was not an http(s) URL. */
  readonly url: string | null
  /** HTTP status of the sign-in page navigation; null when the driver returned no response. */
  readonly httpStatus: number | null
  /** `timed_out` says nothing about the account: an app may compile the page on first use. */
  readonly pageLoad: SignInPageLoad
  /** null when the page could no longer be read (closed or crashed), never a guess of what it rendered. */
  readonly inputs: SignInInputs | null
  /**
   * HTTP error answers to requests that carried a typed sign-in value, in wire order (empty when there were none). One that
   * Kovo's own proxy made, because the app gave no answer, says so (`responder: 'kovo_proxy'`) and why.
   */
  readonly errorResponses: readonly SignInErrorResponse[]
  /** Requests of the sign-in browser that Kovo itself refused (empty when there were none). */
  readonly blockedRequests: readonly SignInBlockedRequest[]
  /**
   * After a refused password form: the origin of the lab's sign-in provider when another control of that page leads there
   * (the account may belong to the provider); null when none does or the failure was another one.
   */
  readonly providerControl: string | null
  /** The sign-in page never opened because its lab app is down; null for every other failure. */
  readonly notRunning: LabAppNotRunning | null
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
const findsControl = (step: SignInStep): boolean =>
  step === 'open_sign_in' || step === 'provider_control'

/** Kovo refused a request of the page that the page may have needed to show its controls. */
const mayHideControls = ({ refusedBy, resourceType }: SignInBlockedRequest): boolean =>
  refusedBy !== 'origin_limit' && resourceType !== null && canStopSignIn(resourceType)

/** A Playwright navigation response's status, or null when the driver gave none. */
export function navigationStatus(response: unknown): number | null {
  if (typeof response !== 'object' || response === null || !('status' in response)) return null
  const status = (response as { status: unknown }).status
  const value = typeof status === 'function' ? (status as () => unknown).call(response) : status
  return typeof value === 'number' && Number.isInteger(value) ? value : null
}

/** What a page load that threw `error` came to: Playwright names the error of an exceeded limit `TimeoutError`. */
export function unfinishedPageLoad(error: unknown): SignInPageLoad {
  return error instanceof Error && error.name === 'TimeoutError' ? 'timed_out' : 'failed'
}

/**
 * Read the page's current sign-in state for a failure at `step` (`inputs: null` when the page cannot be read).
 * `providerControl` may leave the page, so it runs last. When the page showed no control at all, a request Kovo refused is
 * what it lacked: it is `needed`, although it was no sign-in itself.
 */
export async function observeSignInPage(
  page: AuthBrowserPage,
  step: SignInStep,
  httpStatus: number | null,
  pageLoad: SignInPageLoad,
  selectors: SignInSelectors,
  errorResponses: readonly SignInErrorResponse[],
  blockedRequests: readonly SignInBlockedRequest[],
  providerControl: () => Promise<string | null>,
  notRunning: LabAppNotRunning | null,
): Promise<SignInObservation> {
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
  const url = sanitizedOriginPath(page.url())
  const shown = async (): Promise<boolean> => {
    if (inputs === null || Object.values(inputs).some(Boolean)) return true
    for (const selector of selectors.controls) if (await present(selector)) return true
    return false
  }
  // A page that can no longer be read is no page without controls.
  const showedNone = findsControl(step) && !(await shown().catch(() => true))
  return {
    step,
    url,
    // Whatever status an app that is down seems to have is Kovo's own proxy's.
    httpStatus: notRunning === null ? httpStatus : null,
    pageLoad,
    inputs,
    errorResponses,
    blockedRequests: blockedRequests.map(blocked =>
      showedNone && mayHideControls(blocked) ? { ...blocked, needed: true } : blocked,
    ),
    providerControl: await providerControl(),
    notRunning,
  }
}

/**
 * What a sign-in that found no control on its page says first when Kovo refused requests of that page: the page may have
 * been waiting for them. Empty when the page showed a sign-in input, could not be read, or lost nothing it may need.
 */
export function refusedBeforeControl(seen: SignInObservation): string {
  const { step, inputs, blockedRequests } = seen
  if (!findsControl(step)) return ''
  if (inputs === null || Object.values(inputs).some(Boolean)) return ''
  const refused = blockedRequests.filter(mayHideControls).length
  if (refused === 0) return ''
  const requests = refused === 1 ? '1 request' : `${refused} requests`
  return `Kovo's sign-in browser refused ${requests} the page sent before it showed a sign-in control. `
}
