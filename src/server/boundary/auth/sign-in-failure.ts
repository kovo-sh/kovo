/**
 * What a failed browser sign-in (`persona-auth-login.ts`) reports: the error the caller sees, carrying what the
 * browser saw on the page it failed on, with every secret the sign-in handled kept out of its text.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInPass } from './issued-session-custody.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'
import {
  signInErrorResponses,
  typedSecretAnswer,
  unansweredSignInMessage,
  unansweredSignInRequest,
  withoutSecrets,
  type SignInResponder,
  type TypedSecretAnswer,
} from './login-observation.ts'
import { PersonaAuthError, PersonaRateLimitedError } from './persona-auth-types.ts'
import { controlSelectors, otherWayIn, type ProviderSearch } from './provider-control.ts'
import {
  candidateHeaders,
  candidateValues,
  UnprovenSessionHeadersError,
} from './session-header-settlement.ts'
import {
  blockedScriptsNote,
  blockedSignInReason,
  failedWindowsNote,
  type SignInBlockRecorder,
} from './sign-in-blocked-requests.ts'
import { OTP_INPUT, SSO_HANDOFF_LINK, type LoginFieldSelector } from './sign-in-fields.ts'
import {
  labAppNotRunning,
  labAppNotRunningMessage,
  unansweredPage,
  type UnansweredNavigation,
} from './sign-in-lab-reachability.ts'
import { coverMessage, type ClickCover } from './sign-in-cover.ts'
import {
  observeSignInPage,
  refusedBeforeControl,
  type SignInPageLoad,
  type SignInStep,
} from './sign-in-observation.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The sign-in as it stood when it failed. */
interface FailedSignIn {
  readonly error: unknown
  readonly page: AuthBrowserPage
  readonly step: SignInStep
  readonly navStatus: number | null
  readonly pageLoad: SignInPageLoad
  /** The opening navigation, when Kovo's egress proxy got no address or no answer for it. */
  readonly unanswered: UnansweredNavigation | null
  readonly policy: AuthOriginPolicy
  readonly observer: AuthWireObserver
  readonly blocks: SignInBlockRecorder
  /** Every value typed into the page. */
  readonly typed: readonly string[]
  /** The password and codes among them, and the account they are for. */
  readonly typedSecrets: readonly string[]
  readonly account: string
  /** What lay over the form when it was submitted, or null. */
  readonly cover: ClickCover | null
  /** Kovo had a one-time code and typed it. */
  readonly codeTyped: boolean
  readonly responderOf: (origin: string) => SignInResponder | null
  readonly candidatesIn: (
    exchanges: readonly CapturedExchange[],
  ) => ReadonlyMap<string, SessionHeaderCandidates>
  readonly pass: SignInPass
  readonly vendorSecrets: readonly string[]
  readonly providerSearch: ProviderSearch
  readonly emailField: LoginFieldSelector
  readonly passwordField: LoginFieldSelector
  readonly validatedLoginUrl: string
}

const hostPath = (raw: string): string => {
  const { host, pathname } = new URL(raw)
  return host + pathname
}

const NO_BYPASS =
  '(Kovo never bypasses CAPTCHA / anti-bot challenges; use a cookie-based or token-based persona instead).'

/** What is known of a form that stayed on its page although Kovo saw no refusal of the secret itself. */
function unrefusedFormMessage(
  loginUrl: string,
  answer: Exclude<TypedSecretAnswer, { kind: 'secret_answered' }>,
): string {
  const failed = `Browser login on ${loginUrl} did not complete, and Kovo`
  switch (answer.kind) {
    case 'nothing_sent':
      return (
        `${failed} saw no answer to a request that carried the password or code: the app refused nobody. The form may have ` +
        `sent nothing, or an interactive challenge blocked the submit ${NO_BYPASS}`
      )
    case 'unseen': {
      const { request } = answer
      if (request === null)
        return (
          `${failed} could not read every answer it got since it typed the password or code: the account may have been ` +
          `refused, or an interactive challenge blocked the submit ${NO_BYPASS}`
        )
      const who = request.responder === 'app' ? 'the app' : "the app's identity provider"
      return (
        `${failed} cannot see whether the account was refused: ${who} answered ${request.method} ` +
        `${request.url ?? 'a request'} with HTTP ${request.status}, and nothing shows whether that request carried the ` +
        'password or code (a page may send only a digest of it, or a body Kovo could not read). Check the password first. An ' +
        `interactive challenge may also have blocked the submit ${NO_BYPASS}`
      )
    }
    default:
      return assertNever(answer)
  }
}

/** The error to throw for a sign-in that failed on an open page. */
export async function describeSignInFailure(failed: FailedSignIn): Promise<PersonaAuthError> {
  const { error, page, step, navStatus, unanswered, policy, observer, blocks, typed, responderOf } =
    failed
  const { codeTyped, pageLoad, candidatesIn, pass, vendorSecrets, providerSearch } = failed
  const { emailField, passwordField, validatedLoginUrl } = failed
  // The router stops a host without an address before the proxy sees it: then no answer of any kind opened the page.
  const neverOpened = step === 'open_sign_in' && navStatus === null
  const notRunning = labAppNotRunning(
    unanswered ?? (neverOpened ? blocks.unresolvedNavigation() : null),
    policy,
  )
  // The app may well run: its page got Kovo's own error page, whose status is not the app's.
  const noPage = notRunning === null ? unansweredPage(unanswered, policy, responderOf) : null
  const { exchanges, sinceTyped } = await observer.settleCustody()
  // What either sign-in of a pair was issued may be a live token: an error answer never repeats it.
  const secrets = [
    ...vendorSecrets,
    ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
    ...candidateValues(candidateHeaders(candidatesIn(exchanges))),
  ]
  const errorResponses = signInErrorResponses({
    exchanges,
    typed,
    responderOf,
    secrets,
  })
  const blockedRequests = blocks.blockedRequests(secrets)
  // A request Kovo itself refused is said first, and never reads as a refusal of the credentials.
  const blocked = blockedSignInReason(blockedRequests, errorResponses)
  // The app refused what Kovo typed into its password form: the account may be one of the lab's sign-in provider.
  const noAnswer = unansweredSignInRequest(errorResponses)
  const stayedOnForm =
    blocked === null &&
    noAnswer === null &&
    typed.length > 0 &&
    error instanceof PersonaAuthError &&
    error.code === 'INVALID_CREDENTIALS'
  const { account, typedSecrets } = failed
  const answer = await typedSecretAnswer({
    ...{ exchanges, sinceTyped, account, secrets: typedSecrets, responderOf },
  })
  const formRefused = stayedOnForm && answer.kind === 'secret_answered'
  const observation = await observeSignInPage(
    page,
    step,
    noPage === null ? navStatus : null,
    noPage?.pageLoad ?? pageLoad,
    {
      identifier: emailField.selector,
      password: passwordField.selector,
      oneTimeCode: OTP_INPUT,
      ssoLink: SSO_HANDOFF_LINK,
      controls: controlSelectors(validatedLoginUrl, providerSearch.signIn),
    },
    errorResponses,
    blockedRequests,
    async () => (formRefused ? await otherWayIn(providerSearch) : null),
    notRunning,
  )
  // No page opened, so nothing was refused, throttled or rejected: the app is down.
  if (notRunning !== null)
    return new PersonaAuthError('AUTH_FAILED', labAppNotRunningMessage(notRunning), observation)
  if (noPage !== null) return new PersonaAuthError('AUTH_FAILED', noPage.message, observation)
  const scripts = blockedScriptsNote(blockedRequests, policy.allowLocalLab)
  // An app that had what Kovo typed got past its scripts: they are said last then, as they may still be why it refused.
  const appHadIt = errorResponses.length > 0 || answer.kind === 'secret_answered'
  const scriptsLead = appHadIt || scripts === '' ? '' : `${scripts} `
  const lead = blocked === null ? scriptsLead + refusedBeforeControl(observation) : `${blocked} `
  const windows = blocks
    .failedWindows([...secrets, ...typed])
    // The sign-in page itself, and an address the reason already names, are said elsewhere.
    .filter(({ address }) => address !== hostPath(validatedLoginUrl) && !lead.includes(address))
  const after = appHadIt ? scripts : failedWindowsNote(windows)
  const tail = after === '' ? '' : ` ${after}`
  // The throttled sign-in request itself stays rate limiting, whatever else was refused beside it.
  if (error instanceof PersonaRateLimitedError)
    return new PersonaRateLimitedError(
      lead + withoutSecrets(error.message, secrets),
      error.retryAfterSec,
      observation,
    )
  // A throttled request explains the failure at any step, and never reads as a refusal of the credentials. An MFA or
  // origin-policy stop is its own verdict.
  const limited =
    blocked === null &&
    !(
      error instanceof PersonaAuthError &&
      (error.code === 'MFA_REQUIRED' || error.code === 'ORIGIN_REFUSED')
    )
      ? signInRateLimit({ exchanges, typed, responderOf })
      : null
  if (limited !== null)
    return new PersonaRateLimitedError(
      withoutSecrets(limited.message, secrets),
      limited.retryAfterSec,
      observation,
    )
  if (error instanceof UnprovenSessionHeadersError)
    return new UnprovenSessionHeadersError(`${lead}${error.message}${tail}`, observation)
  if (error instanceof PersonaAuthError) {
    // The page stayed on its form, or on the code Kovo had typed, because Kovo stopped the sign-in: what a refused form or
    // a code step may mean is no second cause.
    const stayed =
      error.code === 'INVALID_CREDENTIALS' || (error.code === 'MFA_REQUIRED' && codeTyped)
    if (blocked !== null && stayed) return new PersonaAuthError('AUTH_FAILED', blocked, observation)
    // The page stayed on its form because nothing answered it, so no one refused the credentials.
    if (noAnswer !== null && error.code === 'INVALID_CREDENTIALS')
      return new PersonaAuthError('AUTH_FAILED', unansweredSignInMessage(noAnswer), observation)
    // Nothing shows that the app had the password to judge: that is no refusal Kovo knows of.
    if (stayedOnForm && answer.kind !== 'secret_answered')
      return new PersonaAuthError(
        'AUTH_FAILED',
        lead +
          unrefusedFormMessage(validatedLoginUrl, answer) +
          (failed.cover === null ? '' : ` ${coverMessage(failed.cover)}`) +
          tail,
        observation,
      )
    return new PersonaAuthError(error.code, `${lead}${error.message}${tail}`, observation)
  }
  const reason = error instanceof Error ? error.message : String(error)
  return new PersonaAuthError(
    'AUTH_FAILED',
    `${lead}The sign-in browser failed at step ${step} on ${validatedLoginUrl}: ${reason}${tail}`,
    observation,
  )
}
