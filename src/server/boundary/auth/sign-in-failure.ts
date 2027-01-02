/**
 * What a failed browser sign-in (`persona-auth-login.ts`) reports: it reads the record and the page into the facts, has the
 * one cause chosen (`sign-in-cause.ts`), and gives the caller that cause as one of the failures every sign-in may end with
 * (`SignInFailure`), with the words for it.
 */
import { isDeepStrictEqual } from 'node:util'
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SettledExchanges } from './observed-custody-manifest.ts'
import {
  answerShown,
  appWords,
  hiddenValues,
  hideValues,
  type HiddenValues,
  NOTHING_TYPED,
  quotedWords,
  secretWentWithAccount,
  shownAddress,
  signInErrorResponses,
  typedSecretAnswer,
  unansweredSignInMessage,
} from './login-observation.ts'
import { isLabIdpAddress, signInProviderOrigin } from './lab-idp-sign-in.ts'
import { SET_SECURE_ADDRESS } from './lab-secure-cookie.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { PersonaAuthError, type PersonaAuthErrorCode } from './persona-auth-types.ts'
import { controlSelectors, otherWayIn, pathOf, type ProviderSearch } from './provider-control.ts'
import { loginInterstitialOf } from './session-liveness.ts'
import type { FailedSessionCheck } from './session-liveness-refusal.ts'
import {
  blockedRequestMessage,
  blockedScriptsNote,
  failedWindowsNote,
  type FailedWindow,
  type SignInBlockRecorder,
} from './sign-in-blocked-requests.ts'
import { acceptedSecret } from './sign-in-accepted.ts'
import { otherFolderNote } from './sign-in-proof.ts'
import type { Typing } from './sign-in-mail-form.ts'
import {
  pageErrorOf,
  signInCause,
  subtleMissedAt,
  type NamedStop,
  type SignInFacts,
  type SignInStop,
} from './sign-in-cause.ts'
import { OTP_INPUT, SSO_HANDOFF_LINK, type LoginFieldSelector } from './sign-in-fields.ts'
import {
  labAppNotRunning,
  labAppNotRunningMessage,
  notReached,
  unansweredPageMessage,
} from './sign-in-lab-reachability.ts'
import { CoveredFormError, coverMessage, type ClickCover } from './sign-in-cover.ts'
import { FormNotSentError } from './sign-in-submit.ts'
import { networkChangedMessage } from './sign-in-network-change.ts'
import {
  findsControl,
  mayHideControls,
  neededByPage,
  observeSignInPage,
  pageText,
  pageLoadOf,
} from './sign-in-observation.ts'
import { shownPageError } from './sign-in-page-error.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import type {
  FormChoice,
  ProviderRefusal,
  SeenForm,
  SignInCause,
  SignInObservation,
  SignInResponder,
  SignInResponderError,
  SignInStep,
  TypedSecretAnswer,
} from './sign-in-seen.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** What is said of a failure, and what the sign-in browser saw; null where no browser signed in. */
interface Said {
  readonly message: string
  readonly observation: SignInObservation | null
}
interface SaidOfPage extends Said {
  readonly observation: SignInObservation
}

/** Why an account got no session, or a renewal no new one, when the reason is outside Kovo's code. */
export type SignInFailure =
  /** Nothing was learned about the credentials. `retryAfterSec`: null when the server named no wait. */
  | ({ readonly kind: 'rate_limited'; readonly retryAfterSec: number | null } & Said)
  /**
   * The app or its provider could not be reached, so nobody judged the account. `signInTried`: false when only the open page of
   * an account looked for a newer session.
   */
  | ({ readonly kind: 'unreachable'; readonly signInTried: boolean } & Said)
  /** The time of the sign-in passed before its turn came: nobody asked the provider or the app about it. */
  | { readonly kind: 'no_turn'; readonly message: string }
  | ({ readonly kind: 'credentials_refused' } & Said)
  /** The app asks for something Kovo does not have, or never gets past. */
  | ({ readonly kind: 'blocked'; readonly by: 'second_factor' | 'captcha' } & Said)
  /** Kovo's own policy kept the credentials from an address. */
  | ({ readonly kind: 'origin_refused' } & Said)
  /** The sign-in completed, and nothing proved its headers to be a session. */
  | ({ readonly kind: 'headers_unproven' } & SaidOfPage)
  /** The browser's sign-in stopped on its way: `observation.cause` says why. */
  | ({ readonly kind: 'not_completed' } & SaidOfPage)
  /** A captured browser session, which has no sign-in to repeat, was not shown to live. */
  | FailedSessionCheck

type FailureOf<K extends SignInFailure['kind']> = Extract<SignInFailure, { kind: K }>
export type Throttled = FailureOf<'rate_limited'>
export type NoTurn = FailureOf<'no_turn'>
/** What a sign-in that has its turn may end with. */
export type FailedAttempt = Exclude<SignInFailure, NoTurn | FailedSessionCheck>
/** What a sign-in that failed on an open page of its browser ends with. */
export type FailedOnPage = FailedAttempt & { readonly observation: SignInObservation }
/** What a renewal may end with that is no new sign-in. */
export type FailedRenewal =
  | FailureOf<'rate_limited' | 'unreachable' | 'credentials_refused' | 'origin_refused'>
  | FailedSessionCheck

/**
 * What stopped a browser sign-in: a throttled answer of the app or its provider, an ending that a step says by name, or what a
 * step threw (a `PersonaAuthError`, the browser's own error or a bug).
 */
export type StoppedBy =
  | Throttled
  | { readonly kind: 'stopped'; readonly stop: NamedStop }
  | { readonly kind: 'threw'; readonly error: unknown }

/** The sign-in as it stood when it failed. */
interface FailedSignIn {
  readonly stopped: StoppedBy
  readonly page: AuthBrowserPage
  readonly step: SignInStep
  readonly policy: AuthOriginPolicy
  readonly observer: AuthWireObserver
  /** The page has not come back from the identity provider that answered what Kovo typed (`standsAtProvider`). */
  readonly atProvider: boolean
  readonly blocks: SignInBlockRecorder
  /** Every value typed into the page. */
  readonly typed: readonly string[]
  /** The password and codes among them, and the account they are for. */
  readonly typedSecrets: readonly string[]
  readonly account: string
  /** What lay over the form when it was submitted, already without hidden values, or null. */
  readonly cover: ClickCover | null
  readonly typedInto: Typing['into']
  /** After Kovo typed the password, the page asked for it without an address. */
  readonly asksWithoutAddress: boolean
  /** Kovo had a one-time code and typed it. */
  readonly codeTyped: boolean
  /** The account's mail came. */
  readonly mailed: boolean
  /** The browser dropped a request of it because the network of the computer changed. */
  readonly networkChanged: boolean
  /** One that the page made before it sent the password: the form may have lacked something for it. */
  readonly droppedBeforeSecret: boolean
  readonly subtleAskedAt: string | null
  /** The first error the page threw and nobody caught, as the page wrote it. */
  readonly pageError: string | null
  readonly responderOf: (origin: string) => SignInResponder | null
  readonly isLabFirebase: (origin: string) => boolean
  /** Every secret the sign-in handled, with what `exchanges` issued: that may be a live token. */
  readonly secretsIn: (exchanges: readonly CapturedExchange[]) => readonly string[]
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

/** The provider showed its error page in place of its sign-in page, whoever signs in. */
function providerRefusedMessage(loginUrl: string, { answer, returnTo }: ProviderRefusal): string {
  return (
    `The lab's sign-in provider refused the request that ${loginUrl} led to, before it asked for any account: it answered ` +
    `${answer.method} ${answer.url ?? 'the request'} with HTTP ${answer.status}` +
    `${quotedWords(' and said ', answer)}.` +
    (returnTo === null ? '' : ` The app asked to be sent back to ${returnTo}.`)
  )
}

/** The identity provider was content with what Kovo typed, and the browser never came back to the app. */
function noWayBackMessage(address: string | null, windows: readonly FailedWindow[]): string {
  const note = failedWindowsNote(windows)
  return (
    'The account seems signed in at the identity provider, which answered without an HTTP error and no longer asks for ' +
    `anything Kovo types, but there was no way back to the app: the browser stopped at ${address ?? 'a page without a web address'}, ` +
    `and the app gave it no session.${note === '' ? '' : ` ${note}`}`
  )
}

/** The page's own library was refused, whoever signs in: what the page did after that says nothing of the account. */
const sdkOutdatedMessage = (loginUrl: string, answer: SignInResponderError): string =>
  `The Clerk library of the page ${loginUrl} is too old for this Clerk app, so nobody refused the account: Clerk answered ` +
  `${answer.method} ${answer.url ?? 'a request'} with HTTP ${answer.status} (clerk_js_outdated).`

/** The app answered an error to something Kovo typed, and never got the password or code. */
function errorBeforeSecretMessage(loginUrl: string, answer: SignInResponderError): string {
  const who = answer.responder === 'app' ? 'the app' : "the app's identity provider"
  return (
    `Browser login on ${loginUrl} did not complete: ${who} answered ${answer.method} ${answer.url ?? 'a request'} with ` +
    `HTTP ${answer.status}, and Kovo saw no answer to a request that carried the password or code.`
  )
}

/**
 * What became of an accepted sign-in in the app. Its error answer goes before every other one (`AcceptedSecret`), so without one
 * it is known that nobody refused the account. HTTP's own two statuses for that say that the app did; any other error may also
 * be for a wrong address, a missing field or the server's own failure, and is told as it is.
 */
function madeOfAccepted(answer: SignInResponderError | null): string {
  if (answer?.status === 401 || answer?.status === 403) return 'it then refused the account.'
  const kept = 'it kept its sign-in form or set no session.'
  return (answer?.status ?? 0) >= 400 ? kept : `${kept} Nobody refused the account.`
}

/** The account is signed in where it is judged, and the app then refused it or made nothing of it. */
function appDidNotFinishMessage(
  loginUrl: string,
  cause: Extract<SignInCause, { kind: 'app_did_not_finish' }>,
): string {
  const { service, answer, missingHosts } = cause
  const secret = cause.took === 'code' ? 'one-time code' : 'password'
  const answered =
    answer === null
      ? 'Kovo saw no request of the page that gave the app a token of that sign-in.'
      : `To ${answer.method} ${answer.url ?? 'a request'}, which carried the token of that sign-in, the app answered HTTP ` +
        `${answer.status}.`
  const missing =
    missingHosts.length === 0
      ? ''
      : ` The page also asked ${missingHosts.join(', ')} for data, which this lab does not have.`
  return (
    `${service ?? 'The app'} accepted the ${secret}, and the app did not finish its sign-in on ${loginUrl}: ` +
    `${madeOfAccepted(answer)} ${answered}${missing}`
  )
}

/** The app took the address and the password in one request, and its next step asks for the password: nobody said why. */
const askedAgainMessage = (loginUrl: string): string =>
  `Browser login on ${loginUrl} did not complete: the app got the password together with the address, and now asks for the ` +
  'password again, without an address. Either the password is wrong, or the app did not look at it in that first request.'

/** What a page that asked for `crypto.subtle` at `origin` may lack; empty for null, or when `said` names the setting already. */
const subtleNote = (said: string, origin: string | null): string =>
  origin === null || said.includes(SET_SECURE_ADDRESS)
    ? ''
    : ` The page at ${origin} asked for crypto.subtle, which a browser gives only to a secure address, and got none. If the ` +
      `sign-in needs it, ${SET_SECURE_ADDRESS}.`

const pageErrorNote = (thrown: string | null): string =>
  thrown === null ? '' : ` The page itself threw an error: "${thrown}".`

function stopOf(stopped: StoppedBy, hidden: readonly string[]): SignInStop {
  switch (stopped.kind) {
    case 'rate_limited':
      return { kind: 'rate_limited', limit: stopped }
    case 'stopped':
      return stopped.stop
    case 'threw':
      return thrownStop(stopped.error, hidden)
    default:
      return assertNever(stopped)
  }
}

/** What a step threw, as a stop. */
function thrownStop(error: unknown, hidden: readonly string[]): SignInStop {
  if (error instanceof CoveredFormError) return { kind: 'covered', message: error.message }
  if (error instanceof FormNotSentError) return { kind: error.why, message: error.message }
  if (error instanceof PersonaAuthError)
    return { kind: 'told', ended: 'on_the_way', code: error.code, message: error.message }
  // The browser's own error may quote the page.
  const reason = error instanceof Error ? error.message : String(error)
  return { kind: 'browser_error', message: hideValues(reason, hidden, []) }
}

/** Whether the steps of the sign-in were done and only its session was missing: then the app may have taken the account. */
function endedWithoutSession(stop: SignInStop): boolean {
  switch (stop.kind) {
    case 'told':
      return stop.ended === 'without_session'
    case 'failed_return':
    case 'headers_unproven':
      return true
    case 'mail_not_requested':
    case 'change_unanswered':
    case 'covered':
    case 'button_off':
    case 'form_not_sent':
    case 'rate_limited':
    case 'browser_error':
      return false
    default:
      return assertNever(stop)
  }
}

/** What stands beside the cause in its message. */
interface Beside {
  readonly loginUrl: string
  readonly inLab: boolean
  readonly cover: ClickCover | null
  readonly windows: readonly FailedWindow[]
  readonly unansweredPage: string | null
}

/**
 * What a sign-in that found no control on its page says first when Kovo refused requests of that page: the page may have been
 * waiting for them. Empty when the page showed a sign-in input, could not be read, or lost nothing it may need.
 */
function refusedBeforeControl({ step, inputs, blockedRequests }: SignInFacts): string {
  if (!findsControl(step)) return ''
  if (inputs === null || Object.values(inputs).some(Boolean)) return ''
  const refused = blockedRequests.filter(mayHideControls).length
  if (refused === 0) return ''
  const requests = refused === 1 ? '1 request' : `${refused} requests`
  return `Kovo's sign-in browser refused ${requests} the page sent before it showed a sign-in control. `
}

/**
 * The words `own` between what may explain them (first) and what else the sign-in saw (last). `refusal`: what is said of a
 * request that Kovo refused and that stopped the sign-in, or null.
 */
function saidInFull(
  facts: SignInFacts,
  beside: Beside,
  own: string,
  refusal: string | null,
): string {
  const scripts = blockedScriptsNote(facts.blockedRequests, beside.inLab)
  // An app that had what Kovo typed got past its scripts: they are said last then, as they may still be why it refused.
  const appHadIt = facts.errorResponses.length > 0 || facts.secret.kind === 'secret_answered'
  const scriptsFirst = appHadIt || scripts === '' ? '' : `${scripts} `
  const first = refusal === null ? scriptsFirst + refusedBeforeControl(facts) : `${refusal} `
  // An address the reason already names is said there.
  const windows = beside.windows.filter(({ address }) => !first.includes(address))
  const last = appHadIt ? scripts : failedWindowsNote(windows)
  return `${first}${own}${last === '' ? '' : ` ${last}`}`
}

/** The server's message for `cause`, and the code its caller branches on. */
export function describeCause(
  cause: SignInCause,
  facts: SignInFacts,
  beside: Beside,
): Pick<PersonaAuthError, 'code' | 'message'> {
  const { stop, step } = facts
  const { loginUrl } = beside
  const code = stop.kind === 'told' ? stop.code : 'AUTH_FAILED'
  const own =
    stop.kind === 'rate_limited'
      ? stop.limit.message
      : stop.kind === 'browser_error'
        ? `The sign-in browser failed at step ${step} on ${loginUrl}: ${stop.message}`
        : stop.message
  const inFull = (said: string) => saidInFull(facts, beside, said, null)
  switch (cause.kind) {
    case 'app_not_running':
      return { code: 'AUTH_FAILED', message: labAppNotRunningMessage(cause.app) }
    case 'page_unanswered':
      return { code: 'AUTH_FAILED', message: beside.unansweredPage ?? inFull(own) }
    // What the sign-in itself says may blame the account or Kovo; only the browser's own error does neither.
    case 'network_changed': {
      const said = networkChangedMessage(loginUrl)
      const message = stop.kind === 'browser_error' ? `${said} ${own}` : said
      return { code: 'AUTH_FAILED', message }
    }
    case 'rate_limited':
      return {
        code: 'RATE_LIMITED',
        message: stop.kind === 'rate_limited' ? own : (facts.limited?.message ?? own),
      }
    case 'origin_not_allowed':
    case 'redirect_not_allowed':
    case 'write_refused':
    case 'refused_by_kovo': {
      if (cause.lost === 'page_control') return { code, message: inFull(own) }
      const led = cause.kind === 'origin_not_allowed' || cause.kind === 'redirect_not_allowed'
      const elsewhere = led && beside.inLab ? otherFolderNote(loginUrl, cause.refused.url) : ''
      const said = blockedRequestMessage(cause.refused, cause.requests) + elsewhere
      // The page stayed on its form, or on the code Kovo had typed, because Kovo stopped the sign-in: what a refused form or
      // a code step may mean is no second cause.
      const stayed = code === 'INVALID_CREDENTIALS' || (code === 'MFA_REQUIRED' && facts.codeTyped)
      if (stayed) return { code: 'AUTH_FAILED', message: said }
      return { code, message: saidInFull(facts, beside, own, said) }
    }
    case 'request_unanswered': {
      const said = unansweredSignInMessage(cause.request)
      // The page stayed on its form because nothing answered it, so no one refused the credentials.
      if (code === 'INVALID_CREDENTIALS') return { code: 'AUTH_FAILED', message: said }
      return { code, message: `${said} ${inFull(own)}` }
    }
    case 'provider_refused_app':
      return { code: 'AUTH_FAILED', message: inFull(providerRefusedMessage(loginUrl, cause)) }
    // Nobody refused the account.
    case 'no_session_after_provider':
      return { code: 'AUTH_FAILED', message: inFull(own) }
    case 'no_way_back_from_provider': {
      const said = noWayBackMessage(cause.address, beside.windows)
      return {
        code: 'AUTH_FAILED',
        message: saidInFull(facts, { ...beside, windows: [] }, said, null),
      }
    }
    case 'app_did_not_finish':
      return { code: 'AUTH_FAILED', message: inFull(appDidNotFinishMessage(loginUrl, cause)) }
    case 'secret_not_judged': {
      const cover = beside.cover === null ? '' : ` ${coverMessage(beside.cover)}`
      const said = unrefusedFormMessage(loginUrl, cause.answer) + cover
      return { code: 'AUTH_FAILED', message: inFull(said) }
    }
    case 'password_asked_again':
      return { code: 'AUTH_FAILED', message: inFull(askedAgainMessage(loginUrl)) }
    case 'sdk_outdated':
      return { code: 'AUTH_FAILED', message: inFull(sdkOutdatedMessage(loginUrl, cause.answer)) }
    case 'error_answer': {
      const { secret } = facts
      if (code !== 'INVALID_CREDENTIALS' || secret.kind === 'secret_answered')
        return { code, message: inFull(own) }
      const said =
        secret.kind === 'nothing_sent'
          ? errorBeforeSecretMessage(loginUrl, cause.answer)
          : unrefusedFormMessage(loginUrl, secret)
      return { code: 'AUTH_FAILED', message: inFull(said) }
    }
    case 'page_unreadable':
    case 'address_refused':
    case 'code_step':
    case 'headers_unproven':
    case 'no_account_at_provider':
    case 'other_way_in':
    case 'credentials_refused':
    case 'no_form':
    case 'no_provider_control':
    case 'no_secret_step':
    case 'mail_not_used':
    case 'mail_not_requested':
    case 'button_off':
    case 'form_not_sent':
    case 'unexplained':
      return { code, message: inFull(own) }
    default:
      return assertNever(cause)
  }
}

/** The app had the secret and refused its form: the account may be one of the lab's sign-in provider. */
const refusedForm = (cause: SignInCause, { stop, secret }: SignInFacts): boolean =>
  (cause.kind === 'credentials_refused' ||
    cause.kind === 'password_asked_again' ||
    cause.kind === 'error_answer') &&
  stop.kind === 'told' &&
  stop.code === 'INVALID_CREDENTIALS' &&
  secret.kind === 'secret_answered'

/** The forms without anything hidden: a name that holds some of it is no name to give. */
function shownForms({ typedInto, others }: FormChoice, hide: (text: string) => string): FormChoice {
  const nameOf = (field: string | null) => (field === null || hide(field) === field ? field : '')
  const shown = ({ emailField, passwordField, button }: SeenForm): SeenForm => ({
    ...{ emailField: nameOf(emailField), passwordField: nameOf(passwordField) },
    button: button === null ? null : hide(button),
  })
  return { typedInto: shown(typedInto), others: others.map(shown) }
}

/** A form as a person finds it in the page. */
function formWords({ emailField, passwordField, button }: SeenForm): string {
  const field = (kind: string, name: string | null): string[] =>
    name === null ? [] : [`${kind} field ${name === '' ? 'without a name' : JSON.stringify(name)}`]
  const fields = [...field('address', emailField), ...field('password', passwordField)]
  const pressed = button === null ? 'no single button' : `the button ${JSON.stringify(button)}`
  return `${fields.join(', ')} and ${pressed}`
}

/** A refused password says little of the account when it may have gone into the wrong form. */
const choiceMessage = ({ typedInto, others }: FormChoice): string =>
  ` The page showed ${others.length + 1} forms that could be the sign-in. Kovo typed the password into this one: ` +
  `${formWords(typedInto)}. Kovo left out: ${others.map(formWords).join('; ')}.`

/** The name of the field a value was typed into, without the record it is in (`user[password]`, `/user/password`). */
const fieldName = ([slot]: ReturnType<typeof requestBodySlots>[number]): string =>
  slot.kind === 'form_field'
    ? slot.name.slice(slot.name.lastIndexOf('[') + 1).replace(']', '')
    : slot.pointer.slice(slot.pointer.lastIndexOf('/') + 1)

/**
 * Whether an answer says by itself that it is about the password or the account: HTTP's own status for refused credentials, a
 * locked account, or an error code with the name of the field one of them was typed into (`form_password_incorrect`). A
 * refused form (`403`, `419`, the form once more) is none of these.
 */
function namesAccount(exchange: CapturedExchange, { typed }: FailedSignIn): boolean {
  const { status = 0, responseBody = '' } = exchange
  if (status === 401 || loginInterstitialOf(status, responseBody) === 'lockout') return true
  const fields = requestBodySlots(exchange)
    .filter(([, value]) => value !== '' && typed.includes(value))
    .map(slot => fieldName(slot).toLowerCase())
  // Whole words of an identifier: a sentence may name the password and still be about something else.
  const words = appWords(responseBody, NOTHING_TYPED)
    .codes.filter(code => !code.includes(' '))
    .flatMap(code => code.toLowerCase().replaceAll('-', '_').split('_'))
  return fields.some(field => words.includes(field))
}

/**
 * Whether the app judged the typed secret and refused it, whatever the change of the network cost. The form of a sign-in that
 * stayed on its page was refused by any answer since the last drop. Before it, the page may have stayed for want of what was
 * dropped, so there only an error status refuses, and only as the last answer to the secret. An answer after a drop that cost
 * the page a request it made before the secret may have refused the form for what that would have brought.
 */
async function refusedSecret(
  { exchanges, beforeNetworkChange, sinceNetworkChange }: SettledExchanges,
  failed: FailedSignIn,
): Promise<boolean> {
  const { account, typedSecrets, responderOf, droppedBeforeSecret } = failed
  const toSecret = async (exchange: CapturedExchange): Promise<boolean> => {
    // A failure of the server itself judges nothing.
    if ((exchange.status ?? 0) >= 500) return false
    const { kind } = await typedSecretAnswer({
      ...{ exchanges: [exchange], sinceTyped: { exchanges: [exchange], whole: true } },
      ...{ account, secrets: typedSecrets, responderOf },
    })
    return kind === 'secret_answered'
  }
  const judges = (exchange: CapturedExchange): boolean =>
    !droppedBeforeSecret || beforeNetworkChange.includes(exchange) || namesAccount(exchange, failed)
  for (const exchange of sinceNetworkChange)
    if (judges(exchange) && (await toSecret(exchange))) return true
  for (const exchange of exchanges.toReversed())
    if (!sinceNetworkChange.includes(exchange) && (await toSecret(exchange)))
      return (exchange.status ?? 0) >= 400 && judges(exchange)
  return false
}

/**
 * The error page of the lab's sign-in provider that a sign-in stands on which has not found its form yet. A service of Kovo's own
 * writes its pages itself and repeats nothing it was asked, so what its page shows is its words; of any other only JSON is read.
 */
async function providerRefusal(
  { page, step, providerSearch: { signIn } }: FailedSignIn,
  exchanges: readonly CapturedExchange[],
  hidden: HiddenValues,
): Promise<ProviderRefusal | null> {
  if (!findsControl(step) || signInProviderOrigin(signIn, page.url()) === null) return null
  const shown = exchanges.findLast(
    ({ resourceType, url }) => resourceType === 'document' && pathOf(url) === pathOf(page.url()),
  )
  if (shown === undefined || (shown.status ?? 0) < 400) return null
  const answer = answerShown(shown, 'identity_provider', hidden)
  if (answer.responder === 'kovo_proxy') return null
  const asked = URL.parse(shown.url)?.searchParams.get('redirect_uri') ?? null
  const returnTo = asked === null ? null : shownAddress(asked, hidden.everywhere)
  const text = await pageText(page)
  const json = appWords(text, hidden)
  const isSaid = json.message !== null || json.codes.length > 0
  if (isSaid || !isLabIdpAddress(signIn.vendorRoutes, shown.url))
    return { answer: { ...answer, ...json }, returnTo }
  // As a message it has the hidden values taken out, and stands on one line.
  return { answer: { ...answer, ...appWords(JSON.stringify({ message: text }), hidden) }, returnTo }
}

/** The failure that `cause` is to the readers of a sign-in; `code`: what the sign-in itself said it was. */
function failureOf(
  code: PersonaAuthErrorCode,
  message: string,
  observation: SignInObservation,
  opening: SignInFacts['opening'],
): FailedOnPage {
  const { cause } = observation
  const said = { message, observation }
  const unanswered = opening.kind === 'unanswered' && notReached(opening.navigation.observed)
  if (cause.kind === 'rate_limited')
    return { kind: 'rate_limited', retryAfterSec: cause.retryAfterSec, ...said }
  if (cause.kind === 'app_not_running' || (cause.kind === 'page_unanswered' && unanswered))
    return { kind: 'unreachable', signInTried: true, ...said }
  if (cause.kind === 'headers_unproven') return { kind: 'headers_unproven', ...said }
  switch (code) {
    case 'INVALID_CREDENTIALS':
      return { kind: 'credentials_refused', ...said }
    case 'MFA_REQUIRED':
      return { kind: 'blocked', by: 'second_factor', ...said }
    case 'CAPTCHA_DETECTED':
      return { kind: 'blocked', by: 'captcha', ...said }
    case 'ORIGIN_REFUSED':
      return { kind: 'origin_refused', ...said }
    case 'AUTH_FAILED':
    case 'UNSUPPORTED_ADAPTER':
    case 'RATE_LIMITED':
      return { kind: 'not_completed', ...said }
    default:
      return assertNever(code)
  }
}

/** What a sign-in that failed on an open page ended with. */
export async function describeSignInFailure(failed: FailedSignIn): Promise<FailedOnPage> {
  const { page, step, policy, observer, blocks, typed, responderOf, providerSearch } = failed
  const { emailField, passwordField, validatedLoginUrl, cover, codeTyped, mailed } = failed
  const { networkChanged, typedInto } = failed
  const typedBesideAddress = (typedInto?.identifier ?? null) !== null
  const choice = typedInto?.choice ?? null
  const opening = blocks.opening()
  // The router stops a host without an address before the proxy sees it: then no answer of any kind opened the page.
  const navigation =
    opening.kind === 'unanswered'
      ? opening.navigation
      : opening.kind === 'failed'
        ? blocks.unresolvedNavigation()
        : null
  const notRunning = labAppNotRunning(navigation, policy)
  const settled = await observer.settleCustody()
  const { exchanges, sinceTyped } = settled
  const secrets = failed.secretsIn(exchanges)
  const { everywhere, asWords } = hiddenValues(secrets, typed)
  const seen = await observeSignInPage(
    ...([page, step] as const),
    {
      identifier: emailField.selector,
      password: passwordField.selector,
      oneTimeCode: OTP_INPUT,
      ssoLink: SSO_HANDOFF_LINK,
      controls: controlSelectors(validatedLoginUrl, providerSearch.signIn),
    },
    everywhere,
  )
  const stop = stopOf(failed.stopped, everywhere)
  const accepted = endedWithoutSession(stop)
    ? await acceptedSecret({
        ...{ exchanges, account: failed.account, secrets: failed.typedSecrets, typed },
        ...{ hidden: secrets, responderOf },
        serviceAt(origin) {
          if (failed.isLabFirebase(origin)) return 'Firebase'
          const { host } = new URL(origin)
          return host === new URL(validatedLoginUrl).host ? null : host
        },
      })
    : null
  // A way back that Kovo refused, or that led nowhere, leaves the browser on an error page of its own.
  const lastWindow = blocks.failedWindows(everywhere).findLast(({ inWindow }) => inWindow)
  const known: SignInFacts = {
    ...{ step, stop, notRunning, opening, codeTyped, mailed },
    ...{ inputs: seen.inputs, showedNone: seen.showedNone, provider: blocks.provider() },
    whereabouts: failed.atProvider
      ? { kind: 'at_provider', address: seen.url ?? lastWindow?.address ?? null }
      : { kind: 'not_at_provider' },
    errorResponses: signInErrorResponses({ exchanges, typed, responderOf, secrets }),
    blockedRequests: blocks.blockedRequests(everywhere),
    networkChanged,
    // A code works once: the lost request may have used it up, so its refusal may follow from the change.
    refusedDespiteChange:
      networkChanged &&
      accepted === null &&
      !codeTyped &&
      stop.kind === 'told' &&
      stop.code === 'INVALID_CREDENTIALS' &&
      (await refusedSecret(settled, failed)),
    limited: signInRateLimit({ exchanges, typed, responderOf, secrets }),
    secret: await typedSecretAnswer({
      ...{ exchanges, sinceTyped, account: failed.account, secrets: failed.typedSecrets },
      responderOf,
    }),
    passwordAskedAlone:
      typedBesideAddress &&
      failed.asksWithoutAddress &&
      (await secretWentWithAccount(exchanges, failed.typedSecrets, failed.account)),
    ...{ accepted, otherWayIn: null, subtleAskedAt: failed.subtleAskedAt },
    pageError:
      failed.pageError === null ? null : shownPageError(failed.pageError, { everywhere, asWords }),
    providerRefusal: await providerRefusal(failed, exchanges, { everywhere, asWords }),
  }
  const beside: Beside = {
    ...{ loginUrl: validatedLoginUrl, inLab: policy.allowLocalLab },
    cover,
    // The sign-in page itself is said elsewhere, but not that a control led back to it in a way Kovo refused.
    windows: blocks
      .failedWindows(everywhere)
      .filter(
        ({ address, why }) =>
          address !== hostPath(validatedLoginUrl) || (why.kind === 'refused' && why.ledNowhere),
      ),
    unansweredPage:
      opening.kind === 'unanswered'
        ? unansweredPageMessage(opening.navigation, policy, responderOf, everywhere)
        : null,
  }
  const first = signInCause(known)
  // It leaves the page, so it runs once everything else of it is known.
  const refused = refusedForm(first, known)
  const facts = refused ? { ...known, otherWayIn: await otherWayIn(providerSearch) } : known
  const cause = signInCause(facts)
  const forms =
    refused && choice !== null
      ? shownForms(choice, text => hideValues(text, everywhere, asWords))
      : null
  const { code, message: described } = describeCause(cause, facts, beside)
  const said =
    described +
    pageErrorNote(pageErrorOf(cause, facts)) +
    subtleNote(described, subtleMissedAt(cause, facts))
  const message = forms === null ? said : said + choiceMessage(forms)
  const { pageLoad, httpStatus } = pageLoadOf(opening)
  const toToken = accepted?.answer ?? null
  const isTold =
    toToken === null ||
    toToken.status < 400 ||
    facts.errorResponses.some(told => isDeepStrictEqual(told, toToken))
  const observation: SignInObservation = {
    ...{ step, url: seen.url, httpStatus: notRunning === null ? httpStatus : null, pageLoad },
    ...{ inputs: seen.inputs },
    errorResponses: isTold ? facts.errorResponses : [...facts.errorResponses, toToken],
    blockedRequests: neededByPage(facts.blockedRequests, seen),
    ...{ providerControl: facts.otherWayIn, notRunning, forms, cause },
  }
  return failureOf(code, message, observation, opening)
}
