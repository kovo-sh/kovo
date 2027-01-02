/**
 * Why a browser sign-in failed: one kind for each cause, chosen here and nowhere else from what the sign-in saw. The server's
 * message (`sign-in-failure.ts`) and the advice of `kovo persona test` (`packages/cli/src/persona-sign-in-observed.mjs`) are
 * both written for the kind; neither decides again, and a kind that one of them has no words for does not compile.
 *
 * Diagnosis only: nothing here decides whether a request may leave or whether a sign-in counts.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { PersonaAuthErrorCode } from './persona-auth-types.ts'
import type { ProviderAnswer } from './sign-in-blocked-requests.ts'
import {
  findsControl,
  mayHideControls,
  pageLoadOf,
  type PageOpening,
} from './sign-in-observation.ts'
import type {
  AcceptedSecret,
  LabAppNotRunning,
  MissedScripts,
  ProviderRefusal,
  SignInBlockedRequest,
  SignInCause,
  SignInErrorResponse,
  SignInInputs,
  SignInResponderError,
  SignInStep,
  TypedSecretAnswer,
} from './sign-in-seen.ts'
import type { SignInRateLimit } from './sign-in-rate-limit.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** How the sign-in stopped, as whoever stopped it says. */
export type SignInStop =
  /**
   * `without_session`: the account had given its proof, and the app then asked again or left no session. `on_the_way`: the
   * sign-in stopped before that.
   */
  | {
      readonly kind: 'told'
      readonly ended: 'without_session' | 'on_the_way'
      readonly code: PersonaAuthErrorCode
      readonly message: string
    }
  | { readonly kind: 'headers_unproven'; readonly message: string }
  | { readonly kind: 'mail_not_requested'; readonly message: string }
  /** The page had signed in, and a change it made in the lab's Firestore got no answer. */
  | { readonly kind: 'change_unanswered'; readonly message: string }
  /** A window over the form kept Kovo from typing or pressing: its message names it. */
  | { readonly kind: 'covered'; readonly message: string }
  /** The form's button stayed switched off: its message names it. */
  | { readonly kind: 'button_off'; readonly message: string }
  /** The page sent nothing when Kovo pressed, and stood there as before: its message says so. */
  | { readonly kind: 'form_not_sent'; readonly message: string }
  /**
   * The provider signed the account in, and the app failed at the address it was sent back to. `answer`: null when the app gave
   * none at all; then the message says why.
   */
  | {
      readonly kind: 'failed_return'
      readonly message: string
      readonly answer: SignInResponderError | null
    }
  | {
      readonly kind: 'rate_limited'
      readonly limit: Pick<SignInRateLimit, 'message' | 'retryAfterSec'>
    }
  | { readonly kind: 'browser_error'; readonly message: string }

/** A stop that a step of the sign-in returns by name: no throttled answer, and nothing that was thrown. */
export type NamedStop = Exclude<SignInStop, { kind: 'rate_limited' | 'browser_error' }>
/** The named stop of one kind. */
export type StopOf<Kind extends NamedStop['kind']> = Extract<NamedStop, { kind: Kind }>

/** Whether the page still stands at an identity provider that took what Kovo typed, and where. */
export type SignInWhereabouts =
  | { readonly kind: 'not_at_provider' }
  | { readonly kind: 'at_provider'; readonly address: string | null }

/** What a failed sign-in saw, from its record and its page. */
export interface SignInFacts {
  readonly step: SignInStep
  readonly stop: SignInStop
  readonly notRunning: LabAppNotRunning | null
  /** The last opening of the sign-in page. */
  readonly opening: PageOpening
  readonly inputs: SignInInputs | null
  readonly showedNone: boolean
  readonly errorResponses: readonly SignInErrorResponse[]
  readonly blockedRequests: readonly SignInBlockedRequest[]
  /** The browser dropped a request of the sign-in because the network of the computer changed. */
  readonly networkChanged: boolean
  /**
   * The app judged the password and refused it all the same, before the change or after it. When the change had by then cost the
   * page a request made before the password was sent, only an answer that names the password or the account says so.
   */
  readonly refusedDespiteChange: boolean
  readonly limited: SignInRateLimit | null
  readonly secret: TypedSecretAnswer
  /** Null also when the sign-in stopped before the app could have shown a session. */
  readonly accepted: AcceptedSecret | null
  /** The app got the password in a request with the address, and the page then asks for the password alone. */
  readonly passwordAskedAlone: boolean
  readonly codeTyped: boolean
  /** The account's mail came. */
  readonly mailed: boolean
  readonly provider: ProviderAnswer
  readonly whereabouts: SignInWhereabouts
  /** The origin of the lab's sign-in provider that another control leads to; null also when nobody looked. */
  readonly otherWayIn: string | null
  /** The lab origin whose page asked for `crypto.subtle`, which its address does not give; else null. */
  readonly subtleAskedAt: string | null
  /** The first error that the page threw and nobody caught, as Kovo may show it; else null. */
  readonly pageError: string | null
  /** The page stands at the lab's sign-in provider, which refused the app's request before anybody was asked for an account. */
  readonly providerRefusal: ProviderRefusal | null
}

const listable = ({ resourceType, refusedBy, url }: SignInBlockedRequest): string[] => {
  const at = resourceType === 'script' && refusedBy === 'origin_limit' ? URL.parse(url ?? '') : null
  return at?.protocol === 'https:' ? [at.host] : []
}

const missedScripts = (blocked: readonly SignInBlockedRequest[]): MissedScripts => ({
  scriptHosts: [...new Set(blocked.flatMap(listable))],
})

/** The outside hosts a script of the page asked for data, which the lab does not have. */
const missingHosts = (blocked: readonly SignInBlockedRequest[]): string[] => [
  ...new Set(
    blocked.flatMap(({ resourceType, refusedBy, url }) => {
      const asked = resourceType === 'fetch' || resourceType === 'xhr'
      const at = asked && refusedBy === 'origin_limit' ? URL.parse(url ?? '') : null
      return at === null ? [] : [at.host]
    }),
  ),
]

/** The app got the token of an accepted secret by a write, the one hand-off, and answered an error. */
const refusedHandOff = ({ accepted }: SignInFacts): boolean => {
  const answer = accepted?.answer ?? null
  return (
    answer?.responder === 'app' && answer.status >= 400 && !isReplaySafeReadMethod(answer.method)
  )
}

/** What Kovo refused of a sign-in that got no error answer: such an answer shows that it got further than that. */
function refusedByKovo(facts: SignInFacts): SignInCause | null {
  const { blockedRequests, errorResponses, showedNone, accepted } = facts
  const failedLater = refusedHandOff(facts) || facts.stop.kind === 'failed_return'
  if (errorResponses.length > 0 || failedLater) return null
  const stopping = blockedRequests.filter(({ needed }) => needed)
  // A page that is empty after an accepted secret is no sign-in page that lacks its controls.
  const hiding = showedNone && accepted === null ? blockedRequests.filter(mayHideControls) : []
  const [lost, some] =
    stopping.length > 0 ? (['sign_in', stopping] as const) : (['page_control', hiding] as const)
  const [refused] = some
  if (refused === undefined) return null
  const seen = { refused, requests: some.length, lost }
  switch (refused.refusedBy) {
    case 'origin_limit':
      return { kind: 'origin_not_allowed', ...seen }
    case 'redirect_address':
      return { kind: 'redirect_not_allowed', ...seen }
    case 'write_gate':
      return { kind: 'write_refused', ...seen }
    case 'kovo':
      return { kind: 'refused_by_kovo', ...seen }
    default:
      return assertNever(refused.refusedBy)
  }
}

/** The page asks for something Kovo types, or could not be read: then nothing says that the provider was content. */
const stillAsks = ({ inputs }: SignInFacts): boolean =>
  inputs === null || inputs.identifier || inputs.password || inputs.oneTimeCode

/** A sign-in that nothing else explains: what its step was still waiting for. */
function missingAtStep({ step, blockedRequests, provider, mailed }: SignInFacts): SignInCause {
  const scripts = missedScripts(blockedRequests)
  switch (step) {
    case 'open_sign_in':
      return { kind: 'no_form', ...scripts }
    case 'provider_control':
      return { kind: 'no_provider_control', ...scripts }
    case 'identifier':
      // On the provider's own page nobody waits for a password field.
      return provider === 'asked' ? { kind: 'unexplained' } : { kind: 'no_secret_step', ...scripts }
    case 'mail':
      return { kind: 'mail_not_used' }
    case 'one_time_code':
      return mailed ? { kind: 'mail_not_used' } : { kind: 'code_step' }
    case 'password':
    case 'completion':
      return { kind: 'unexplained' }
    default:
      return assertNever(step)
  }
}

/**
 * The one cause of a failed sign-in, by this order. What comes first makes everything after it a consequence, or leaves it
 * unknown:
 *
 *  1. No page: the lab app is down, or it took the connection and gave no answer.
 *  2. A stop that is its own verdict: rate limiting, Kovo's policy on where credentials may go, and a change in Firestore without
 *     an answer, which only a page that had signed in makes.
 *  3. A change of the computer's network that cost the sign-in a request: a refusal by a rule for what the page may send, an
 *     error answer or a form that stayed may only follow from it. Not where the way on is shut whatever the network does: an
 *     address the account may not use, a code step Kovo has no code for, a rate limit, a password refused before the change
 *     or despite it.
 *  4. A request Kovo itself refused, unless the app answered an error, to the one hand-off of a token too: that never reads as
 *     a refusal of the credentials.
 *     Then a provider that refused the app's own request: nobody was asked for the account.
 *  5. A code step Kovo has no code for, whatever the app answered on the way there.
 *  6. A rate limit that any request ran into. At a code step only one that turned away the code Kovo typed: after any other
 *     one the code itself was refused.
 *  7. A completed sign-in whose headers proved nothing, unless the app answered an error to the token they held.
 *     An app that failed where the provider sent the browser back to: the provider had said yes by then.
 *  8. A mail the app was never asked for: an answer to the form Kovo sent instead says nothing of the account. A form that
 *     Kovo could not act on, because a window lay over it or, unless the provider calls the page's library too old, because
 *     its button stayed off or a press on it did nothing.
 *  9. What became of the typed values and the provider: no answer, a library the provider calls too old, accepted (with or
 *     without a way back to the app), refused, an error answer. The last answer counts. A token in the answer to what Kovo
 *     typed last is a yes to that, whatever the form on the page says: what is missing is the app's part.
 * 10. A page load that failed, or a page that cannot be read.
 * 11. A form that stayed: whether the app had the secret to judge says if that is a refusal. One that asked for the address
 *     and the password, and then for the password alone, may as well not have looked at the password.
 * 12. What the step was still waiting for.
 */
export function signInCause(facts: SignInFacts): SignInCause {
  const { step, stop, opening, secret, provider, limited } = facts
  const code = stop.kind === 'told' ? stop.code : null

  if (facts.notRunning !== null) return { kind: 'app_not_running', app: facts.notRunning }
  const { pageLoad } = pageLoadOf(opening)
  if (opening.kind === 'unanswered' && pageLoad !== 'finished')
    return { kind: 'page_unanswered', pageLoad }

  if (stop.kind === 'rate_limited')
    return { kind: 'rate_limited', retryAfterSec: stop.limit.retryAfterSec }
  if (code === 'ORIGIN_REFUSED') return { kind: 'address_refused' }
  if (stop.kind === 'change_unanswered') return { kind: 'unexplained' }

  const refused = refusedByKovo(facts)
  const lacksCode = code === 'MFA_REQUIRED' && !facts.codeTyped
  const byAddress =
    refused?.kind === 'origin_not_allowed' || refused?.kind === 'redirect_not_allowed'
  if (
    facts.networkChanged &&
    !facts.refusedDespiteChange &&
    !byAddress &&
    !lacksCode &&
    limited === null
  )
    return { kind: 'network_changed' }
  if (refused !== null) return refused
  if (facts.providerRefusal !== null)
    return { kind: 'provider_refused_app', ...facts.providerRefusal }

  if (lacksCode) return { kind: 'code_step' }
  if (limited !== null && (code !== 'MFA_REQUIRED' || limited.stoppedSignIn))
    return { kind: 'rate_limited', retryAfterSec: limited.retryAfterSec }
  const token = facts.accepted?.answer ?? null
  if (stop.kind === 'headers_unproven' && (token === null || token.status < 400))
    return { kind: 'headers_unproven' }

  if (stop.kind === 'failed_return')
    return { kind: 'no_session_after_provider', returned: stop.answer }
  const answer = facts.errorResponses.at(-1)
  if (answer?.responder === 'kovo_proxy') return { kind: 'request_unanswered', request: answer }
  if (token?.responder === 'kovo_proxy') return { kind: 'request_unanswered', request: token }
  if (stop.kind === 'mail_not_requested')
    return { kind: 'mail_not_requested', ...missedScripts(facts.blockedRequests) }
  // The step waited for nothing: Kovo never got to act on it.
  if (stop.kind === 'covered') return { kind: 'unexplained' }
  // Before any advice on the account: a provider refuses the library of an app that is older than it allows, whoever signs in.
  if (answer?.codes.includes('clerk_js_outdated')) return { kind: 'sdk_outdated', answer }
  if (stop.kind === 'button_off' || stop.kind === 'form_not_sent')
    return { kind: stop.kind, ...missedScripts(facts.blockedRequests) }
  if (provider === 'accepted' && step === 'completion' && code !== null)
    return { kind: 'no_session_after_provider', returned: null }
  if (facts.whereabouts.kind === 'at_provider' && step === 'completion' && !stillAsks(facts))
    return { kind: 'no_way_back_from_provider', address: facts.whereabouts.address }
  if (facts.accepted !== null)
    return {
      ...{ kind: 'app_did_not_finish', service: facts.accepted.service, answer: token },
      // A code is typed after the password, and only the answer to what was typed last can be the yes.
      took: facts.codeTyped ? 'code' : 'password',
      missingHosts: missingHosts(facts.blockedRequests),
    }
  if (provider === 'asked' && code === 'INVALID_CREDENTIALS')
    return { kind: 'no_account_at_provider' }
  if (facts.otherWayIn !== null) return { kind: 'other_way_in', provider: facts.otherWayIn }
  if (answer !== undefined) return { kind: 'error_answer', answer }

  if (pageLoad === 'timed_out') return { kind: 'page_unanswered', pageLoad }
  if (findsControl(step) && facts.inputs === null) return { kind: 'page_unreadable' }
  if (pageLoad === 'failed') return { kind: 'page_unanswered', pageLoad }

  if (code === 'INVALID_CREDENTIALS') {
    if (secret.kind !== 'secret_answered') return { kind: 'secret_not_judged', answer: secret }
    return { kind: facts.passwordAskedAlone ? 'password_asked_again' : 'credentials_refused' }
  }
  return missingAtStep(facts)
}

/**
 * Whether the page itself did not go on and nothing that was seen of it says why: no error answer, no refusal, no window over the
 * form.
 */
function stoodStill(cause: SignInCause, { errorResponses, opening, stop }: SignInFacts): boolean {
  if (errorResponses.length > 0 || (pageLoadOf(opening).httpStatus ?? 0) >= 400) return false
  switch (cause.kind) {
    case 'no_form':
    case 'no_provider_control':
    case 'no_secret_step':
    case 'mail_not_requested':
    case 'button_off':
    case 'form_not_sent':
      return true
    case 'secret_not_judged':
      return cause.answer.kind === 'nothing_sent'
    case 'app_did_not_finish':
      return cause.answer === null
    // The browser's own error and a window over the form are reasons of their own.
    case 'unexplained':
      return stop.kind === 'told'
    case 'app_not_running':
    case 'page_unanswered':
    case 'network_changed':
    case 'page_unreadable':
    case 'address_refused':
    case 'rate_limited':
    case 'origin_not_allowed':
    case 'redirect_not_allowed':
    case 'write_refused':
    case 'refused_by_kovo':
    case 'code_step':
    case 'headers_unproven':
    case 'request_unanswered':
    case 'provider_refused_app':
    case 'no_session_after_provider':
    case 'no_way_back_from_provider':
    case 'no_account_at_provider':
    case 'other_way_in':
    case 'sdk_outdated':
    case 'error_answer':
    case 'credentials_refused':
    case 'password_asked_again':
    case 'mail_not_used':
      return false
    default:
      return assertNever(cause)
  }
}

/** The page's own error, when it may be why the sign-in for `cause` got nowhere; else null. A page may throw and go on. */
export const pageErrorOf = (cause: SignInCause, facts: SignInFacts): string | null =>
  stoodStill(cause, facts) ? facts.pageError : null

/**
 * The lab origin whose page asked for `crypto.subtle` in vain, when that may be why the sign-in for `cause` got nowhere; else
 * null. A page may also ask and do without, so it counts only where the page stood still and lacks no script or data either.
 */
export function subtleMissedAt(cause: SignInCause, facts: SignInFacts): string | null {
  const lacked = [
    ...('scriptHosts' in cause ? cause.scriptHosts : []),
    ...('missingHosts' in cause ? cause.missingHosts : []),
  ]
  return lacked.length === 0 && stoodStill(cause, facts) ? facts.subtleAskedAt : null
}
