/**
 * What a failed browser sign-in reports, as it goes to `kovo persona test`: the page it stopped on, the answers and refusals
 * it saw, and the one cause (`sign-in-cause.ts`). Types alone and no import, so the CLI checks its own code against them.
 */

/** Why Kovo's egress proxy got no answer of an app (`OwnAnswerReason`). */
export type NoAnswerReason =
  | 'time_limit'
  | 'connection_refused'
  | 'connection_reset'
  | 'unreadable_answer'
  | 'failed'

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

/** Who answered: one of the persona's own app origins, or a registered lab sign-in identity provider. */
export type SignInResponder = 'app' | 'identity_provider'

/** An error answer of the app or its identity provider, or one Kovo's own proxy made because neither gave any. */
export type SignInErrorResponse = SignInResponderError | SignInUnansweredRequest

export interface SignInResponderError {
  readonly responder: SignInResponder
  readonly method: string
  /** `origin + pathname` of the request; null when it was not an http(s) URL. */
  readonly url: string | null
  readonly status: number
  /** The provider's error identifiers (envelope `code` / `kind` / `error` / `reason`), in body order, distinct. */
  readonly codes: readonly string[]
  /** The provider's human-readable error message; null when the body carries none (or is not JSON). */
  readonly message: string | null
}

/** Kovo's egress proxy got no answer to the request and wrote its own error page: nothing was refused. */
export interface SignInUnansweredRequest {
  readonly responder: 'kovo_proxy'
  /** Whose answer it waited for. */
  readonly askedOf: SignInResponder
  readonly method: string
  /** `origin + pathname` of the request; null when it was not an http(s) URL. */
  readonly url: string | null
  /** The status of the proxy's own page. */
  readonly status: number
  readonly why: NoAnswerReason
}

/**
 * What became of the password or code Kovo typed, as far as the wire shows it. Only `secret_answered` can be a refusal of the
 * account that Kovo knows of, and only after `nothing_sent` is it known that nobody refused it.
 */
export type TypedSecretAnswer =
  /** The app or its identity provider answered a request that carried the secret as Kovo typed it. */
  | { readonly kind: 'secret_answered' }
  /**
   * One of them answered a request sent since then that may have carried it: a page may send only a digest of the password, or
   * prove that it knows it (SRP), and not every body can be read. `request`: null when Kovo could not read which one.
   */
  | {
      readonly kind: 'unseen'
      readonly request: {
        readonly responder: SignInResponder
        readonly method: string
        readonly url: string | null
        readonly status: number
      } | null
    }
  | { readonly kind: 'nothing_sent' }

/** Who judges the account answered the password or code Kovo typed last with a token of it (`sign-in-accepted.ts`). */
export interface AcceptedSecret {
  /** Its name, `Firebase` for the lab's own service, else its host; null for the origin of the sign-in page. */
  readonly service: string | null
  /**
   * What the app answered to a request of the page with such a token, whatever the status: its last error, that to a write (which
   * hands the token over) before one to a read, else its last answer.
   * Null when Kovo saw no such request.
   */
  readonly answer: SignInErrorResponse | null
}

/** A request of the page that Kovo held back while the account signed in all the same: the app may lack what it makes. */
export interface HeldBackRequest {
  readonly method: string
  /** `origin + pathname`. */
  readonly url: string
  readonly reason: string
  /** It called a function of the app's server without any argument and before the page held its session: the app lacks nothing by it. */
  readonly makesNothing: boolean
  /**
   * A script of the page sent it to the page's own address, and that page was open all the same. A page reads from its own server
   * that way too, such as who is signed in; Kovo does not know which of the two it was.
   */
  readonly toOwnPage: boolean
}

/** The last page of a sign-in that worked, when it did not open: the account holds its session all the same. */
export interface UnopenedPage {
  /** Host, port and path. */
  readonly address: string
  readonly reason: string
}

export interface SignInBlockedRequest {
  /** Null when what refused it was not told: only the judge of what the page may send always is. */
  readonly method: string | null
  /**
   * Chromium's resource type of the request (`script`, `fetch`, …); null when the page never announced a request the
   * refusal covers (a speculative preconnect, say): then nothing attests the page needed it.
   */
  readonly resourceType: string | null
  /** `origin + pathname` of the refused request; null when it was not an http(s) URL. */
  readonly url: string | null
  readonly code: string
  readonly reason: string
  /**
   * Losing it can stop the sign-in (a script or an API call), not only change how the page looks. Of what an origin limit
   * refused, only the request that handed over the secret: a page calls many outside hosts it signs in well without. Of
   * the lab's own address asked for over https, every script and API call.
   * On a page that then showed no control at all, every such request is needed (`neededByPage`).
   */
  readonly needed: boolean
  readonly refusedBy: SignInRefuser
  /** It asked over https for a lab address that answers only http: the app's own doing, whatever the browser needs. */
  readonly overHttps: boolean
  /** A control the sign-in did not go through led to it, so it cost the sign-in nothing. */
  readonly ledNowhere: boolean
}

/**
 * `origin_limit`: the request went to no origin this account may use, which its owner can change. `write_gate`: the judge of
 * what the page may send refused it (a write, or a request to a host the lab lists), by a rule that a newer Kovo need not
 * change. `redirect_address`: a redirect led to an address
 * this sign-in may not go to, as its `reason` says. `kovo`: anything else of Kovo's own.
 */
export type SignInRefuser = 'kovo' | 'write_gate' | 'redirect_address' | 'origin_limit'

/** Why the sign-in page never opened; `reason` is what an agent branches on. */
export interface LabAppNotRunning {
  readonly reason: 'lab_app_not_running'
  readonly origin: string
  /** `no_answer`: it refused the connection. The CLI of an installed Kovo reads this value. */
  readonly observed: 'host_unresolved' | 'no_answer'
}

/** A request that Kovo itself refused and the sign-in needed: the first of `requests`. */
interface KovoRefused {
  readonly refused: SignInBlockedRequest
  readonly requests: number
  /** `sign_in`: the refusal stopped it. `page_control`: the page then showed no control at all, so it may have waited for it. */
  readonly lost: 'sign_in' | 'page_control'
}

/** Hosts of page scripts Kovo blocked that a lab file can list: without them the page's controls may do nothing. */
export interface MissedScripts {
  readonly scriptHosts: readonly string[]
}

/** `returnTo`: where the app asked to be sent back to; null when its request does not say. */
export interface ProviderRefusal {
  readonly answer: SignInResponderError
  readonly returnTo: string | null
}

export type SignInCause =
  /** The sign-in page never opened, because its lab app is down. */
  | { readonly kind: 'app_not_running'; readonly app: LabAppNotRunning }
  /** An opening of the sign-in page, the first or a later one, gave no page. */
  | { readonly kind: 'page_unanswered'; readonly pageLoad: Exclude<SignInPageLoad, 'finished'> }
  /** The browser dropped a request of the sign-in because the network of the computer changed: trying again helps. */
  | { readonly kind: 'network_changed' }
  /** The browser closed before Kovo could read the page. */
  | { readonly kind: 'page_unreadable' }
  /** Kovo's own policy kept the credentials from an address. */
  | { readonly kind: 'address_refused' }
  | { readonly kind: 'rate_limited'; readonly retryAfterSec: number | null }
  /** The app sent the credentials to an origin the account was not added with. */
  | ({ readonly kind: 'origin_not_allowed' } & KovoRefused)
  | ({ readonly kind: 'redirect_not_allowed' } & KovoRefused)
  /** The judge of what a sign-in page may send refused it. */
  | ({ readonly kind: 'write_refused' } & KovoRefused)
  | ({ readonly kind: 'refused_by_kovo' } & KovoRefused)
  /** The app asked for a one-time code that Kovo does not have, or did not take the one it got. */
  | { readonly kind: 'code_step' }
  /** The sign-in completed, and nothing proved its headers to be a session. */
  | { readonly kind: 'headers_unproven' }
  /** The last request with a typed value got no answer at all. */
  | { readonly kind: 'request_unanswered'; readonly request: SignInUnansweredRequest }
  /** The lab's sign-in provider answered the app's own request with an error page, so it asked nobody for an account. */
  | ({ readonly kind: 'provider_refused_app' } & ProviderRefusal)
  /**
   * The lab's sign-in provider accepted the account, and the app then showed no session. `returned`: the server error the app
   * answered at the address it was sent back to; null when that is not what happened.
   */
  | { readonly kind: 'no_session_after_provider'; readonly returned: SignInResponderError | null }
  /**
   * An identity provider answered what Kovo typed without an error and no longer asks for it, but the browser did not come
   * back to the app. `address`: where it stopped, `null` when the page was at no web address.
   */
  | { readonly kind: 'no_way_back_from_provider'; readonly address: string | null }
  /** Whoever judges the account took the secret, and the app then kept its sign-in form or set no session. */
  | {
      readonly kind: 'app_did_not_finish'
      /** As in {@link AcceptedSecret}. */
      readonly service: string | null
      readonly took: 'password' | 'code'
      readonly answer: SignInResponderError | null
      /** Outside hosts that a script of the page asked and the lab does not have. */
      readonly missingHosts: readonly string[]
    }
  | { readonly kind: 'no_account_at_provider' }
  /** The app refused its password form, and another control of the page leads to the lab's sign-in provider. */
  | { readonly kind: 'other_way_in'; readonly provider: string }
  | { readonly kind: 'sdk_outdated'; readonly answer: SignInResponderError }
  | { readonly kind: 'error_answer'; readonly answer: SignInResponderError }
  /** The form stayed on its page, and nothing shows that the app had the password or code to judge. */
  | {
      readonly kind: 'secret_not_judged'
      readonly answer: Exclude<TypedSecretAnswer, { kind: 'secret_answered' }>
    }
  | { readonly kind: 'credentials_refused' }
  /**
   * The app got the password in one request with the address, and then asks for the password alone: it is wrong, or the app did
   * not look at it there.
   */
  | { readonly kind: 'password_asked_again' }
  | ({ readonly kind: 'no_form' } & MissedScripts)
  | ({ readonly kind: 'no_provider_control' } & MissedScripts)
  /** The app took the address or name and showed neither a password nor a code field. */
  | ({ readonly kind: 'no_secret_step' } & MissedScripts)
  | { readonly kind: 'mail_not_used' }
  /** No form that asks for a mail was sent, so the app's mail has nothing to say. */
  | ({ readonly kind: 'mail_not_requested' } & MissedScripts)
  /** The form's one button stayed switched off, so nothing was sent: a script it waits for may be missing. */
  | ({ readonly kind: 'button_off' } & MissedScripts)
  /** Kovo pressed the form's button and the page did nothing: no one had the account to judge. */
  | ({ readonly kind: 'form_not_sent' } & MissedScripts)
  /** None of the above: the message says all there is. */
  | { readonly kind: 'unexplained' }

/** The sign-in inputs the page rendered (present in the DOM; a one-time-code input only while visible) when the step failed. */
export interface SignInInputs {
  readonly identifier: boolean
  readonly password: boolean
  readonly oneTimeCode: boolean
  readonly ssoLink: boolean
}

/**
 * A form of the sign-in page, by what its markup calls it. A field is null when the form shows none of that kind, and '' when it
 * has no name that Kovo can say.
 */
export interface SeenForm {
  readonly emailField: string | null
  readonly passwordField: string | null
  /** What its one button says; null when it has none, or several. */
  readonly button: string | null
}

/** A page that showed several forms which could be the sign-in, and the one Kovo typed the password into. */
export interface FormChoice {
  readonly typedInto: SeenForm
  /** Never empty. */
  readonly others: readonly SeenForm[]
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
   * HTTP error answers to requests that carried a typed sign-in value, in wire order (empty when there were none), and the
   * app's to a request with a token that a sign-in service gave for one. One that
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
  /** After a refused password: the forms of a page that showed more than one which could be the sign-in; else null. */
  readonly forms: FormChoice | null
  /** Why the sign-in failed: the server's message and the CLI's advice both follow from it alone. */
  readonly cause: SignInCause
}
