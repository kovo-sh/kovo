/**
 * The page of a sign-in that stays open until its scan ends (`layer: boundary`). The app's own page renews the session, as it
 * does for a person, and Kovo reads it there: no new sign-in, and nobody asks which vendor it is. Which token ends later decides.
 *
 * When the token is over and the page has no newer one, Kovo opens the page's own address again, which covers an app where only
 * the server renews. When that brings nothing either, the renewal fails, and the run signs the account in anew
 * (`persona-auth-refresh.ts`), unless the app or the provider could not be reached: a new sign-in needs them too, so the page is
 * tried again. The judge of the page's writes stays in force all the while: the page writes nothing to the app
 * (`form-login-write-guard.ts`).
 */
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { BROWSER_REFRESH_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import { shownAddress, type HiddenValues } from './login-observation.ts'
import { err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AfterSignIn,
  CredentialAuthRequest,
  PersonaAuthStrategyDeps,
  PersonaSessionRenewer,
  RefreshTrigger,
  Renewal,
} from './persona-auth-types.ts'
import { normalizeRefreshAbortError, throwIfRefreshAborted } from './refresh-abort.ts'
import { checkPersonalCredentials } from './session-header-settlement.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import type { FailedRenewal, Throttled } from './sign-in-failure.ts'
import { notReached, unansweredNavigation } from './sign-in-lab-reachability.ts'
import { failedOpening } from './sign-in-observation.ts'
import {
  navigatedPage,
  type RoutedSignInRequest,
  type SignInResponse,
} from './sign-in-page-activity.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'
import { watchPageNews } from './signed-in-page-news.ts'
import {
  endOf,
  type PlacedToken,
  type SessionReading,
  type SignedInSession,
} from './signed-in-session.ts'

export interface FinishedSignIn {
  readonly deps: Pick<PersonaAuthStrategyDeps, 'killSwitch' | 'timeoutMs' | 'finishSession'>
  readonly request: Pick<
    CredentialAuthRequest,
    'persona' | 'tenantId' | 'persist' | 'peerCredentials'
  >
  readonly afterSignIn: Extract<AfterSignIn, { kind: 'keep_open' }>
  readonly browser: SignInBrowser
  readonly session: SignedInSession
  readonly loginUrl: string
  /** Aborts when the kill switch trips, until it is released. */
  readonly containment: { readonly signal: AbortSignal; readonly release: () => void }
  readonly isProvider: (origin: string) => boolean
  /** The origins that answered the page during the sign-in. */
  readonly answered: readonly string[]
  /** Its address holds what works once: a mailed link. */
  readonly isForOnce: (url: string) => boolean
  readonly hidden: () => HiddenValues
}

/** The tokens of the session in use, when to renew them and when the first of them ends. */
interface InUse {
  readonly tokens: readonly PlacedToken[]
  readonly renewAtMs: number
  readonly endsAtMs: number
}

function inUseOf(tokens: readonly PlacedToken[]): InUse | null {
  const ends = endOf(
    tokens.map(({ value }) => value),
    Date.now(),
    'log',
  )
  return ends && { tokens, renewAtMs: ends.refreshAtMs, endsAtMs: ends.expiresAtMs }
}

/**
 * Whether `next` holds the successor of what ends first in the session in use: at a place of that token stands one that ends
 * later, and the token itself stands nowhere any more.
 */
function isNewer({ tokens, endsAtMs }: InUse, next: readonly PlacedToken[]): boolean {
  const ending = tokens.filter(token => token.endsAtMs === endsAtMs)
  const now = next.filter(({ place }) => ending.some(token => token.place === place))
  return (
    now.some(token => token.endsAtMs !== null && token.endsAtMs > endsAtMs) &&
    !next.some(({ value }) => ending.some(token => token.value === value))
  )
}

/** Whether a token of `next` is another account's: the claims that name the account differ from those of the session in use. */
function isOfAnother({ tokens }: InUse, next: readonly PlacedToken[]): boolean {
  return next.some(({ place, value, endsAtMs, issuer, subject }) => {
    if (endsAtMs === null || tokens.some(token => token.value === value)) return false
    const before = tokens.find(token => token.place === place && token.endsAtMs !== null)
    if (before !== undefined) return before.issuer !== issuer || before.subject !== subject
    const known = tokens.filter(token => token.issuer === issuer && token.subject !== undefined)
    return (
      issuer !== undefined &&
      subject !== undefined &&
      known.length > 0 &&
      !known.some(token => token.subject === subject)
    )
  })
}

/** The provider, or the page Kovo opened again, asked Kovo to slow down. `untilMs`: null when it named no wait. */
interface AskedToWait {
  readonly message: string
  readonly untilMs: number | null
}

type Unreachable = Extract<FailedRenewal, { kind: 'unreachable' }>

/** One time that Kovo opens the page again. */
interface Opening {
  readonly answered: Set<string>
  /** Who gave no answer to the page's navigation, or to a request to the provider. */
  readonly unanswered: Map<string, 'app' | 'provider'>
}

/** The token in use, and what is known in every phase until the page brings a newer one: it outlives a renewal that fails. */
interface Renewable {
  readonly inUse: InUse
  /** What the timer waits for: the end, once the page had nothing newer when the timer asked. */
  readonly due: 'refresh_point' | 'end'
  readonly throttled: AskedToWait | null
  /** Where the page stood before an opening that reached nobody: it then stands at an error page of the browser. */
  readonly stoodAt: string | null
}

type Phase =
  | { readonly kind: 'waits'; readonly token: Renewable }
  /** `news`: the page received something new since this look began. The look after an opening is the last one, and never asks. */
  | { readonly kind: 'looks'; readonly token: Renewable; readonly news: boolean }
  | { readonly kind: 'opens'; readonly token: Renewable; readonly opening: Opening }

const waitsWith = (inUse: InUse): Phase => ({
  kind: 'waits',
  token: { inUse, due: 'refresh_point', throttled: null, stoodAt: null },
})

class SignedInPage {
  readonly #of: FinishedSignIn
  /** The pool runs one renewal at a time, so only events of the page come in between its steps. */
  #phase: Phase
  #lookNow: () => void = () => undefined
  /** Every origin that ever answered the page: one that never did is not missed when it gives no answer. */
  readonly #answered: Set<string>

  constructor(of: FinishedSignIn, inUse: InUse) {
    this.#of = of
    this.#phase = waitsWith(inUse)
    this.#answered = new Set(of.answered)
    const { browser, afterSignIn, containment, isProvider, session } = of
    browser.context.on?.('response', response => {
      session.onResponse(response)
      this.#noteThrottled(response)
      this.#noteAnswer(response)
    })
    browser.context.on?.('requestfailed', request => {
      // The page itself gave such a request up.
      if (request.failure?.()?.errorText !== 'net::ERR_ABORTED') this.#noteUnanswered(request)
    })
    watchPageNews({
      ...{ browser, isProvider },
      endsLater: tokens => (endOf(tokens, Date.now())?.expiresAtMs ?? 0) > this.#inUse.endsAtMs,
      tell: () => this.#noteNews(),
    })
    const close = (): void => {
      containment.release()
      browser.close().catch(reportCustodyFailure('handle_close'))
    }
    for (const signal of [afterSignIn.until, containment.signal])
      signal.addEventListener('abort', close, { once: true })
  }

  get #inUse(): InUse {
    return this.#phase.token.inUse
  }

  get #opening(): Opening | null {
    return this.#phase.kind === 'opens' ? this.#phase.opening : null
  }

  #note(learned: Partial<Omit<Renewable, 'inUse'>>): void {
    this.#phase = { ...this.#phase, token: { ...this.#phase.token, ...learned } }
  }

  /** At the refresh point of the token in use; at its end, or when the page receives something new, once it had nothing newer. */
  nextRenewalAtMs(lookNow: () => void): number {
    this.#lookNow = lookNow
    const { due, inUse } = this.#phase.token
    return due === 'end' ? inUse.endsAtMs : inUse.renewAtMs
  }

  #noteNews(): void {
    if (this.#phase.kind === 'looks') this.#phase = { ...this.#phase, news: true }
    if (this.#of.afterSignIn.until.aborted) return
    // From the token's end on, a renewal does more than look.
    const { due, inUse } = this.#phase.token
    if (due === 'end' && Date.now() < inUse.endsAtMs) this.#lookNow()
  }

  async renew(trigger: RefreshTrigger | undefined): Promise<Result<Renewal, FailedRenewal>> {
    const { afterSignIn, containment, deps, request } = this.#of
    const assertOpen = (): void => {
      containment.signal.throwIfAborted()
      deps.killSwitch.assertAllowed(request.tenantId)
      throwIfRefreshAborted(afterSignIn.until, 'because its page was closed')
    }
    try {
      assertOpen()
      const renewed = await this.#renew(trigger, assertOpen)
      // What a page that was closed meanwhile reports is no failure of the session.
      if (isErr(renewed)) assertOpen()
      return renewed
    } catch (error) {
      if (error instanceof KillSwitchTrippedError) throw error
      containment.signal.throwIfAborted()
      throw normalizeRefreshAbortError(error, afterSignIn.until)
    } finally {
      this.#phase = { kind: 'waits', token: this.#phase.token }
    }
  }

  async #renew(
    trigger: RefreshTrigger | undefined,
    assertOpen: () => void,
  ): Promise<Result<Renewal, FailedRenewal>> {
    const onlyByTime = trigger?.kind === 'forced_remint' && trigger.reason === 'periodic_cadence'
    const onlyLooks = (): boolean => onlyByTime && Date.now() < this.#inUse.endsAtMs
    do {
      this.#phase = { kind: 'looks', token: this.#phase.token, news: false }
      const already = await this.#newer()
      assertOpen()
      if (already !== null) return ok(this.#take(already))
    } while (this.#phase.news && onlyLooks())
    if (onlyLooks()) {
      this.#note({ due: 'end' })
      return ok('unchanged')
    }
    const waits =
      (this.#phase.token.throttled?.untilMs ?? 0) > Date.now() ? this.#throttled() : null
    if (waits !== null) return err(waits)
    this.#note({ throttled: null })
    const unreached = await this.#openAgain()
    if (unreached?.left === 'no_page') return err(unreached.failure)
    const renewed = await this.#newer()
    assertOpen()
    if (renewed !== null) return ok(this.#take(renewed))
    const throttled = this.#throttled()
    if (throttled !== null) return err(throttled)
    if (unreached !== null) return err(unreached.failure)
    throw this.#failed('its page brought no newer one, also when Kovo opened it again')
  }

  #failed(why: string): PersonaAuthError {
    const { handle } = this.#of.request.persona
    return new PersonaAuthError('AUTH_FAILED', `The session of ${handle} was not renewed: ${why}.`)
  }

  /** What the browser holds now, when that is newer than the session in use. */
  async #newer(): Promise<{ readonly reading: SessionReading; readonly inUse: InUse } | null> {
    const reading = await this.#of.session.read()
    if (reading === null) return null
    if (isOfAnother(this.#inUse, reading.tokens))
      throw this.#failed('its page holds a token of another account')
    if (!isNewer(this.#inUse, reading.tokens)) return null
    const inUse = inUseOf(reading.tokens)
    return inUse && inUse.endsAtMs > this.#inUse.endsAtMs ? { reading, inUse } : null
  }

  /** Stored before anybody uses it: from then on no log shows its tokens. */
  #take({ reading: { session }, inUse }: { reading: SessionReading; inUse: InUse }): 'renewed' {
    const { deps, request, loginUrl } = this.#of
    const personal = checkPersonalCredentials(loginUrl, session, request.peerCredentials())
    unwrapOrThrow(personal, ({ message }) => new PersonaAuthError('AUTH_FAILED', message))
    deps.finishSession(request.persona.sessionPath, session, request.persist)
    this.#phase = waitsWith(inUse)
    return 'renewed'
  }

  /**
   * Opens the page's own address once more, and waits until it falls silent. Returns the failure to end with when somebody the
   * session needs could not be reached, and whether that left a page to read.
   */
  async #openAgain(): Promise<{ left: 'page' | 'no_page'; failure: Unreachable } | null> {
    const { browser, deps, afterSignIn, isForOnce } = this.#of
    const { page, activity } = browser
    const url = URL.parse(this.#phase.token.stoodAt ?? page.url())
    if (url === null || !browser.isApp(url.origin))
      throw this.#failed('its page brought no newer one, and does not stand at the app any more')
    if (isForOnce(url.href))
      throw this.#failed('its page brought no newer one, and its address works only once')
    if (afterSignIn.changedByRun(url))
      throw this.#failed('its page brought no newer one, and the run has changed that page')
    // With its fragment the same address would only be scrolled to.
    url.hash = ''
    const opening: Opening = { answered: new Set(), unanswered: new Map() }
    this.#phase = { kind: 'opens', token: this.#phase.token, opening }
    const unreached = (): Unreachable | null => {
      const failure = this.#unreachedBy(opening)
      this.#note({ stoodAt: failure && url.href })
      return failure
    }
    try {
      activity.begin(null)
      const lost = await page
        .goto(url.href, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs })
        .then(
          () => null,
          (error: unknown) => {
            const failure = unreached()
            if (failure !== null) return failure
            // Playwright's own words name the whole address.
            const { kind } = failedOpening(error)
            const how = kind === 'timed_out' ? 'did not open in time' : 'could not be opened again'
            throw this.#failed(`its page ${how}`)
          },
        )
      if (lost !== null) return { left: 'no_page', failure: lost }
      const { quietSettleMs } = BROWSER_REFRESH_BUDGET
      await activity.quiet(afterSignIn.until, deps.timeoutMs, quietSettleMs)
      const failure = unreached()
      return failure && { left: 'page', failure }
    } finally {
      this.#phase = { kind: 'looks', token: this.#phase.token, news: false }
    }
  }

  #noteAnswer(response: SignInResponse): void {
    const request = response.request()
    const none = unansweredNavigation({
      url: () => request.url(),
      headers: () => response.headers(),
    })
    if (none !== null) return notReached(none.observed) ? this.#noteUnanswered(request) : undefined
    const { origin } = URL.parse(request.url()) ?? {}
    if (origin === undefined) return
    this.#answered.add(origin)
    this.#opening?.answered.add(origin)
  }

  #noteUnanswered(request: RoutedSignInRequest): void {
    const { browser, isProvider } = this.#of
    const { origin } = URL.parse(request.url()) ?? {}
    if (origin === undefined) return
    if (isProvider(origin)) this.#opening?.unanswered.set(origin, 'provider')
    else if (navigatedPage(request)?.page === browser.page)
      this.#opening?.unanswered.set(origin, 'app')
  }

  /** The failure of an opening in which somebody who answered the page before gave it no answer at all. */
  #unreachedBy({ answered, unanswered }: Opening): Unreachable | null {
    const [missed] = [...unanswered].filter(
      ([origin]) => this.#answered.has(origin) && !answered.has(origin),
    )
    if (missed === undefined) return null
    const [origin, asked] = missed
    const { handle } = this.#of.request.persona
    const who = asked === 'provider' ? 'the sign-in provider' : 'the app'
    return {
      kind: 'unreachable',
      message:
        `The session of ${handle} was not renewed: ${who} (${new URL(origin).host}) could not be reached. ` +
        `${handle} goes on as soon as it can be reached again.`,
      observation: null,
      signInTried: false,
    }
  }

  #noteThrottled(response: SignInResponse): void {
    const now = Date.now()
    const limit = rateLimitAnswer(response.status(), Object.entries(response.headers()), now)
    const request = response.request()
    const { browser, isProvider, hidden } = this.#of
    const { origin } = URL.parse(request.url()) ?? {}
    if (limit === null || origin === undefined) return
    const provider = isProvider(origin)
    const opened = this.#opening !== null && navigatedPage(request)?.page === browser.page
    if (!provider && !opened) return
    const values = hidden()
    const at = shownAddress(request.url(), values.everywhere) ?? 'a request'
    const asked = `${canonicalMethod(request.method?.() ?? 'GET')} ${at}`
    const who = provider ? "The app's identity provider" : 'The app'
    const { retryAfterSec } = limit
    this.#note({
      throttled: {
        message: describeRateLimit(who, asked, limit, undefined, values),
        untilMs: retryAfterSec === null ? null : now + retryAfterSec * 1_000,
      },
    })
  }

  #throttled(): Throttled | null {
    const { throttled } = this.#phase.token
    if (throttled === null) return null
    const { message, untilMs } = throttled
    const left = untilMs === null ? null : Math.max(0, Math.ceil((untilMs - Date.now()) / 1_000))
    return { kind: 'rate_limited', message, retryAfterSec: left, observation: null }
  }
}

/**
 * Keeps the browser of `signIn` open and returns the renewal of its session; null when it has to close as ever, because nothing
 * in the session ends by itself, or because its headers had to be proven by trying them. An open one closes by itself.
 */
export function keepSignedInPage(
  signIn: FinishedSignIn,
  headerCustody: 'none' | 'proven',
): PersonaSessionRenewer | null {
  const { afterSignIn, containment, browser, session } = signIn
  if (headerCustody === 'proven') return null
  if (afterSignIn.until.aborted || containment.signal.aborted) return null
  const inUse = inUseOf(session.tokens())
  if (inUse === null) return null
  browser.observer.endCustody()
  browser.activity.signInOver()
  const page = new SignedInPage(signIn, inUse)
  return Object.assign((_signal?: AbortSignal, trigger?: RefreshTrigger) => page.renew(trigger), {
    recovery: 'credential_login' as const,
    nextRenewalAtMs: (lookNow: () => void) => page.nextRenewalAtMs(lookNow),
  })
}
