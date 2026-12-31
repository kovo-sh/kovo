/**
 * The page of a sign-in that stays open until its scan ends (`layer: boundary`). The app's own page renews the session, as it
 * does for a person, and Kovo reads it there: no new sign-in, and nobody asks which vendor it is. Which token ends later decides.
 *
 * When the token is over and the page has no newer one, Kovo opens the page's own address again, which covers an app where only
 * the server renews. When that brings nothing either, the renewal fails, and the run signs the account in anew
 * (`persona-auth-refresh.ts`). The judge of the page's writes stays in force all the while: the page writes nothing to the app
 * (`form-login-write-guard.ts`).
 */
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { BROWSER_REFRESH_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import { shownAddress, type HiddenValues } from './login-observation.ts'
import { createCustodyExchangeRecorder } from './observed-custody-manifest.ts'
import { PersonaAuthError, PersonaRateLimitedError } from './persona-auth-types.ts'
import type {
  AfterSignIn,
  CredentialAuthRequest,
  PersonaAuthStrategyDeps,
  PersonaSessionRenewer,
  RefreshTrigger,
} from './persona-auth-types.ts'
import { normalizeRefreshAbortError, throwIfRefreshAborted } from './refresh-abort.ts'
import { assertPersonalCredentials } from './session-header-settlement.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { failedOpening } from './sign-in-observation.ts'
import { navigatedPage, type SignInResponse } from './sign-in-page-activity.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'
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
interface Throttled {
  readonly message: string
  readonly untilMs: number | null
}

class SignedInPage {
  readonly #of: FinishedSignIn
  #inUse: InUse
  /** The page had nothing newer than the token in use when the timer asked. */
  #hadNothingNewer = false
  #throttled: Throttled | null = null
  /** Records what the app answers while Kovo opens the page again, and nothing else of an open page. */
  #opening: ReturnType<typeof createCustodyExchangeRecorder> | null = null

  constructor(of: FinishedSignIn, inUse: InUse) {
    this.#of = of
    this.#inUse = inUse
    const { browser, afterSignIn, containment } = of
    browser.context.on?.('response', response => this.#noteThrottled(response))
    browser.page.on?.('response', response => this.#opening?.onResponse(response))
    const close = (): void => {
      containment.release()
      browser.close().catch(reportCustodyFailure('handle_close'))
    }
    for (const signal of [afterSignIn.until, containment.signal])
      signal.addEventListener('abort', close, { once: true })
  }

  /** At the refresh point of the token in use; at its end once the page had nothing newer. */
  nextRenewalAtMs(): number {
    return this.#hadNothingNewer ? this.#inUse.endsAtMs : this.#inUse.renewAtMs
  }

  async renew(trigger: RefreshTrigger | undefined): Promise<void | 'unchanged'> {
    const { afterSignIn, containment, deps, request } = this.#of
    const assertOpen = (): void => {
      containment.signal.throwIfAborted()
      deps.killSwitch.assertAllowed(request.tenantId)
      throwIfRefreshAborted(afterSignIn.until, 'because its page was closed')
    }
    try {
      assertOpen()
      return await this.#renew(trigger, assertOpen)
    } catch (error) {
      if (error instanceof KillSwitchTrippedError) throw error
      containment.signal.throwIfAborted()
      throw normalizeRefreshAbortError(error, afterSignIn.until)
    }
  }

  async #renew(
    trigger: RefreshTrigger | undefined,
    assertOpen: () => void,
  ): Promise<void | 'unchanged'> {
    const already = await this.#newer([])
    assertOpen()
    if (already !== null) return this.#take(already)
    const onlyByTime = trigger?.kind === 'forced_remint' && trigger.reason === 'periodic_cadence'
    if (onlyByTime && Date.now() < this.#inUse.endsAtMs) {
      this.#hadNothingNewer = true
      return 'unchanged'
    }
    if ((this.#throttled?.untilMs ?? 0) > Date.now()) this.#assertNotThrottled()
    this.#throttled = null
    const renewed = await this.#newer(await this.#openAgain())
    assertOpen()
    if (renewed !== null) return this.#take(renewed)
    this.#assertNotThrottled()
    throw this.#failed('its page brought no newer one, also when Kovo opened it again')
  }

  #failed(why: string): PersonaAuthError {
    const { handle } = this.#of.request.persona
    return new PersonaAuthError('AUTH_FAILED', `The session of ${handle} was not renewed: ${why}.`)
  }

  /** What the browser holds now, when that is newer than the session in use. */
  async #newer(
    answers: Parameters<SignedInSession['read']>[0],
  ): Promise<{ readonly reading: SessionReading; readonly inUse: InUse } | null> {
    const reading = await this.#of.session.read(answers)
    if (reading === null) return null
    if (isOfAnother(this.#inUse, reading.tokens))
      throw this.#failed('its page holds a token of another account')
    if (!isNewer(this.#inUse, reading.tokens)) return null
    const inUse = inUseOf(reading.tokens)
    return inUse && inUse.endsAtMs > this.#inUse.endsAtMs ? { reading, inUse } : null
  }

  /** Stored before anybody uses it: from then on no log shows its tokens. */
  #take({ reading: { session }, inUse }: { reading: SessionReading; inUse: InUse }): void {
    const { deps, request, loginUrl } = this.#of
    assertPersonalCredentials(loginUrl, session, request.peerCredentials())
    deps.finishSession(request.persona.sessionPath, session, request.persist)
    this.#inUse = inUse
    this.#hadNothingNewer = false
    this.#throttled = null
  }

  /** Opens the page's own address once more, and waits until it falls silent. Returns what the app answered meanwhile. */
  async #openAgain() {
    const { browser, deps, afterSignIn, isForOnce } = this.#of
    const { page, activity } = browser
    const url = URL.parse(page.url())
    if (url === null || !browser.isApp(url.origin))
      throw this.#failed('its page brought no newer one, and does not stand at the app any more')
    if (isForOnce(url.href))
      throw this.#failed('its page brought no newer one, and its address works only once')
    if (afterSignIn.changedByRun(url))
      throw this.#failed('its page brought no newer one, and the run has changed that page')
    // With its fragment the same address would only be scrolled to.
    url.hash = ''
    const recorder = createCustodyExchangeRecorder()
    this.#opening = recorder
    try {
      activity.begin(null)
      await page
        .goto(url.href, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs })
        .catch((error: unknown) => {
          // Playwright's own words name the whole address.
          const { kind } = failedOpening(error)
          const how = kind === 'timed_out' ? 'did not open in time' : 'could not be opened again'
          throw this.#failed(`its page ${how}`)
        })
      const { quietSettleMs } = BROWSER_REFRESH_BUDGET
      await activity.quiet(afterSignIn.until, deps.timeoutMs, quietSettleMs)
      return (await recorder.settle()).exchanges
    } finally {
      this.#opening = null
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
    this.#throttled = {
      message: describeRateLimit(who, asked, limit, undefined, values),
      untilMs: retryAfterSec === null ? null : now + retryAfterSec * 1_000,
    }
  }

  #assertNotThrottled(): void {
    if (this.#throttled === null) return
    const { message, untilMs } = this.#throttled
    const left = untilMs === null ? null : Math.max(0, Math.ceil((untilMs - Date.now()) / 1_000))
    throw new PersonaRateLimitedError(message, left)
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
    nextRenewalAtMs: () => page.nextRenewalAtMs(),
  })
}
