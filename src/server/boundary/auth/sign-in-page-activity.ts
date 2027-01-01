/**
 * What the sign-in browser sends while its driver performs one step (`layer: boundary`): how the driver knows that a step
 * went out, or that nothing more is coming. It admits and refuses nothing (`form-login-write-guard.ts` does).
 */
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { comparableAddress } from './account-address.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { AskedTarget, FirestoreListening } from '../egress/lab-firestore-listening.ts'
import {
  carriesTypedSecret,
  readSignInRequest,
  type TypedAccount,
} from './sign-in-write-surface.ts'

/** The Playwright `Request` surface this follows. */
export interface RoutedSignInRequest {
  url(): string
  method?(): string
  resourceType?(): string
  isNavigationRequest?(): boolean
  headers?(): Record<string, string>
  postDataBuffer?(): Buffer | null
  /** Throws while a navigating popup has no frame yet. */
  frame?(): { parentFrame(): unknown; page?(): unknown }
  redirectedFrom?(): RoutedSignInRequest | null
}

/** The head of an answer. */
export interface SignInResponse {
  request(): RoutedSignInRequest
  status(): number
  headers(): Record<string, string>
  /** With the ones that only the network process of the browser knows, such as `Set-Cookie`. */
  allHeaders?(): Promise<Record<string, string>>
  /** Resolves once the whole answer is there. */
  finished?(): Promise<unknown>
}

/** The page whose main frame `request` navigates; null for a frame's navigation or a popup that has no frame yet. */
export function navigatedPage(request: RoutedSignInRequest): { readonly page: unknown } | null {
  if (request.isNavigationRequest?.() !== true) return null
  try {
    const frame = request.frame?.()
    return frame?.parentFrame() === null ? { page: frame.page?.() } : null
  } catch {
    return null
  }
}

/** Whether `request` navigates a whole window: the page, or a popup, which may have no frame yet. */
export function navigatesWindow(request: RoutedSignInRequest): boolean {
  if (request.isNavigationRequest?.() !== true) return false
  try {
    return request.frame?.().parentFrame() === null
  } catch {
    return true
  }
}

/** An answer that opens no document (RFC 9110 §15.3.5, §15.3.6; RFC 6266): the page stays, and never says `load`. */
function opensNoDocument(response: SignInResponse): boolean {
  const status = response.status()
  if (status === 204 || status === 205) return true
  const disposition = headerCI(response.headers(), 'content-disposition')
  return disposition.split(';')[0]?.trim().toLowerCase() === 'attachment'
}

/** What Playwright and CDP both tell of a request. */
export function requestKey(method: string, url: string): string {
  const at = URL.parse(url)
  if (at !== null) at.hash = ''
  return `${canonicalMethod(method)} ${at?.href ?? url}`
}

const keyOf = (request: RoutedSignInRequest): string =>
  requestKey(request.method?.() ?? '', request.url())

/** The DevTools session of a page, or of one frame of it. */
type PageSession = Pick<PlaywrightCdpSession, 'send'>

/**
 * The page behind `session` had its turn: what it had to do by now is done, and the session has told all that it asked for.
 * Kovo's clock runs on while a busy machine gives the page, the browser or Kovo itself no processor, so time that passed
 * without a word shows nothing until this resolves. A page that goes elsewhere or is closed ends it, but one that never gives up its main thread, or has
 * replaced `setTimeout`, never does: every caller waits for it within its own time limit.
 */
export async function pageTurn(session: PageSession): Promise<void> {
  // Behind every timer of the page that is due.
  const expression = 'new Promise(done => setTimeout(done))'
  await session
    .send('Runtime.evaluate', { expression, awaitPromise: true })
    .catch(reportCustodyFailure('page_settle'))
}

/** What the page may still run, or run with; a picture or a style that comes late starts nothing. */
function mayRun(resourceType: string | undefined): boolean {
  // Chromium's own resource types, which Playwright gives in lower case.
  switch (resourceType?.toLowerCase()) {
    case 'script':
    case 'fetch':
    case 'xhr':
      return true
    default:
      return false
  }
}

/** The timer source of a sign-in's quiet window. */
export type SignInTimers = Pick<HostRuntime, 'schedule'>

/** What a step types: a page may send an account's address in another case, and a code only as it is. */
type TypedInStep =
  | { readonly kind: 'account'; readonly value: string }
  | { readonly kind: 'exact'; readonly value: string }

/** What Playwright told that the page sent since the step started. The step submitted once the page went elsewhere or sent `typed`. */
type Sent =
  | { readonly kind: 'nothing' | 'something' | 'submitted' }
  /** Submitted, and the new document has yet to load: a script yet to run may still send something. `isThere`: it can be read. */
  | {
      readonly kind: 'loading'
      readonly navigation: RoutedSignInRequest
      readonly isThere: boolean
    }

/** One step of the driver, from its `begin` to the next one. */
interface Step {
  readonly typed: TypedInStep | null
  /** Something was on its way to the page when the step started that may make its form work. */
  readonly awaitedAny: boolean
  readonly sent: Sent
  /** Apart from `sent`: the page's own session may tell of a write long before Playwright tells of anything. */
  readonly wrote: boolean
}
const NEW_STEP: Step = { typed: null, awaitedAny: false, sent: { kind: 'nothing' }, wrote: false }

/** Who tells what the page sends. In a driver without CDP it is Playwright alone, and silence is all there is to go by. */
type Teller =
  | { readonly kind: 'playwright' }
  | { readonly kind: 'page_too'; readonly session: PageSession }

/** A request as the page's own session tells it. */
const asRouted = (told: {
  readonly url: string
  readonly method: string
  readonly headers: Record<string, string>
  readonly postData?: string
}): RoutedSignInRequest => ({
  ...{ url: () => told.url, method: () => told.method, headers: () => told.headers },
  postDataBuffer: () => (told.postData === undefined ? null : Buffer.from(told.postData)),
})

/** Whether `request` hands over the password of `account`, or a body that the browser does not show and that may hold it. */
async function mayCarryPassword(
  request: RoutedSignInRequest,
  account: TypedAccount,
): Promise<boolean> {
  const url = URL.parse(request.url())
  if (url === null) return false
  const headers = request.headers?.() ?? {}
  const bytes = request.postDataBuffer?.() ?? null
  if (bytes === null && headerCI(headers, 'content-type') !== '') return true
  const asked = await readSignInRequest({
    ...{
      id: url.href,
      method: request.method?.() ?? '',
      url,
      headers: asRawCallerHeaders(headers),
    },
    ...{ destination: 'exact', target: 'subresource', sentBy: 'unknown' },
    body: bytes === null ? { kind: 'none' } : { kind: 'bytes', bytes },
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })
  return carriesTypedSecret(asked, account)
}

/** The same, where a request that cannot be read counts as one with it. */
const mayHoldPassword = (request: RoutedSignInRequest, account: TypedAccount): Promise<boolean> =>
  mayCarryPassword(request, account).catch((error: unknown) => {
    reportCustodyFailure('request_body')(error)
    return true
  })

/** `carried`: of each request that Playwright told, whether it may have carried the password. */
interface SincePassword {
  readonly of: TypedAccount
  readonly carried: Promise<boolean>[]
  /**
   * What only one of the two told so far. The page's own session may be long ahead on a busy machine, but does not show the body of
   * a form that opens a page: its word counts until Playwright's is there.
   */
  readonly toldBy: { readonly page: RoutedSignInRequest[]; readonly playwright: string[] }
}

/** `startsWhen`: whether a silence counts yet. `endsWhen`: whether nobody needs one any longer. */
interface SilenceRule {
  readonly startsWhen: () => boolean
  readonly endsWhen: () => boolean
}
const ANY_SILENCE: SilenceRule = { startsWhen: () => true, endsWhen: () => false }

/** Who tells that something changed: the page, or only the requests in which it waits for news of Firestore. */
type Changed = 'page' | 'waits'

export class SignInPageActivity {
  readonly #timers: SignInTimers
  readonly #listening: FirestoreListening
  /**
   * The requests in which a page waits for news of the lab's Firestore, by request and by loader id. A page that listens always has
   * one open, and neither its start nor its end says that the page does something. Such a request is under way like any other only
   * while the page still waits for the first answer to what it asked there ({@link FirestoreListening.awaitedBy}).
   */
  readonly #waits = new Map<
    RoutedSignInRequest | string,
    { readonly method: string; readonly url: string }
  >()
  /**
   * What the page had asked there before the step started, which as with any other request is not the step's own, and what the step
   * has waited for in vain for all its time: nobody waits for that twice.
   */
  readonly #askedBefore = new WeakSet<AskedTarget>()
  readonly #inFlight = new Set<RoutedSignInRequest>()
  /**
   * By loader id, what the page's own session told and Playwright did not yet: it waits until the browser's network process
   * has the request too, which may be long after the page sent it.
   */
  readonly #announced = new Map<string, { readonly key: string; readonly mayRun: boolean }>()
  /** What was on its way to the page when the step started and may make its form work, by request or by loader id. */
  readonly #awaited = new Set<RoutedSignInRequest | string>()
  #step = NEW_STEP
  #teller: Teller = { kind: 'playwright' }
  /** The sign-in's own page; before it is there, one that no request comes from. */
  #page: Pick<AuthBrowserPage, 'waitForLoadState'> = {}
  /** The password typed last, and what was sent since; null before that. */
  #password: SincePassword | null = null
  /** Resolves once the page waits for news. */
  readonly #listens = Promise.withResolvers<void>()
  /** Everyone who waits for the page to fall silent: a wait that is given up must not end another one. */
  readonly #waiting = new Set<(by: Changed) => void>()

  /** `listening`: what the pages of this very browser listen to. */
  constructor(timers: SignInTimers, listening: FirestoreListening) {
    this.#timers = timers
    this.#listening = listening
  }

  attach(context: Pick<AuthBrowserContext, 'on'>): void {
    context.on?.('request', request => this.#started(request))
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        if (this.#isWait(request.method?.() ?? '', request.url())) return this.#waitEnded(request)
        this.#inFlight.delete(request)
        this.#awaited.delete(request)
        const { sent } = this.#step
        const lost = event === 'requestfailed' && sent.kind === 'loading'
        if (lost && sent.navigation === request) this.#loaded()
        else this.#changed()
      })
    context.on?.('response', response => {
      if (opensNoDocument(response) && this.#isLoading(response.request())) this.#loaded()
    })
  }

  #changed(by: Changed = 'page'): void {
    for (const wake of this.#waiting) wake(by)
  }

  #isWait(method: string, url: string): boolean {
    return this.#listening.awaitedBy(method, url) !== null
  }

  #waitEnded(request: RoutedSignInRequest | string): void {
    if (this.#waits.delete(request)) this.#changed('waits')
  }

  /** Whether one of the open waits is to bring the first answer to something the page asked for, in this step or before it. */
  #awaitsAnswer(asked: 'in_step' | 'before'): boolean {
    return [...this.#waits.values()].some(({ method, url }) =>
      this.#listening
        .awaitedBy(method, url)
        ?.some(target => this.#askedBefore.has(target) === (asked === 'before')),
    )
  }

  /** Whether `request` is the page's navigation, or a later hop of it. */
  #isLoading(request: RoutedSignInRequest): boolean {
    const { sent } = this.#step
    if (sent.kind !== 'loading') return false
    for (let hop: RoutedSignInRequest | null = request; hop; hop = hop.redirectedFrom?.() ?? null)
      if (hop === sent.navigation) return true
    return false
  }

  #loaded(): void {
    if (this.#step.sent.kind === 'loading')
      this.#step = { ...this.#step, sent: { kind: 'submitted' } }
    this.#changed()
  }

  /** The sign-in's own page: a popup's navigations say nothing about its steps. */
  attachPage(page: Pick<AuthBrowserPage, 'waitForLoadState' | 'on'>): void {
    this.#page = page
    for (const event of ['load', 'download'] as const) page.on?.(event, () => this.#loaded())
    page.on?.('domcontentloaded', () => {
      const { sent } = this.#step
      if (sent.kind !== 'loading') return
      this.#step = { ...this.#step, sent: { ...sent, isThere: true } }
      this.#changed()
    })
  }

  /** Follows what the page's own session tells. Call it before the page goes anywhere. */
  async followSession(session: Pick<PlaywrightCdpSession, 'send' | 'on'>): Promise<void> {
    session.on('Network.requestWillBeSent', ({ requestId, request, type }) => {
      this.#toldByPage(asRouted(request))
      if (!isReplaySafeReadMethod(request.method)) this.#noteWrite()
      if (type === 'EventSource') return
      if (this.#isWait(request.method, request.url)) {
        this.#waits.set(requestId, request)
        return this.#changed('waits')
      }
      const key = requestKey(request.method, request.url)
      // Either of the two sessions may be the first to tell.
      if ([...this.#inFlight].some(told => keyOf(told) === key)) return
      this.#announced.set(requestId, { key, mayRun: mayRun(type) })
      this.#changed()
    })
    const ended = ({ requestId }: { requestId: string }): void => {
      const told = [this.#announced.delete(requestId), this.#awaited.delete(requestId)]
      if (told.includes(true)) this.#changed()
      this.#waitEnded(requestId)
    }
    session.on('Network.loadingFinished', ended)
    session.on('Network.loadingFailed', ended)
    await session.send('Network.enable')
    this.#teller = { kind: 'page_too', session }
  }

  /** A step starts: what was under way before is not its own. `typed`: the value whose sending means it submitted. */
  begin(typed: TypedInStep | null): void {
    for (const request of this.#inFlight)
      if (mayRun(request.resourceType?.())) this.#awaited.add(request)
    for (const [id, told] of this.#announced) if (told.mayRun) this.#awaited.add(id)
    this.#leaveAwaited()
    const awaitedAny = this.#awaited.size > 0 || this.#awaitsAnswer('before')
    this.#inFlight.clear()
    this.#announced.clear()
    this.#step = { ...NEW_STEP, typed, awaitedAny }
  }

  #leaveAwaited(): void {
    for (const target of this.#listening.awaited()) this.#askedBefore.add(target)
  }

  #noteWrite(): void {
    this.#step = { ...this.#step, wrote: true }
    this.#changed()
  }

  /**
   * The page sent, since the step started, something that may be the step's: a write, the typed value, or itself elsewhere.
   * What became of it does not count. A message over a socket is none, for the sign-in's proxy lets none out. Only the page's
   * own session shows that nothing was sent, so without one the answer is yes.
   */
  sentStep(): boolean {
    return this.#teller.kind === 'playwright' || this.#step.wrote || this.submitted()
  }

  /** Kovo is about to type a password: from now on every request, in whichever step, may carry it. */
  typesPassword(of: TypedAccount): void {
    this.#password = { of, carried: [], toldBy: { page: [], playwright: [] } }
  }

  #toldByPage(request: RoutedSignInRequest): void {
    if (this.#password === null) return
    const { page, playwright } = this.#password.toldBy
    const at = playwright.indexOf(keyOf(request))
    if (at === -1) page.push(request)
    else playwright.splice(at, 1)
  }

  #toldByPlaywright(request: RoutedSignInRequest): void {
    if (this.#password === null) return
    const { of, carried, toldBy } = this.#password
    carried.push(mayHoldPassword(request, of))
    const key = keyOf(request)
    const at = toldBy.page.findIndex(told => keyOf(told) === key)
    if (at === -1) toldBy.playwright.push(key)
    else toldBy.page.splice(at, 1)
  }

  /**
   * Kovo typed the password, and the page, silent by now, made no request with it since: whatever the page did, the app has not
   * judged that password. Without the page's own session nothing shows that, as in {@link sentStep}, and neither does a page
   * that had no turn in all that time: it may have sent the password without Kovo having heard of it.
   */
  async keptPassword(over: AbortSignal, timeoutMs: number): Promise<boolean> {
    const [teller, typed] = [this.#teller, this.#password]
    if (teller.kind === 'playwright' || typed === null) return false
    const { of, carried, toldBy } = typed
    if ((await Promise.all(carried)).includes(true)) return false
    let hadTurn = false
    void pageTurn(teller.session).then(() => (hadTurn = true))
    // A busy machine tells late what the page sent.
    await this.quiet(over, timeoutMs)
    const early = toldBy.page.map(request => mayHoldPassword(request, of))
    return hadTurn && !(await Promise.all([...carried, ...early])).includes(true)
  }

  /** The sign-in is over and its page stays open: what it sends from now on carries no typed password, and is not kept. */
  signInOver(): void {
    this.#password = null
  }

  /** The page sent anything at all since the step started. */
  sentAnything(): boolean {
    return this.#step.sent.kind !== 'nothing'
  }

  /** The page went elsewhere, or sent the typed value: the step submitted, whoever pressed the button. */
  submitted(): boolean {
    const { kind } = this.#step.sent
    return kind === 'submitted' || kind === 'loading'
  }

  #carriesTyped(request: RoutedSignInRequest): boolean {
    const { typed } = this.#step
    if (typed === null) return false
    const read = typed.kind === 'account' ? comparableAddress : (text: string): string => text
    const value = read(typed.value)
    const sent = [request.url(), request.postDataBuffer?.()?.toString() ?? ''].map(read)
    return [value, read(encodeURIComponent(value))].some(as => sent.some(text => text.includes(as)))
  }

  #started(request: RoutedSignInRequest): void {
    this.#toldByPlaywright(request)
    const [method, url] = [request.method?.() ?? '', request.url()]
    if (this.#isWait(method, url)) {
      this.#waits.set(request, { method, url })
      this.#listens.resolve()
      return this.#changed('waits')
    }
    const key = keyOf(request)
    const announced = [...this.#announced].find(([, told]) => told.key === key)
    if (announced !== undefined) this.#announced.delete(announced[0])
    const at = navigatedPage(request)
    let sent: Sent = this.#step.sent
    if (at !== null && at.page === this.#page) {
      // The document that asked for these is going away, and may never say how they ended.
      this.#inFlight.clear()
      this.#announced.clear()
      this.#awaited.clear()
      this.#waits.clear()
      sent = { kind: 'loading', navigation: request, isThere: false }
    } else if (!this.submitted())
      sent = { kind: this.#carriesTyped(request) ? 'submitted' : 'something' }
    const wrote = this.#step.wrote || !isReplaySafeReadMethod(request.method?.())
    this.#step = { ...this.#step, sent, wrote }
    // An event stream stays open for as long as its page does.
    if (request.resourceType?.() !== 'eventsource') this.#inFlight.add(request)
    this.#changed()
  }

  /**
   * Resolves when `over` aborts, when the loaded page has sent nothing for `silenceMs` and then had its turn without sending
   * anything either ({@link pageTurn}), or at `timeoutMs`.
   */
  async quiet(
    over: AbortSignal,
    timeoutMs: number,
    silenceMs: number = SIGN_IN_STEP_BUDGET.quietSettleMs,
  ): Promise<void> {
    if ((await this.#silence(over, timeoutMs, silenceMs, ANY_SILENCE)) === 'time_is_up')
      this.#leaveAwaited()
  }

  /** Resolves once the page is not on its way elsewhere, so that what is read next is not the one it leaves; or at `timeoutMs`. */
  async arrived(over: AbortSignal, timeoutMs: number): Promise<void> {
    const isOnItsWay = (): boolean => {
      const { sent } = this.#step
      return sent.kind === 'loading' && !sent.isThere
    }
    await this.#silence(over, timeoutMs, SIGN_IN_STEP_BUDGET.quietSettleMs, {
      startsWhen: () => false,
      endsWhen: () => !isOnItsWay(),
    })
  }

  /**
   * Resolves when the network of the page is idle as Playwright counts it, or at `timeoutMs`. Playwright counts the request in which
   * a page waits for news too, so for a page that listens it never is: that one has fallen silent instead ({@link quiet}).
   */
  async networkIdle(over: AbortSignal, timeoutMs: number): Promise<void> {
    const done = new AbortController()
    const idle = this.#page
      .waitForLoadState?.('networkidle', { timeout: timeoutMs })
      .catch((error: unknown) => {
        if (!done.signal.aborted) reportCustodyFailure('page_settle')(error)
      })
    const silent = this.#listens.promise.then(() =>
      this.#silence(
        AbortSignal.any([over, done.signal]),
        timeoutMs,
        SIGN_IN_STEP_BUDGET.quietSettleMs,
        ANY_SILENCE,
      ),
    )
    await Promise.race([idle, silent])
    done.abort()
  }

  /**
   * Resolves when the page is more ready than it was at the start of the step: the scripts and data that were on their way to
   * it then are there, and it has fallen silent since. Also when `over` aborts, when the page sends the step
   * ({@link sentStep}), or at `timeoutMs`; a page that had nothing on its way shows no sign and takes that long.
   */
  async caughtUp(over: AbortSignal, timeoutMs: number): Promise<void> {
    await this.#silence(over, timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs, {
      startsWhen: () =>
        this.#step.awaitedAny && this.#awaited.size === 0 && !this.#awaitsAnswer('before'),
      endsWhen: () => this.sentStep(),
    })
  }

  async #silence(
    over: AbortSignal,
    timeoutMs: number,
    silenceMs: number,
    { startsWhen, endsWhen }: SilenceRule,
  ): Promise<'ended' | 'time_is_up'> {
    if (over.aborted) return 'ended'
    const done = Promise.withResolvers<'ended' | 'time_is_up'>()
    const stop = (): void => done.resolve('ended')
    over.addEventListener('abort', stop, { once: true })
    const deadline = this.#timers.schedule(timeoutMs, () => done.resolve('time_is_up'), 'ref')
    let still: HostTimer | undefined
    /** Counts what changed, so that a silence is over when something came while the page was asked. */
    let changes = 0
    const askPage = async (): Promise<void> => {
      const before = changes
      if (this.#teller.kind === 'page_too') await pageTurn(this.#teller.session)
      if (changes === before) stop()
    }
    let isSilent = false
    const wake = (by: Changed): void => {
      const nothingSent = this.#inFlight.size === 0 && this.#announced.size === 0
      const loaded = this.#step.sent.kind !== 'loading'
      const silent = nothingSent && loaded && !this.#awaitsAnswer('in_step') && startsWhen()
      // One wait that follows another breaks no silence.
      if (by === 'waits' && silent === isSilent) return
      isSilent = silent
      changes++
      still?.dispose()
      if (endsWhen()) return stop()
      if (silent) still = this.#timers.schedule(silenceMs, () => void askPage(), 'ref')
    }
    this.#waiting.add(wake)
    wake('page')
    try {
      return await done.promise
    } finally {
      over.removeEventListener('abort', stop)
      this.#waiting.delete(wake)
      still?.dispose()
      deadline.dispose()
    }
  }
}
