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
import { waitsForNews } from '../egress/lab-firestore-service.ts'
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

/** A page that listens at the lab's Firestore always has one of these open: neither its start nor its end says that it does something. */
const onlyWaits = (request: RoutedSignInRequest): boolean =>
  waitsForNews(request.method?.() ?? '', request.url())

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
    ...{ destination: 'exact', target: 'subresource' },
    body: bytes === null ? { kind: 'none' } : { kind: 'bytes', bytes },
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })
  return carriesTypedSecret(asked, account)
}

export class SignInPageActivity {
  readonly #timers: SignInTimers
  readonly #inFlight = new Set<RoutedSignInRequest>()
  /**
   * By loader id, what the page's own session told and Playwright did not yet: it waits until the browser's network process
   * has the request too, which may be long after the page sent it.
   */
  readonly #announced = new Map<string, { readonly key: string; readonly mayRun: boolean }>()
  /** What was on its way to the page when the step started and may make its form work, by request or by loader id. */
  readonly #awaited = new Set<RoutedSignInRequest | string>()
  /** There was something of that kind. */
  #awaitedAny = false
  /** The page's own session; null in a driver without CDP, where silence is all there is to go by. */
  #session: PageSession | null = null
  #page: AuthBrowserPage | null = null
  /** The page's own navigation, until its document has loaded: a script yet to run may still send something. */
  #loading: object | null = null
  #typed: TypedInStep | null = null
  #submitted = false
  #sent = false
  #wrote = false
  /** The password typed last, and of each request since then whether it may have carried it; null before that. */
  #password: { readonly of: TypedAccount; readonly carried: Promise<boolean>[] } | null = null
  /** Resolves once the page waits for news. */
  readonly #listens = Promise.withResolvers<void>()
  /** Everyone who waits for the page to fall silent: a wait that is given up must not end another one. */
  readonly #waiting = new Set<() => void>()

  constructor(timers: SignInTimers) {
    this.#timers = timers
  }

  attach(context: AuthBrowserContext): void {
    context.on?.('request', request => this.#started(request))
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        if (onlyWaits(request)) return
        this.#inFlight.delete(request)
        this.#awaited.delete(request)
        if (event === 'requestfailed' && this.#loading === request) this.#loading = null
        this.#changed()
      })
    context.on?.('response', response => {
      if (opensNoDocument(response) && this.#isLoading(response.request())) this.#loaded()
    })
  }

  #changed(): void {
    for (const wake of this.#waiting) wake()
  }

  /** Whether `request` is the page's navigation, or a later hop of it. */
  #isLoading(request: RoutedSignInRequest): boolean {
    for (let hop: RoutedSignInRequest | null = request; hop; hop = hop.redirectedFrom?.() ?? null)
      if (hop === this.#loading) return true
    return false
  }

  #loaded(): void {
    this.#loading = null
    this.#changed()
  }

  /** The sign-in's own page: a popup's navigations say nothing about its steps. */
  attachPage(page: AuthBrowserPage): void {
    this.#page = page
    for (const event of ['load', 'download'] as const) page.on?.(event, () => this.#loaded())
  }

  /** Follows what the page's own session tells. Call it before the page goes anywhere. */
  async followSession(session: Pick<PlaywrightCdpSession, 'send' | 'on'>): Promise<void> {
    session.on('Network.requestWillBeSent', ({ requestId, request, type }) => {
      if (!isReplaySafeReadMethod(request.method)) this.#noteWrite()
      if (type === 'EventSource' || waitsForNews(request.method, request.url)) return
      const key = requestKey(request.method, request.url)
      // Either of the two sessions may be the first to tell.
      if ([...this.#inFlight].some(told => keyOf(told) === key)) return
      this.#announced.set(requestId, { key, mayRun: mayRun(type) })
      this.#changed()
    })
    const ended = ({ requestId }: { requestId: string }): void => {
      const told = [this.#announced.delete(requestId), this.#awaited.delete(requestId)]
      if (told.includes(true)) this.#changed()
    }
    session.on('Network.loadingFinished', ended)
    session.on('Network.loadingFailed', ended)
    await session.send('Network.enable')
    this.#session = session
  }

  /** A step starts: what was under way before is not its own. `typed`: the value whose sending means it submitted. */
  begin(typed: TypedInStep | null): void {
    for (const request of this.#inFlight)
      if (mayRun(request.resourceType?.())) this.#awaited.add(request)
    for (const [id, told] of this.#announced) if (told.mayRun) this.#awaited.add(id)
    this.#awaitedAny = this.#awaited.size > 0
    this.#inFlight.clear()
    this.#announced.clear()
    this.#loading = null
    this.#typed = typed
    this.#submitted = false
    this.#sent = false
    this.#wrote = false
  }

  #noteWrite(): void {
    this.#wrote = true
    this.#changed()
  }

  /**
   * The page sent, since the step started, something that may be the step's: a write, the typed value, or itself elsewhere.
   * What became of it does not count. A message over a socket is none, for the sign-in's proxy lets none out. Only the page's
   * own session shows that nothing was sent, so without one the answer is yes.
   */
  sentStep(): boolean {
    return this.#session === null || this.#wrote || this.#submitted
  }

  /** Kovo is about to type a password: from now on every request, in whichever step, may carry it. */
  typesPassword(of: TypedAccount): void {
    this.#password = { of, carried: [] }
  }

  /**
   * Kovo typed the password, and the page, silent by now, made no request with it since: whatever the page did, the app has not
   * judged that password. Without the page's own session nothing shows that, as in {@link sentStep}.
   */
  async keptPassword(over: AbortSignal, timeoutMs: number): Promise<boolean> {
    const typed = this.#password
    if (this.#session === null || typed === null) return false
    const left = async (): Promise<boolean> => (await Promise.all(typed.carried)).includes(true)
    if (await left()) return false
    // A busy machine tells late what the page sent.
    await this.quiet(over, timeoutMs)
    return !(await left())
  }

  /** The sign-in is over and its page stays open: what it sends from now on carries no typed password, and is not kept. */
  signInOver(): void {
    this.#password = null
  }

  /** The page sent anything at all since the step started. */
  sentAnything(): boolean {
    return this.#sent
  }

  /** The page went elsewhere, or sent the typed value: the step submitted, whoever pressed the button. */
  submitted(): boolean {
    return this.#submitted
  }

  #carriesTyped(request: RoutedSignInRequest): boolean {
    const typed = this.#typed
    if (typed === null) return false
    const read = typed.kind === 'account' ? comparableAddress : (text: string): string => text
    const value = read(typed.value)
    const sent = [request.url(), request.postDataBuffer?.()?.toString() ?? ''].map(read)
    return [value, read(encodeURIComponent(value))].some(as => sent.some(text => text.includes(as)))
  }

  #started(request: RoutedSignInRequest): void {
    if (onlyWaits(request)) return this.#listens.resolve()
    this.#sent = true
    if (this.#password !== null)
      this.#password.carried.push(
        mayCarryPassword(request, this.#password.of).catch((error: unknown) => {
          reportCustodyFailure('request_body')(error)
          // What could not be read may be it.
          return true
        }),
      )
    const key = keyOf(request)
    const announced = [...this.#announced].find(([, told]) => told.key === key)
    if (announced !== undefined) this.#announced.delete(announced[0])
    const at = navigatedPage(request)
    if (at !== null && at.page === this.#page) {
      // The document that asked for these is going away, and may never say how they ended.
      this.#inFlight.clear()
      this.#announced.clear()
      this.#awaited.clear()
      this.#submitted = true
      this.#loading = request
    }
    if (this.#carriesTyped(request)) this.#submitted = true
    if (!isReplaySafeReadMethod(request.method?.())) this.#wrote = true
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
    await this.#silence(over, timeoutMs, silenceMs, {
      startsWhen: () => true,
      endsWhen: () => false,
    })
  }

  /**
   * Resolves when the network of the page is idle as Playwright counts it, or at `timeoutMs`. Playwright counts the request in which
   * a page waits for news too, so for a page that listens it never is: that one has fallen silent instead ({@link quiet}).
   */
  async networkIdle(over: AbortSignal, timeoutMs: number): Promise<void> {
    const done = new AbortController()
    const idle = this.#page
      ?.waitForLoadState?.('networkidle', { timeout: timeoutMs })
      .catch((error: unknown) => {
        if (!done.signal.aborted) reportCustodyFailure('page_settle')(error)
      })
    const silent = this.#listens.promise.then(() =>
      this.quiet(AbortSignal.any([over, done.signal]), timeoutMs),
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
      startsWhen: () => this.#awaitedAny && this.#awaited.size === 0,
      endsWhen: () => this.sentStep(),
    })
  }

  async #silence(
    over: AbortSignal,
    timeoutMs: number,
    silenceMs: number,
    { startsWhen, endsWhen }: { startsWhen: () => boolean; endsWhen: () => boolean },
  ): Promise<void> {
    if (over.aborted) return
    const done = Promise.withResolvers<void>()
    const stop = (): void => done.resolve()
    over.addEventListener('abort', stop, { once: true })
    const deadline = this.#timers.schedule(timeoutMs, stop, 'ref')
    let still: HostTimer | undefined
    /** Counts what changed, so that a silence is over when something came while the page was asked. */
    let changes = 0
    const askPage = async (): Promise<void> => {
      const before = changes
      if (this.#session !== null) await pageTurn(this.#session)
      if (changes === before) stop()
    }
    const wake = (): void => {
      changes++
      still?.dispose()
      if (endsWhen()) return stop()
      const silent = this.#inFlight.size === 0 && this.#announced.size === 0
      if (silent && this.#loading === null && startsWhen())
        still = this.#timers.schedule(silenceMs, () => void askPage(), 'ref')
    }
    this.#waiting.add(wake)
    wake()
    try {
      await done.promise
    } finally {
      over.removeEventListener('abort', stop)
      this.#waiting.delete(wake)
      still?.dispose()
      deadline.dispose()
    }
  }
}
