/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a signed-in page's own writes would reach the sealed live target unjudged. Reads pass. A write
 * passes only while the host itself drives a sign-in step ({@link SignInWrites.withSubmit}) and nothing on the wire says
 * the step already signed the page in. There is no count: a page may send telemetry ahead of its form submit.
 *
 * A step ends with the host's action, or before that when
 * - the page's own form submit is answered with a page, or with a redirect to an exact origin;
 * - the page itself goes to an exact origin by a `GET`, as it does to land. The first such `GET` right after the page was
 *   elsewhere is an identity provider sending it back: the app may still have to post what it was given;
 * - an answer the host read for the page cannot be read whole;
 * - a write would carry what an earlier answer of the step gave: a cookie that is new or changed since before the step's
 *   first write, or a credential-shaped value anywhere in the request. That write is refused.
 * Whatever is under way when a write comes up is waited for first. A write of a frame or a popup by navigation (Engine.IO's
 * JSONP polling writes that way) is refused in every phase.
 *
 * The page's own navigations are sent by the browser. Every other write of a step is sent by the host, and so is every
 * API read once the step wrote or the page left (`sign-in-host-fetch.ts`): the host knows what the answer gives before the
 * page does. The loopback proxy sees only method and URL, so it forwards a plaintext write only against the single-use
 * pass the guard left for it.
 *
 * What still passes:
 * 1. Other writes of the page during a step, before anything on the wire signs it in (telemetry, say).
 * 2. A 307 / 308 that repeats an admitted write never comes back to the guard. Sent over `http:`, the proxy refuses it for
 *    want of a pass; over `https:` it is inside a TLS tunnel nobody here reads.
 * 3. A write of a page signed in by a step that leaves no trace in what the write carries: the app keeps the cookie it had
 *    set before the sign-in, and the page does not navigate. It lasts until the host's action returns, no longer.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ResponseMints } from './sign-in-response-mints.ts'
import { sentTexts, type SignInWriteSurface } from './sign-in-write-surface.ts'

/** The Playwright `Request` surface a write is judged by; what a driver does not expose proves nothing. */
export interface RoutedSignInRequest extends SignInWriteSurface {
  method?(): string
  resourceType?(): string
  isNavigationRequest?(): boolean
  frame?(): { parentFrame(): unknown; page?(): unknown }
}

/** The Playwright `Response` surface that tells where a navigation went; read synchronously, never its body. */
export interface SignInResponse {
  request(): RoutedSignInRequest
  status(): number
  headers(): Record<string, string>
}

/** What the host tells of an answer it reads for the page. A step that is over takes no more notice of it. */
export interface HostSentAnswer {
  /** Before the page is given the answer. */
  gave(mints: ResponseMints): void
  /** Once the page has it, or will never have one. */
  done(): void
}

export type SignInWriteVerdict =
  /** The browser sends it. */
  | { readonly kind: 'browser' }
  /** The host sends it, and hands the page its answer. */
  | { readonly kind: 'host'; readonly answer: HostSentAnswer }
  /** `lostSignIn`: why the refused write may have been the sign-in itself, or null when it was not. */
  | { readonly kind: 'refuse'; readonly lostSignIn: string | null }

const BROWSER: SignInWriteVerdict = { kind: 'browser' }
const REFUSE: SignInWriteVerdict = { kind: 'refuse', lostSignIn: null }

/** A cookie as Playwright's `context.cookies` tells it. */
interface JarCookie {
  readonly name: string
  readonly value: string
  readonly domain: string
  readonly path?: string
}
type CookieValues = ReadonlyMap<string, string>
type ReadJar = (url?: string) => Promise<readonly JarCookie[]>

const valuesOf = (cookies: readonly JarCookie[]): CookieValues =>
  new Map(cookies.map(c => [`${c.domain}\0${c.path ?? '/'}\0${c.name}`, c.value]))

/** One step the host drives, from its action's start until the action returns or the wire ends the step. */
interface HostStep {
  readonly kind: 'submitting'
  /** Writes and navigations whose answer the browser does not have yet. */
  readonly inFlight: Set<Promise<void>>
  /** Credential-shaped values the step's answers gave that no cookie held before. */
  readonly mints: Set<string>
  readonly over: PromiseWithResolvers<void>
  /** One write is judged at a time. */
  judgeTail: Promise<unknown>
  /** The jar right before the step's first write, or before the page left the exact origins; null when unreadable. */
  baseline: CookieValues | null
  wrote: boolean
  leftExactOrigin: boolean
}

type SignInPhase =
  /** No step is under way: reads only. `lostSignIn`: what ended the last one, if that may have cost this page its sign-in. */
  | { readonly kind: 'idle'; readonly lostSignIn: string | null }
  | HostStep
  /** The sign-in is over while its page is still open: reads only, for good. */
  | { readonly kind: 'signed_in' }
  /** Signed in on a local lab, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

/** A navigation of the page under way in `step`. */
interface PendingNavigation {
  readonly step: HostStep
  readonly wrote: boolean
  readonly settle: () => void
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

/** Under way until the returned function is called. */
function track(step: HostStep): () => void {
  const { promise, resolve } = Promise.withResolvers<void>()
  step.inFlight.add(promise)
  return () => {
    step.inFlight.delete(promise)
    resolve()
  }
}

const passOf = (method: string, url: URL): string =>
  `${method.toUpperCase()} ${url.origin}${url.pathname}${url.search}`

/** The writes of ONE scripted sign-in: its driver says what it does, the route guard asks, the proxy redeems. */
export class SignInWrites {
  readonly #policy: {
    readonly allowLocalLab: boolean
    isExactAllowlisted(origin: string): boolean
  }
  #phase: SignInPhase = { kind: 'idle', lostSignIn: null }
  /** The sign-in's own page: the first one that navigates. */
  #page: { readonly page: unknown } | null = null
  /** The page's last navigation left the exact origins. */
  #away = false
  /** Until a browser's jar is attached, no step has a baseline: no write passes. */
  #readJar: ReadJar = async () => Promise.reject(new Error('no cookie jar is attached'))
  readonly #navigations = new Map<object, PendingNavigation>()
  /** Plaintext writes the browser may send and the proxy has not forwarded yet: how many of each. */
  readonly #passes = new Map<string, number>()
  /** The requests those passes were left for, until each is answered or given up. */
  readonly #unanswered = new Map<object, string>()

  constructor(policy: {
    readonly allowLocalLab: boolean
    isExactAllowlisted(origin: string): boolean
  }) {
    this.#policy = policy
  }

  /** `readJar`: the browser's cookies, or only those it would send to `url`. */
  attachJar(readJar: ReadJar): void {
    this.#readJar = readJar
  }

  /** Run `action`, one sign-in step of the host. `over` resolves once the step admits no more writes. */
  async withSubmit<T>(action: (step: { readonly over: Promise<void> }) => Promise<T>): Promise<T> {
    this.#assertSigningIn()
    const step: HostStep = {
      ...{ kind: 'submitting', inFlight: new Set(), mints: new Set() },
      over: Promise.withResolvers<void>(),
      ...{ judgeTail: Promise.resolve(), baseline: null },
      ...{ wrote: false, leftExactOrigin: this.#away },
    }
    this.#phase = step
    try {
      step.judgeTail = this.#takeBaseline(step)
      await step.judgeTail
      return await action({ over: step.over.promise })
    } finally {
      this.#end(step, step.wrote ? null : 'the sign-in step was already over')
    }
  }

  /** The sign-in completed: from here on the page writes nothing, a write already let go included. */
  markSignedIn(): void {
    this.#assertSigningIn()
    this.#phase = { kind: 'signed_in' }
    this.#passes.clear()
    this.#unanswered.clear()
  }

  /** Only a completed sign-in on a local lab is handed to the operator's command. */
  beginOperatorStep(): void {
    if (!this.#policy.allowLocalLab)
      throw new Error('Only a local-lab persona may use its signed-in page for an operator step.')
    if (this.#phase.kind !== 'signed_in')
      throw new Error(`An operator step follows a completed sign-in, not "${this.#phase.kind}".`)
    this.#phase = { kind: 'operator_step' }
  }

  #assertSigningIn(): void {
    const { kind } = this.#phase
    if (kind === 'signed_in' || kind === 'operator_step')
      throw new Error(`The sign-in is over ("${kind}"): it submits nothing more.`)
  }

  /** Ends `step` alone: a late answer to an earlier step's write leaves the current one as it is. */
  #end(step: HostStep, lostSignIn: string | null): void {
    if (this.#phase === step) this.#phase = { kind: 'idle', lostSignIn }
    step.over.resolve()
  }

  async #takeBaseline(step: HostStep): Promise<void> {
    // A jar that cannot be read leaves no baseline, and then no write passes.
    step.baseline = await this.#readJar().then(valuesOf, () => null)
  }

  /** Every request of the browser as it starts, redirect hops included: where the page itself goes. */
  observeRequest(request: RoutedSignInRequest): void {
    const at = navigatedPage(request)
    const url = URL.parse(request.url())
    if (at === null || (url?.protocol !== 'https:' && url?.protocol !== 'http:')) return
    this.#page ??= at
    if (at.page !== this.#page.page) return
    const exact = this.#policy.isExactAllowlisted(url.origin)
    const returning = exact && this.#away
    this.#away = !exact
    const [step, reads] = [this.#phase, isReplaySafeReadMethod(request.method?.())]
    // Another page is not the one that lost its sign-in; a refused form submit is, and leaves its page where it was.
    if (step.kind === 'idle' && reads) this.#phase = { kind: 'idle', lostSignIn: null }
    if (step.kind !== 'submitting') return
    if (!exact) step.leftExactOrigin = true
    else if (reads && returning) this.#awaitNavigation(step, request, false)
    else if (reads) this.#end(step, null)
  }

  #awaitNavigation(step: HostStep, request: object, wrote: boolean): void {
    this.#navigations.set(request, { step, wrote, settle: track(step) })
  }

  /** The browser got the head of an answer, redirect hops included. */
  observeResponse(response: SignInResponse): void {
    const request = response.request()
    this.#unanswered.delete(request)
    const navigation = this.#navigations.get(request)
    if (navigation === undefined) return
    this.#navigations.delete(request)
    if (navigation.wrote && this.#lands(response)) this.#end(navigation.step, null)
    navigation.settle()
  }

  /** Whether the answer to the page's own form submit leaves it on an exact origin, on a page or on its way to one. */
  #lands(response: SignInResponse): boolean {
    const status = response.status()
    // It repeats the write itself: over `http:` that finds no pass.
    if (status === 307 || status === 308) return false
    if (status !== 301 && status !== 302 && status !== 303) return true
    const { location = '' } = response.headers()
    const to = URL.parse(location, response.request().url())
    return to === null || this.#policy.isExactAllowlisted(to.origin)
  }

  /** Whether the page's request to an exact origin may leave right now, and who sends it. */
  async judge(request: RoutedSignInRequest): Promise<SignInWriteVerdict> {
    const method = request.method?.()
    if (!method) return REFUSE
    const phase = this.#phase
    if (isReplaySafeReadMethod(method)) {
      const type = request.resourceType?.()
      const scripted = (type === 'xhr' || type === 'fetch') && method !== 'OPTIONS'
      if (phase.kind !== 'submitting' || !scripted) return BROWSER
      // Not under way: a read held open (long polling) must not hold the sign-in up.
      const mayMint = phase.wrote || phase.leftExactOrigin
      return mayMint ? this.#sentByHost(phase, () => undefined) : BROWSER
    }
    if (this.#isForeignNavigation(request)) return REFUSE
    switch (phase.kind) {
      case 'idle':
        return { kind: 'refuse', lostSignIn: phase.lostSignIn }
      case 'submitting': {
        const verdict = phase.judgeTail.then(() => this.#judgeInStep(phase, request))
        phase.judgeTail = verdict
        return await verdict
      }
      case 'signed_in':
        return REFUSE
      case 'operator_step':
        return BROWSER
      default:
        return assertNever(phase)
    }
  }

  /** Never rejects. */
  async #judgeInStep(step: HostStep, request: RoutedSignInRequest): Promise<SignInWriteVerdict> {
    do {
      while (this.#phase === step && step.inFlight.size > 0)
        await Promise.race([Promise.all(step.inFlight), step.over.promise])
      if (this.#phase !== step) break
      const signedInBy = await this.#signedInBy(step, request).catch(
        () => 'the sign-in browser did not tell its cookies or what the request carried',
      )
      if (signedInBy !== null) this.#end(step, signedInBy)
    } while (this.#phase === step && step.inFlight.size > 0)
    // Read last, with no `await` after it: the step may have ended meanwhile.
    const now = this.#phase
    if (now !== step)
      return { kind: 'refuse', lostSignIn: now.kind === 'idle' ? now.lostSignIn : null }
    step.wrote = true
    if (request.isNavigationRequest?.() !== true) return this.#sentByHost(step, track(step))
    this.#awaitNavigation(step, request, true)
    return BROWSER
  }

  /** What the write would carry that an earlier answer of the step gave the page, or null. */
  async #signedInBy(step: HostStep, request: RoutedSignInRequest): Promise<string | null> {
    if (!step.wrote && !step.leftExactOrigin) {
      await this.#takeBaseline(step)
      if (step.baseline === null) throw new Error('the cookie jar is unreadable')
      return null
    }
    const { baseline } = step
    if (baseline === null) throw new Error('the step has no baseline')
    for (const [cookie, value] of valuesOf(await this.#readJar(request.url())))
      if (baseline.get(cookie) !== value)
        return 'an earlier response had already minted or rotated a cookie'
    if (step.mints.size === 0) return null
    const sent = await sentTexts(request)
    return [...step.mints].some(mint => sent.some(text => text.includes(mint)))
      ? 'it carried a token an earlier response had given'
      : null
  }

  #sentByHost(step: HostStep, done: () => void): SignInWriteVerdict {
    const gave = (mints: ResponseMints): void => {
      switch (mints.kind) {
        case 'unreadable':
          return this.#end(step, 'an earlier response could not be read whole')
        case 'mints': {
          // A value a cookie held before the step's first write is not the step's.
          const before = new Set(step.baseline?.values())
          for (const value of mints.values) if (!before.has(value)) step.mints.add(value)
          return
        }
        default:
          return assertNever(mints)
      }
    }
    return { kind: 'host', answer: { gave, done } }
  }

  /** A navigation nothing attests to be the page's own: a frame's or a popup's. */
  #isForeignNavigation(request: RoutedSignInRequest): boolean {
    if (request.isNavigationRequest?.() !== true) return false
    const at = navigatedPage(request)
    return at === null || (this.#page !== null && at.page !== this.#page.page)
  }

  /** Right before the browser sends an admitted request. The proxy never sees inside an `https:` tunnel. */
  release(request: object, method: string, url: URL): void {
    if (url.protocol !== 'http:' || isReplaySafeReadMethod(method)) return
    const pass = passOf(method, url)
    this.#passes.set(pass, (this.#passes.get(pass) ?? 0) + 1)
    this.#unanswered.set(request, pass)
  }

  /** The browser gave `request` up: a pass the proxy has not redeemed must not wait for another write like it. */
  abandon(request: object): void {
    const pass = this.#unanswered.get(request)
    this.#unanswered.delete(request)
    if (pass !== undefined) this.#spend(pass)
    this.#navigations.get(request)?.settle()
    this.#navigations.delete(request)
  }

  /** Whether the proxy may forward this plaintext request; a write spends one pass. */
  redeem(method: string, url: URL): boolean {
    return isReplaySafeReadMethod(method) || this.#spend(passOf(method, url))
  }

  /**
   * The proxy cannot tell which of several identical writes it forwards, so one of them that fails takes a pass with it,
   * its own or not. Once no pass is left, every one of them was forwarded: none has a pass to give back.
   */
  #spend(pass: string): boolean {
    const left = this.#passes.get(pass) ?? 0
    if (left > 1) this.#passes.set(pass, left - 1)
    else {
      this.#passes.delete(pass)
      for (const [request, held] of this.#unanswered)
        if (held === pass) this.#unanswered.delete(request)
    }
    return left > 0
  }
}
