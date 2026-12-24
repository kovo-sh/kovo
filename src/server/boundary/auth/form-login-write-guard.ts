/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a signed-in page's own writes would reach the sealed live target unjudged. Reads pass. A write
 * passes only while the host itself drives a sign-in step ({@link SignInWrites.withSubmit}) and nothing on the wire says
 * the step already signed the page in. There is no count: a page may send telemetry ahead of its form submit.
 *
 * A step ends with the host's action, or before that when
 * - an answer to a write sets any cookie, or its JSON body holds a credential-shaped value, or it cannot be read whole;
 * - a write carries a credential-shaped value that an answer's header gave earlier in the step (that write is refused);
 * - the page itself goes to an exact origin by a `GET`, as it does to land. The first such `GET` right after the page was
 *   elsewhere is an identity provider sending it back: the app may still have to post what it was given.
 * Every answer the host saw before a write is read before that write is judged. A write of a frame or a popup by
 * navigation (Engine.IO's JSONP polling writes that way) is refused in every phase.
 *
 * The route guard sees the page's request and decides; the loopback proxy sees only method and URL, so it forwards a
 * plaintext write only against the single-use pass the guard left for it.
 *
 * What still passes:
 * 1. Other writes of the page during a step, before anything on the wire signs it in (telemetry, say).
 * 2. A 307 / 308 that repeats an admitted write never comes back to the guard. Sent over `http:`, the proxy refuses it for
 *    want of a pass; over `https:` it is inside a TLS tunnel nobody here reads.
 * 3. A write of a page signed in by a step no answer to a write shows: the app keeps the cookie it had set before the
 *    sign-in and the page does not navigate, or the first `GET` back from an identity provider is itself the signed-in
 *    page. It lasts until the host's action returns (`finally`), no longer.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ResponseMints } from './sign-in-response-mints.ts'

/** The Playwright `Request` surface a write is judged by; what a driver does not expose proves nothing. */
export interface RoutedSignInRequest {
  url(): string
  method?(): string
  isNavigationRequest?(): boolean
  frame?(): { parentFrame(): unknown; page?(): unknown }
  allHeaders?(): Promise<Record<string, string>>
}

/** `lostSignIn`: why the refused write may have been the sign-in itself, or null when it was not. */
export type SignInWriteVerdict =
  | { readonly kind: 'admit' }
  | { readonly kind: 'refuse'; readonly lostSignIn: string | null }

const ADMIT: SignInWriteVerdict = { kind: 'admit' }
const REFUSE: SignInWriteVerdict = { kind: 'refuse', lostSignIn: null }

/** One step the host drives, from its action's start until the action returns or the wire ends the step. */
interface HostStep {
  readonly kind: 'submitting'
  /** Reads of the answers to writes, in host order; each ends the step itself when it has to. */
  readonly answers: Promise<void>[]
  /** Credential-shaped values those answers gave in a header. */
  readonly headerMints: Set<string>
  readonly over: PromiseWithResolvers<void>
  wrote: boolean
}

type SignInPhase =
  /** No step is under way: reads only. `lostSignIn`: what ended the last one, if that may have cost this page its sign-in. */
  | { readonly kind: 'idle'; readonly lostSignIn: string | null }
  | HostStep
  /** The sign-in is over while its page is still open: reads only, for good. */
  | { readonly kind: 'signed_in' }
  /** Signed in on a local lab, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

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
  /** Plaintext writes the route guard let go and the proxy has not forwarded yet. */
  readonly #passes: { readonly request: object; readonly pass: string }[] = []

  constructor(policy: {
    readonly allowLocalLab: boolean
    isExactAllowlisted(origin: string): boolean
  }) {
    this.#policy = policy
  }

  /** Run `action`, one sign-in step of the host. `over` resolves once the step admits no more writes. */
  async withSubmit<T>(action: (step: { readonly over: Promise<void> }) => Promise<T>): Promise<T> {
    this.#assertSigningIn()
    const step: HostStep = {
      ...{ kind: 'submitting', answers: [], headerMints: new Set(), wrote: false },
      over: Promise.withResolvers<void>(),
    }
    this.#phase = step
    try {
      return await action({ over: step.over.promise })
    } finally {
      this.#end(step, step.wrote ? null : 'the sign-in step was already over')
    }
  }

  /** The sign-in completed: from here on the page writes nothing, a write already let go included. */
  markSignedIn(): void {
    this.#assertSigningIn()
    this.#phase = { kind: 'signed_in' }
    this.#passes.length = 0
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

  #end(step: HostStep, lostSignIn: string | null): void {
    if (this.#phase === step) this.#phase = { kind: 'idle', lostSignIn }
    step.over.resolve()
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
    if (this.#phase.kind === 'idle') this.#phase = { kind: 'idle', lostSignIn: null }
    else if (this.#phase.kind === 'submitting' && exact && !returning)
      if (isReplaySafeReadMethod(request.method?.())) this.#end(this.#phase, null)
  }

  /** An exact origin answered a write; `read` tells what the answer gave the page, and never rejects. */
  observeAnswer(read: () => Promise<ResponseMints>): void {
    const step = this.#phase
    if (step.kind !== 'submitting') return
    step.answers.push(
      read().then(mints => {
        switch (mints.kind) {
          case 'unreadable':
            return this.#end(step, 'an answer to an earlier write could not be read whole')
          case 'session':
            return this.#end(step, 'an earlier write had already been given a cookie or a token')
          case 'headers':
            for (const value of mints.values) step.headerMints.add(value)
            return
          default:
            return assertNever(mints)
        }
      }),
    )
  }

  /** Whether the page's request to an exact origin may leave right now. */
  async judge(request: RoutedSignInRequest): Promise<SignInWriteVerdict> {
    const method = request.method?.()
    if (!method) return REFUSE
    if (isReplaySafeReadMethod(method)) return ADMIT
    if (this.#isForeignNavigation(request)) return REFUSE
    const phase = this.#phase
    switch (phase.kind) {
      case 'idle':
        return { kind: 'refuse', lostSignIn: phase.lostSignIn }
      case 'submitting':
        return await this.#judgeInStep(phase, request)
      case 'signed_in':
        return REFUSE
      case 'operator_step':
        return ADMIT
      default:
        return assertNever(phase)
    }
  }

  async #judgeInStep(step: HostStep, request: RoutedSignInRequest): Promise<SignInWriteVerdict> {
    await Promise.all(step.answers)
    if (step.headerMints.size > 0) {
      const headers = await request.allHeaders?.().catch(() => undefined)
      const sent = headers === undefined ? null : Object.values(headers)
      if (sent === null || [...step.headerMints].some(mint => sent.some(v => v.includes(mint))))
        this.#end(step, 'it carried a token an earlier write had been given')
    }
    // Read last, with no `await` after it: the step may have ended meanwhile.
    const now = this.#phase
    if (now !== step)
      return { kind: 'refuse', lostSignIn: now.kind === 'idle' ? now.lostSignIn : null }
    step.wrote = true
    return ADMIT
  }

  /** A navigation nothing attests to be the page's own: a frame's or a popup's. */
  #isForeignNavigation(request: RoutedSignInRequest): boolean {
    if (request.isNavigationRequest?.() !== true) return false
    const at = navigatedPage(request)
    return at === null || (this.#page !== null && at.page !== this.#page.page)
  }

  /** Right before the browser sends an admitted request. The proxy never sees inside an `https:` tunnel. */
  release(request: object, method: string, url: URL): void {
    if (url.protocol === 'http:' && !isReplaySafeReadMethod(method))
      this.#passes.push({ request, pass: passOf(method, url) })
  }

  /** The browser gave `request` up: a pass the proxy has not redeemed must not wait for another write like it. */
  abandon(request: object): void {
    this.#dropPass(this.#passes.findIndex(held => held.request === request))
  }

  /** Whether the proxy may forward this plaintext request; a write spends its pass, and nothing of it is left. */
  redeem(method: string, url: URL): boolean {
    if (isReplaySafeReadMethod(method)) return true
    const pass = passOf(method, url)
    return this.#dropPass(this.#passes.findIndex(held => held.pass === pass))
  }

  #dropPass(at: number): boolean {
    if (at === -1) return false
    this.#passes.splice(at, 1)
    return true
  }
}
