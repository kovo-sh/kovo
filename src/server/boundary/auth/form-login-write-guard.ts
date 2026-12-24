/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a page's own writes (a long-polling socket fallback, telemetry, a hidden form that submits
 * itself) would reach the sealed live target unjudged. Reads pass. A write passes only on the token of a submit the host
 * itself performs ({@link SignInWrites.withSubmit}): each submit mints one, one write spends it, and it ends with the
 * submit. What a write carries is never read: that does not tell the sign-in from another write of the same page.
 *
 * The page's own form submit (a main-frame navigation) is preferred over a script's write: a beacon or `fetch` sent
 * during the submit is held until the submit is over, and gets the token only when no such navigation came. A write to
 * an identity provider or a faked vendor page is not this guard's to admit, but it is the submit's write all the same
 * ({@link SignInWrites.noteSent}): the page the sign-in then lands on finds no token.
 *
 * A framed form submit is no navigation of the page (Engine.IO's JSONP polling writes that way): it is refused and
 * spends nothing.
 *
 * The route guard sees the page's request and decides; the loopback proxy sees only method and URL, so it forwards a
 * plaintext write only against the single-use pass the guard left for it. A redirect that repeats a write (307 / 308)
 * never comes back to the guard. The proxy refuses the repeat only where it can read it: sent over `http:`, it holds no
 * pass. A repeat sent over `https:` is seen by nobody here, whether the redirecting answer came over `https:` or over
 * `http:`: it enters a TLS tunnel. So an app that answers the submit with a 307 has the browser repeat that one write
 * wherever the app sends it, on any origin the proxy opens a tunnel to (`connectAllowed`), the app's own included.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The Playwright `Request` surface a write is judged by; what a driver does not expose proves nothing. */
export interface RoutedSignInRequest {
  url(): string
  method?(): string
  isNavigationRequest?(): boolean
  frame?(): { parentFrame(): unknown }
}

/**
 * What the guard says of a write. `refuse_token_gone`: the token of the last submit on this page went to a script's write
 * or one to another origin, or ended with the submit, so the refused write may have been the sign-in itself.
 */
export type SignInWriteVerdict = 'admit' | 'refuse' | 'refuse_token_gone'

/** What the page has sent since the host's submit began. */
type SubmitEffect = 'none' | 'write' | 'navigation'

/** The submit under way, as its driver sees it. */
export interface SubmitProgress {
  effect(): SubmitEffect
  /** Resolves with the first write (one still held included) or navigation of the page. */
  readonly noticed: Promise<void>
}

/** One submit of the host: its token, and the scripts' writes that wait for the submit to end. */
class SubmitWindow implements SubmitProgress {
  #token: 'unspent' | 'spent' = 'unspent'
  #effect: SubmitEffect = 'none'
  readonly #held: ((won: boolean) => void)[] = []
  readonly #noticed = Promise.withResolvers<void>()
  readonly noticed = this.#noticed.promise

  effect(): SubmitEffect {
    return this.#effect
  }

  /** Whether the token was still there; whoever takes it, the held writes have lost. */
  spend(effect: 'write' | 'navigation'): boolean {
    this.#notice(effect)
    if (this.#token === 'spent') return false
    this.#token = 'spent'
    for (const settle of this.#held.splice(0)) settle(false)
    return true
  }

  /** Whether this script's write gets the token once the submit is over. */
  async hold(): Promise<boolean> {
    this.#notice('write')
    if (this.#token === 'spent') return false
    return await new Promise<boolean>(settle => void this.#held.push(settle))
  }

  /** The page went elsewhere by a read: that was the submit, unless a write of it still waits. */
  leavePage(): void {
    if (this.#held.length === 0) this.spend('navigation')
    else this.#notice('navigation')
  }

  /** The submit is over: the first held write gets a token nobody took, else it ends unspent. */
  close(outcome: 'done' | 'failed'): void {
    const first = outcome === 'done' ? this.#held.shift() : undefined
    this.#token = 'spent'
    first?.(true)
    for (const settle of this.#held.splice(0)) settle(false)
  }

  #notice(effect: 'write' | 'navigation'): void {
    if (this.#effect !== 'navigation') this.#effect = effect
    this.#noticed.resolve()
  }
}

type SignInPhase =
  /** No submit is under way (the page loads, or the driver types): reads only. */
  | { readonly kind: 'opening' }
  /** The host submits a step. */
  | { readonly kind: 'submitting'; readonly window: SubmitWindow }
  /** The sign-in is over while its page is still open: reads only, for good. */
  | { readonly kind: 'signed_in' }
  /** Signed in on a local lab, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

const OPENING: SignInPhase = { kind: 'opening' }

/** A navigation nothing attests to be the page's own: a frame's, or one Playwright has no frame for yet (a popup). */
function isForeignNavigation(request: RoutedSignInRequest): boolean {
  if (request.isNavigationRequest?.() !== true) return false
  try {
    return request.frame?.().parentFrame() !== null
  } catch {
    return true
  }
}

/** The page itself goes elsewhere, as its own form submit does. */
const isMainFrameNavigation = (request: RoutedSignInRequest): boolean =>
  request.isNavigationRequest?.() === true && !isForeignNavigation(request)

const passOf = (method: string, url: URL): string =>
  `${method.toUpperCase()} ${url.origin}${url.pathname}${url.search}`

/** The writes of ONE scripted sign-in: its driver says what it does, the route guard asks, the proxy redeems. */
export class SignInWrites {
  readonly #allowLocalLab: boolean
  #phase: SignInPhase = OPENING
  /** The last token is gone, not to the page's own form submit, and the page is still the same one. */
  #tokenGone = false
  /** Plaintext writes the route guard let go and the proxy has not forwarded yet. */
  readonly #passes: string[] = []

  constructor(policy: { readonly allowLocalLab: boolean }) {
    this.#allowLocalLab = policy.allowLocalLab
  }

  /** Called before a value reaches the page: typing is no submit. */
  typing(): void {
    this.#assertSigningIn()
    this.#enter(OPENING)
    this.#tokenGone = false
  }

  /**
   * Run `action`, the host's own submit of one sign-in step, with a fresh token for its one write. The token ends with
   * `action`: a driver whose page may read before it posts waits inside it ({@link SubmitProgress.noticed}).
   */
  async withSubmit<T>(action: (submit: SubmitProgress) => Promise<T>): Promise<T> {
    this.#assertSigningIn()
    const window = new SubmitWindow()
    const opened: SignInPhase = { kind: 'submitting', window }
    this.#enter(opened)
    this.#tokenGone = false
    let outcome: 'done' | 'failed' = 'failed'
    try {
      const result = await action(window)
      outcome = 'done'
      return result
    } finally {
      if (this.#phase === opened) {
        this.#phase = OPENING
        window.close(outcome)
        if (window.effect() !== 'navigation') this.#tokenGone = true
      }
    }
  }

  /** The sign-in completed: from here on the page writes nothing, a write already let go included. */
  markSignedIn(): void {
    this.#assertSigningIn()
    this.#enter({ kind: 'signed_in' })
    this.#passes.length = 0
  }

  /** Only a completed sign-in on a local lab is handed to the operator's command. */
  beginOperatorStep(): void {
    if (!this.#allowLocalLab)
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

  /** Leave a submit still under way behind: what it holds is refused. */
  #enter(phase: SignInPhase): void {
    if (this.#phase.kind === 'submitting') this.#phase.window.close('failed')
    this.#phase = phase
  }

  /**
   * Whether the page's request to an exact origin may leave: a read, or the one write of the submit under way (which
   * spends its token). A script's write waits here until that submit is over.
   */
  async judge(request: RoutedSignInRequest): Promise<SignInWriteVerdict> {
    const method = request.method?.()
    if (!method) return 'refuse'
    if (isReplaySafeReadMethod(method)) {
      this.noteSent(request)
      return 'admit'
    }
    const phase = this.#phase
    switch (phase.kind) {
      case 'opening':
        return this.#refusal()
      case 'signed_in':
        return 'refuse'
      case 'submitting':
        if (isForeignNavigation(request)) return 'refuse'
        if (isMainFrameNavigation(request))
          return phase.window.spend('navigation') ? 'admit' : this.#refusal()
        return (await phase.window.hold()) ? 'admit' : this.#refusal()
      case 'operator_step':
        return 'admit'
      default:
        return assertNever(phase)
    }
  }

  /**
   * The page sends a request this guard does not admit: a read, or anything to an identity provider or a faked vendor
   * page. A write among them, framed or not, spends the token of the submit under way; so does leaving the page.
   */
  noteSent(request: RoutedSignInRequest): void {
    const method = request.method?.()
    const window = this.#phase.kind === 'submitting' ? this.#phase.window : null
    const read = method !== undefined && isReplaySafeReadMethod(method)
    if (isMainFrameNavigation(request)) {
      this.#tokenGone = false
      if (read) window?.leavePage()
      else window?.spend('navigation')
    } else if (!read && window?.spend('write')) this.#tokenGone = true
  }

  #refusal(): SignInWriteVerdict {
    return this.#tokenGone ? 'refuse_token_gone' : 'refuse'
  }

  /** Right before the browser sends an admitted request. The proxy never sees inside an `https:` tunnel. */
  release(method: string, url: URL): void {
    if (url.protocol === 'http:' && !isReplaySafeReadMethod(method))
      this.#passes.push(passOf(method, url))
  }

  /** The browser gave the request up: a pass the proxy has not redeemed must not wait for another write like it. */
  abandon(method: string, url: URL): void {
    this.#spend(method, url)
  }

  /** Whether the proxy may forward this plaintext request; a write spends its pass. */
  redeem(method: string, url: URL): boolean {
    return isReplaySafeReadMethod(method) || this.#spend(method, url)
  }

  #spend(method: string, url: URL): boolean {
    const at = this.#passes.indexOf(passOf(method, url))
    if (at === -1) return false
    this.#passes.splice(at, 1)
    return true
  }
}
