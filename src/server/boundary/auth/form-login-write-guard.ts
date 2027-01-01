/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a signed-in page's own writes would reach the sealed live target unjudged. Chromium sends
 * everything itself; `sign-in-cdp-gate.ts` asks here before each request leaves and before each answer reaches the page.
 *
 * The gate never asks what a cookie or a token looks like. It follows cause and effect:
 * - A browser whose cookie jar is seen to be empty holds nothing of the persona's (`anonymous`), so what its page writes is
 *   nobody's: the sign-in configuration or session state it asks for by POST, telemetry, rotating cookies and CSRF reads
 *   pass, without a count. That ends for good when the host types its first value or starts its first step, or when the
 *   page writes or goes to an identity provider, whichever is first: between two steps the page may be signed in by a login
 *   nobody recognised, so there only reads pass. A credential header or a value a provider gave is refused before that too.
 * - Only what the app's own scripts send is anonymous, in the page or in a frame of the app's, never a navigation: a form that
 *   submits itself before the host pressed anything (a hidden sign-out or consent form) would take the browser off its page.
 * - Why the page may not write whenever it likes: a run signs in while its target is sealed, and a long-polling fallback or
 *   an API call of a signed-in page would act for the persona there. A browser that was not seen to be empty, as one that
 *   may still hold a session, is therefore never `anonymous`: before its first step only reads pass.
 * - A write that COMMITS the sign-in carries what the host typed in this step, is the navigation the host's own press
 *   started, or is the one hand-off of what an identity provider gave. Chromium reads the cookie jar when a request gets
 *   its connection, not when it is let go, so a commit first waits until every write let go before it has been answered,
 *   and while it is under way every other write to the app is held. That goes for anonymous writes too, so one the app
 *   leaves without any answer for as long as the step lasts costs the sign-in, and is said as the reason. The commit's
 *   answer ends the step before the page gets it, unless it is an error or leads to an identity provider.
 * - Opening the link the app mailed the account is the host's own navigation and commits the sign-in like a pressed form
 *   does, although it is a read: that exact URL, once. Its step lets no write leave.
 * - The page of a mailed link may sign in only when its one button is pressed. That press is a step of its own: what commits is
 *   the navigation it starts, or a request with the token of the link. Until the press that page only reads.
 * - Any other write may be a sign-in the gate cannot recognise, so a step lets ONE of them leave. It is refused as well
 *   when an earlier step's answer gave a value it carries, in a header, a cookie, its URL or its body. A commit is never
 *   refused for such a value in its URL or body, nor for the write before it: a nonce fetched first is part of a login.
 * - A write that only names the account, before anything that may have signed in, is no such write: it opens a login of two rounds
 *   (`sign-in-account-opening.ts`), and the one write after it has to follow from it.
 * - A header made for a credential signs a write on sight. The exceptions are exact values the host knows beforehand: the
 *   app's own (`loginConfig.headers`), the public client headers Kovo minted for the lab's gateway, on that origin alone
 *   (`domain/lab-gateway.ts`), and the typed account as RFC 7617 `Basic`. `readSignInRequest` leaves the first two out. One
 *   more is learned: the token of the lab's Firebase service, on the one hand-off below.
 * - A page may stand still at a refused write although the identity provider has accepted the secret: a provider's library
 *   that tells the app before it stores the session. That write stays refused. The gate only remembers that the provider
 *   answered the secret without an HTTP error, that a write was refused since, and which values came with that answer or
 *   after it, so that the host can open the app again, by reads alone, and see whether the browser is signed in
 *   (`provider-session.ts`). It lets nothing more leave for it. Such an answer is no yes: a provider may refuse with status
 *   200. Only a session of the app that carries one of those values shows a yes.
 * - The lab's Firebase sign-in service is the app's own server, run by Kovo, and no identity provider: it alone gets the typed
 *   password outside the app. `lab-firebase-service.ts` names its calls and judges what stands where in them; here is when:
 *   - The sign-in by password leaves in a step in which the host typed that password, sent by a script of the app's pages: it is
 *     what the step is for. No form, redirect or frame of another site sends one: a library never does.
 *   - The reads (the signed-in account, the project) pass in every phase, though one is a POST: they change nothing, and a
 *     library asks both when its page opens. A renewal of the session is a read too: it needs a token the service gave this
 *     browser, changes nothing in the account or the app, and gives only a newer token of the same account, which is known
 *     here before the page has it. Every other call is refused, before the sign-in too.
 *   - From the moment the password left, the page writes nothing, unless the service answers with an error. Two hand-offs may leave,
 *     each once and then the same again, between the steps too, until the sign-in is over (`sign-in-account-service.ts`). The one
 *     with a token is a commit like the one after an identity provider, tried again after an error too. The other says who signed in,
 *     and ends no step: the page may still have to hand over its token, which never waits for that call. That call does wait for the
 *     token: sent beside it without the new cookie, its answer could replace the cookie.
 * - The lab's Firestore, the app's data, has the same route. What only reads there (`lab-firestore-service.ts`) passes in every phase
 *   as well, and nothing waits for its answer. A change passes from the service's token on until the sign-in is over, and uses up
 *   nothing here. Whose token and whose record it is, the lab's route judges; `endSignIn` in `sign-in-browser.ts` waits for it.
 * - The proof for the lab's own sign-in page leaves once, for the origin of that page (`lab-idp-proof-custody.ts`).
 *
 * What still passes:
 * 1. After a login the gate cannot recognise (SRP, a client-side hash) in one step, which upgrades a cookie or a token the
 *    browser already had and says so in no answer: one write of the next step.
 * 2. After an identity provider that gave nothing the gate saw, the first write to the app is taken for the hand-off,
 *    whatever it is: one write per visit to the provider.
 * 3. After a page that hid its proof of the password where the gate reads none (a path, a field's name, a cookie of its
 *    script, a read) in or before a write that only names the account: one write that names the account too, or
 *    carries a value that write gave.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { firebaseCallOf, refusedFirebaseCall } from '../egress/lab-firebase-service.ts'
import { asksFirestore } from '../egress/lab-firestore-service.ts'
import { carriedForms } from './issued-session-headers.ts'
import { LabIdpProofCustody } from './lab-idp-proof-custody.ts'
import { AccountOpening } from './sign-in-account-opening.ts'
import {
  ACCOUNT_SERVICE_ASKED,
  AccountServiceTokens,
  NOT_BY_ITS_PAGE,
} from './sign-in-account-service.ts'
import type { SignInEnd } from './sign-in-marks.ts'
import { SecretAtProvider } from './sign-in-secret-at-provider.ts'
import {
  carriesTyped,
  followsMailedLink,
  signsWithTyped,
  type HostStep,
  type SignInStepIntent,
} from './sign-in-step.ts'
import {
  cookieValues,
  credentialHeaderLines,
  fragmentValues,
  headerCarriedValues,
  repeatsWrite,
  signedWith,
  type SignInAnswer,
  type SignInRequest,
} from './sign-in-write-surface.ts'
import {
  toApp,
  type Dispatched,
  type IdpHandoff,
  type RequestRole,
  type SignInPhase,
} from './sign-in-write-roles.ts'

export type { SignInStepIntent } from './sign-in-step.ts'
export type { SignInAnswer, SignInDelivery } from './sign-in-write-surface.ts'

/**
 * `reason`: why it may not leave. `lostSignIn`: the same when the refused write may have been the sign-in itself, or null
 * when it was not. `evidence`: the page sent it after a secret left, so its headers may hold the session. `makesNothing`: as in
 * {@link SecretAtProvider.makesNothing}.
 */
interface SignInRefusal {
  readonly kind: 'refuse'
  readonly reason: string
  readonly lostSignIn: string | null
  readonly evidence: boolean
  readonly makesNothing: boolean
}
export type SignInRequestRuling = { readonly kind: 'continue' } | SignInRefusal
export type SignInAnswerRuling =
  | { readonly kind: 'continue' }
  /** Following it would repeat the write elsewhere. */
  | { readonly kind: 'veto'; readonly reason: string }

const CONTINUE = { kind: 'continue' } as const
const STILL_WAITING = 'an earlier write was still under way when the step ended'
const STEP_OVER = 'the sign-in step was already over'
const NO_STEP = 'no sign-in step was under way'
const NO_TOKENS = { idTokens: [], refreshTokens: [] } as const
const FROM_IDP = 'its headers carried a value an identity provider had given'

/** Whose authority the browser may hold; it only ever grows. */
type AuthCausalEpoch = 'anonymous' | 'idp_active' | 'secret_committed'
const EPOCHS: readonly AuthCausalEpoch[] = ['anonymous', 'idp_active', 'secret_committed']

/** What a step tells the host that drives it, and what the host tells the step. */
export interface SignInStepHandle {
  /** Aborted once the step admits no more writes. */
  readonly over: AbortSignal
  /** Aborted once a write was refused after an identity provider answered the secret: the page may wait for it for good. */
  readonly stopped: AbortSignal
  /** Called right before the host presses the control that submits the step. */
  press(): void
}

/** The writes of ONE scripted sign-in: its driver says what it does, the CDP gate and the proxy ask. */
export class SignInCustodyGate {
  readonly #policy: { readonly allowLocalLab: boolean }
  #phase: SignInPhase = { kind: 'unattested' }
  #epoch: AuthCausalEpoch = 'anonymous'
  #handoff: IdpHandoff = { kind: 'none' }
  readonly #provider = new SecretAtProvider()
  /** The sign-in's page is on an origin that is not the app's. */
  #away = false
  #wrote = false
  /** How often what the host typed in the step under way has left. */
  #typedSent = 0
  /** Values the browser had sent before anything gave them: no answer issued those. */
  readonly #sent = new Set<string>()
  readonly #opening = new AccountOpening()
  /** What the app's own sign-in service in the lab gave the page. */
  readonly #accountService = new AccountServiceTokens()
  /** The proof the host typed into the lab's own sign-in page. */
  readonly proof = new LabIdpProofCustody()
  /** Values an identity provider or a URL fragment gave the page. */
  readonly #fromIdp = new Set<string>()
  /** Values the app's answers to writes that committed nothing gave it. Reads are left out: a CSRF token is no session. */
  readonly #fromApp = new Set<string>()
  readonly #dispatched = new Map<string, Dispatched>()
  /** How the writes to the app ended so far. One without an answer decides it: the app may have it, and apply it at any time. */
  #ended: SignInEnd = 'answered'
  /** Resolved, and replaced, whenever what a held request waits for may have changed. */
  #changed = Promise.withResolvers<void>()

  constructor(policy: { readonly allowLocalLab: boolean }) {
    this.#policy = policy
  }

  /**
   * Run `action`, one sign-in step of the host, and then wait up to `drainMs` for the answers still due, so that none of
   * them reaches the next step's page. An answer later than that belongs to no step.
   */
  async withSubmit<T>(
    intent: SignInStepIntent,
    drainMs: number,
    action: (step: SignInStepHandle) => Promise<T>,
  ): Promise<T> {
    this.#assertSigningIn()
    const step: HostStep = {
      ...{ kind: 'submitting', intent },
      ...{ over: new AbortController(), stopped: new AbortController() },
      ...{ latch: { kind: 'open' }, press: 'awaited', wroteSincePress: false },
      ...{ wrote: false, wroteUncommitted: false, spent: false, closing: false },
    }
    this.#phase = step
    this.#provider.forget()
    this.#accountService.typing(intent)
    const press = (): void => {
      if (step.press === 'awaited') step.press = 'pressed'
    }
    try {
      const result = await action({ over: step.over.signal, stopped: step.stopped.signal, press })
      await this.#drain(step, drainMs)
      return result
    } finally {
      this.#end(step, step.wrote ? null : STEP_OVER)
    }
  }

  async #drain(step: HostStep, drainMs: number): Promise<void> {
    step.closing = true
    this.#wake()
    const deadline = AbortSignal.timeout(drainMs)
    const late = new Promise<void>(resolve =>
      deadline.addEventListener('abort', () => resolve(), { once: true }),
    )
    const due = () => [...this.#dispatched.values()].some(sent => sent.step === step && toApp(sent))
    while (this.#phase === step && due() && !deadline.aborted)
      await Promise.race([this.#changed.promise, late])
  }

  /** What is on its way to the app, whichever step it left in: it may still be waiting for a connection. */
  #underWay(): RequestRole['kind'][] {
    return [...this.#dispatched.values()]
      .filter(sent => toApp(sent) && !sent.answered)
      .map(({ role }) => role.kind)
  }

  /** The sign-in completed: from here on the page writes nothing, a write still held included. */
  markSignedIn(): void {
    this.#assertSigningIn()
    const ended = this.#phase
    this.#phase = { kind: 'signed_in' }
    if (ended.kind === 'submitting') this.#release(ended)
    else this.#wake()
  }

  /** Settles once no write to the app is under way, with how they ended. After {@link markSignedIn} none follows. */
  async writesEnded(): Promise<SignInEnd> {
    while (this.#underWay().length > 0) await this.#changed.promise
    return this.#ended
  }

  /** Only a completed sign-in on a local lab is handed to the operator's command. */
  beginOperatorStep(): void {
    if (!this.#policy.allowLocalLab)
      throw new Error('Only a local-lab persona may use its signed-in page for an operator step.')
    if (this.#phase.kind !== 'signed_in')
      throw new Error(`An operator step follows a completed sign-in, not "${this.#phase.kind}".`)
    this.#phase = { kind: 'operator_step' }
  }

  /** The browser's cookie jar was read and is empty, before its first page opened: what the page writes is nobody's yet. */
  beginAnonymous(): void {
    if (this.#phase.kind !== 'unattested')
      throw new Error(`A sign-in is anonymous only before it starts, not "${this.#phase.kind}".`)
    this.#phase = { kind: 'anonymous' }
  }

  /** Called before the host types a value into the page, whose script may send it at once. */
  beforeTyping(): void {
    this.#endAnonymous()
  }

  #endAnonymous(): void {
    const { kind } = this.#phase
    if (kind === 'anonymous') this.#opening.typingStarts(this.#sent)
    if (kind === 'unattested' || kind === 'anonymous')
      this.#phase = { kind: 'idle', lostSignIn: null }
  }

  /** The proxy sees a plaintext write's method and URL only: it forwards one while some write may leave at all. */
  allowsPlaintextWriteNow(): boolean {
    const { kind } = this.#phase
    const underWay = this.#underWay()
    // One that was let go between the steps may reach the proxy only once the sign-in is over.
    if (underWay.includes('later_hand_off') || underWay.includes('names_user')) return true
    // An anonymous write that was let go may reach the proxy only after the host started typing.
    if (kind === 'idle') return underWay.includes('anonymous')
    return kind !== 'unattested' && kind !== 'signed_in'
  }

  /** The page's URL, read as it navigates: an implicit grant puts the token behind the `#`. */
  observeFragment(fragment: string): void {
    this.#index(this.#fromIdp, fragmentValues(fragment))
  }

  /** Whether the page stands at a write refused here after an identity provider answered, without an error, what the host typed last. */
  stoppedAfterProvider(): boolean {
    return this.#provider.stopped
  }

  /** Whether the page has not come back to the app since an identity provider answered, without an error, what the host typed last. */
  standsAtProvider(): boolean {
    return this.#provider.answered && this.#away
  }

  /**
   * Whether an identity provider first gave one of `values` when it answered what the host typed last, or after that. When
   * they are what the app's session holds, that answer was a yes.
   */
  cameWithProviderYes(values: readonly string[]): boolean {
    return this.#provider.gaveAny(values)
  }

  #noteStopped(): void {
    if (!this.#provider.answered) return
    this.#provider.stands(true)
    if (this.#phase.kind === 'submitting') this.#phase.stopped.abort()
  }

  #isOver(): boolean {
    return this.#phase.kind === 'signed_in' || this.#phase.kind === 'operator_step'
  }

  #assertSigningIn(): void {
    if (this.#isOver())
      throw new Error(`The sign-in is over ("${this.#phase.kind}"): it submits nothing more.`)
  }

  /** Ends `step` alone: a late answer to an earlier step's write leaves the current one as it is. */
  #end(step: HostStep, lostSignIn: string | null): void {
    if (this.#phase === step) this.#phase = { kind: 'idle', lostSignIn }
    this.#release(step)
  }

  #release(step: HostStep): void {
    step.over.abort()
    this.#wake()
  }

  #wake(): void {
    const { resolve } = this.#changed
    this.#changed = Promise.withResolvers<void>()
    resolve()
  }

  #reach(epoch: AuthCausalEpoch): void {
    if (EPOCHS.indexOf(epoch) > EPOCHS.indexOf(this.#epoch)) this.#epoch = epoch
    this.#endAnonymous()
    this.#opening.close()
  }

  #index(into: Set<string>, values: readonly string[]): void {
    for (const value of values) if (!this.#sent.has(value)) into.add(value)
  }

  #dispatch(request: SignInRequest, step: HostStep | null, role: RequestRole): SignInRequestRuling {
    const opaque = request.body.kind === 'opaque_stream'
    this.#opening.leaves(role, step)
    this.#dispatched.set(request.id, { step, role, opaque, answered: false })
    return this.#pass(request)
  }

  /** Whether any write was let go, whoever's it was: it may have changed something. */
  wroteAnything(): boolean {
    return this.#wrote
  }

  /** Whether what the host typed leaves again after this call: a page that sends it got past everything refused before. */
  typedLeavesLater(): () => boolean {
    const before = this.#typedSent
    return () => this.#typedSent > before
  }

  /** Whether `request` may leave now; a held one is answered once it may, or never may. */
  async onBeforeRequest(request: SignInRequest): Promise<SignInRequestRuling> {
    const read = isReplaySafeReadMethod(request.method)
    const ruling = await this.#rule(request, read)
    if (ruling.kind === 'refuse') return ruling
    if (!read && !this.#accountService.readsData(request)) this.#wrote = true
    const step = this.#phase
    if (step.kind === 'submitting' && carriesTyped(request, step)) this.#typedSent += 1
    return ruling
  }

  async #rule(request: SignInRequest, read: boolean): Promise<SignInRequestRuling> {
    if (request.target === 'page_navigation') this.#observeNavigation(request, read)
    // A fragment arrives with the navigation, before any script of the page it opens.
    if (request.target === 'page_navigation' || request.target === 'foreign_navigation')
      this.observeFragment(request.url.hash)
    const kept = this.proof.admit(request)
    if (kept !== null) return this.#refuse(kept.isSignIn ? kept.reason : null, kept.reason)
    if (request.destination === 'idp' || request.destination === 'other') {
      const leak = this.#accountService.leakIn(request)
      if (leak !== null) return this.#refuse(null, leak)
    }
    switch (request.destination) {
      case 'idp':
        return this.#toIdentityProvider(request, read)
      case 'account_service':
        return this.#toAccountService(request)
      case 'other':
        return CONTINUE
      case 'exact':
        return read ? await this.#read(request) : await this.#writeOrStop(request)
      default:
        return assertNever(request.destination)
    }
  }

  /** Where the sign-in's own page goes, redirect hops included. */
  #observeNavigation(request: SignInRequest, read: boolean): void {
    const returning = this.#away
    this.#away = request.destination !== 'exact'
    if (this.#away || !read) return
    this.#provider.stands(false)
    const step = this.#phase
    // Another page is not the one that lost its sign-in; a refused form submit is, and leaves its page where it was.
    if (step.kind === 'idle') this.#phase = { kind: 'idle', lostSignIn: null }
    // What the page wrote since the press is behind it. Back from an identity provider, it may still have to post.
    if (step.kind === 'submitting' && step.wroteSincePress && !returning) this.#end(step, null)
  }

  /** The one sign-in at the app's own service, and its reads. What stands where in them, the lab's route judges. */
  #toAccountService(request: SignInRequest): SignInRequestRuling {
    const step = this.#phase.kind === 'submitting' ? this.#phase : null
    const refuse = (reason: string) => this.#refuse(step === null ? null : reason, reason)
    const ofData = asksFirestore(request.url)
    const signed = credentialHeaderLines(request).find(
      ([name]) => !ofData || name !== 'authorization',
    )
    if (signed !== undefined) return refuse(signedWith(signed[0]))
    const call = ofData ? null : firebaseCallOf(request.method, request.url)
    const why = ofData
      ? this.#accountService.refusedAsData(request, this.#isOver())
      : call === null
        ? refusedFirebaseCall(request.url)
        : null
    if (why !== null) return refuse(why)
    if (request.target !== 'subresource')
      return refuse("no script of the app's own pages asked for it")
    if (call === 'renewal') return this.#dispatch(request, null, { kind: 'renewal' })
    if (call !== 'password_sign_in') return this.#pass(request)
    if (step === null || step.closing) return refuse(step === null ? NO_STEP : STEP_OVER)
    if (step.intent.kind !== 'secret' || !carriesTyped(request, step))
      return refuse('it did not carry the password Kovo had typed in this step')
    this.#reach('idp_active')
    this.#accountService.ask(step.intent.account)
    return this.#dispatch(request, step, { kind: 'account_service' })
  }

  /** What ends `request` while it is under way: the sign-in at the app's own service goes with the step it left in. */
  endsWith({ id }: SignInRequest): readonly AbortSignal[] {
    const sent = this.#dispatched.get(id)
    return sent?.role.kind === 'account_service' && sent.step ? [sent.step.over.signal] : []
  }

  /** Whether the app took a hand-off of its own sign-in service: the page may send another one. */
  handedOver(): boolean {
    return this.#accountService.taken
  }

  /** The tokens the app's own sign-in service in the lab gave. */
  serviceTokens(): readonly string[] {
    return this.#accountService.given()
  }

  /** What the host typed in the step under way, when that is a password. */
  typedPassword(): { readonly password: string; readonly account: string } | null {
    if (this.#phase.kind !== 'submitting' || this.#phase.intent.kind !== 'secret') return null
    const { typed, account } = this.#phase.intent
    return { password: typed, account }
  }

  /** A page that only loads a provider's script is nobody yet: what counts is a write, or going there. */
  #toIdentityProvider(request: SignInRequest, read: boolean): SignInRequestRuling {
    if (this.#accountService.asked)
      return read ? this.#pass(request) : this.#refuse(null, ACCOUNT_SERVICE_ASKED)
    const step = this.#phase.kind === 'submitting' ? this.#phase : null
    if (!read || request.target === 'page_navigation') {
      this.#reach('idp_active')
      this.#handoff = { kind: 'open', signedIn: false }
    }
    const spends = !read && step !== null && carriesTyped(request, step)
    return this.#dispatch(request, step, { kind: 'identity_provider', spends })
  }

  /**
   * A read passes in every phase. One that carries the typed secret signs in like a write, and so does the host opening
   * the mailed link or pressing the button behind it; an account name does not.
   */
  async #read(request: SignInRequest): Promise<SignInRequestRuling> {
    for (let held = false; ; held = true) {
      const step = this.#phase
      if (held && (step.kind !== 'submitting' || step.closing)) return this.#refuse(STILL_WAITING)
      if (step.kind !== 'submitting' || step.intent.kind === 'identifier')
        return this.#pass(request)
      const opens = followsMailedLink(request, step)
      if (!opens && !carriesTyped(request, step)) return this.#pass(request)
      if (this.#underWay().length === 0) {
        if (opens) {
          step.press = 'navigated'
          step.wrote = true
        }
        const by = opens ? 'host_navigation' : 'typed_value'
        return this.#dispatch(request, step, { kind: 'commit', by })
      }
      await this.#changed.promise
    }
  }

  #pass(request: SignInRequest): SignInRequestRuling {
    for (const value of [...headerCarriedValues(request), ...request.carried]) this.#sent.add(value)
    return CONTINUE
  }

  /** Whether `request` hands over the password or code the host typed in the step under way. */
  carriesSecret(request: SignInRequest): boolean {
    const step = this.#phase
    if (step.kind !== 'submitting') return false
    const { kind } = step.intent
    return (kind === 'secret' || kind === 'mfa') && carriesTyped(request, step)
  }

  async #writeOrStop(request: SignInRequest): Promise<SignInRequestRuling> {
    const ruling = await this.#write(request)
    if (ruling.kind !== 'refuse') return ruling
    this.#noteStopped()
    return { ...ruling, makesNothing: this.#provider.makesNothing(request) }
  }

  async #write(request: SignInRequest): Promise<SignInRequestRuling> {
    /** Why this one is lost if its step ends now: it is the sign-in, held only for a write that is not. */
    let waiting: string | null = null
    for (;;) {
      const phase = this.#phase
      // Nothing attests a frame's or a popup's navigation to be the page's own, and a script of another site's frame is not.
      if (
        request.method === '' ||
        request.target === 'foreign_navigation' ||
        request.target === 'foreign_script'
      )
        return this.#refuse(null, NOT_BY_ITS_PAGE)
      if (phase.kind === 'idle' || phase.kind === 'submitting') {
        const after = this.#accountService.afterHandOff(request)
        if (after.kind === 'refused') {
          const free =
            phase.kind === 'idle' ? phase.lostSignIn === null : phase.closing && phase.wrote
          return this.#refuse(free ? null : after.reason, after.reason)
        }
        // The first token is the commit of the step under way, whatever the page said of its user before.
        const commits =
          after.kind === 'other' &&
          after.what === 'token' &&
          phase.kind === 'submitting' &&
          !phase.closing
        if (after.kind !== 'first' && !commits) {
          const kind = after.what === 'user' ? 'names_user' : 'later_hand_off'
          // It takes the cookies of its own time along, as a commit does.
          if (this.#before(kind).length === 0) {
            this.#accountService.handingOver(request)
            return this.#dispatch(request, null, { kind })
          }
          await this.#changed.promise
          continue
        }
      }
      switch (phase.kind) {
        case 'anonymous':
          return this.#writeAnonymously(request)
        case 'unattested':
          return this.#refuse(waiting)
        case 'idle':
          return this.#refuse(waiting ?? phase.lostSignIn)
        case 'signed_in':
          return this.#refuse(null, 'the sign-in was over')
        case 'operator_step':
          return CONTINUE
        case 'submitting':
          break
        default:
          return assertNever(phase)
      }
      if (phase.closing)
        return this.#refuse(waiting ?? (phase.wrote ? null : STEP_OVER), waiting ?? STEP_OVER)
      const ruled = this.#judge(request, phase)
      if (ruled.kind === 'refuse') return ruled
      const before = this.#before(ruled.kind)
      if (before.length > 0) {
        waiting = ruled.kind === 'commit' && !before.includes('commit') ? STILL_WAITING : null
        await this.#changed.promise
        continue
      }
      phase.wrote = true
      if (ruled.kind === 'uncommitted') phase.wroteUncommitted = true
      if (phase.press !== 'awaited' && ruled.kind !== 'names_user') phase.wroteSincePress = true
      if (ruled.kind === 'commit' && ruled.by === 'host_navigation') phase.press = 'navigated'
      if (ruled.kind === 'commit' && ruled.by === 'idp_handoff') this.#handoff = { kind: 'used' }
      if (this.#accountService.asked) this.#accountService.handingOver(request)
      return this.#dispatch(request, phase, ruled)
    }
  }

  /** What a write of `kind` waits for: all that is under way, but a token for no call that only names its user. */
  #before(kind: RequestRole['kind']): RequestRole['kind'][] {
    const waits = kind === 'names_user' || !this.#accountService.asked
    return this.#underWay().filter(sent => waits || sent !== 'names_user')
  }

  /** Nobody's write, unless it is signed. What its answer gives is nobody's either, like what a read gives. */
  #writeAnonymously(request: SignInRequest): SignInRequestRuling {
    if (request.target !== 'subresource')
      return this.#refuse(null, 'the page submitted a form that Kovo had not pressed')
    const [signed] = credentialHeaderLines(request)
    if (signed !== undefined) return this.#refuse(null, signedWith(signed[0]))
    if (this.#headersCarry(request, this.#fromIdp)) return this.#refuse(null, FROM_IDP)
    return this.#dispatch(request, null, { kind: 'anonymous' })
  }

  #headersCarry(request: SignInRequest, given: ReadonlySet<string>): boolean {
    return headerCarriedValues(request)
      .flatMap(carriedForms)
      .some(value => given.has(value))
  }

  #refuse(lostSignIn: string | null, reason = lostSignIn ?? NO_STEP): SignInRefusal {
    const evidence = this.#epoch !== 'anonymous' || this.#fromApp.size > 0
    return { kind: 'refuse', reason, lostSignIn, evidence, makesNothing: false }
  }

  /** What `request` is to the step as things stand, or why it may not leave. */
  #judge(
    request: SignInRequest,
    step: HostStep,
  ):
    | Extract<RequestRole, { kind: 'commit' | 'uncommitted' | 'opening' | 'names_user' }>
    | SignInRefusal {
    // The link signs in, and no write of the page it is opened from does.
    if (step.intent.kind === 'mailed_link')
      return this.#refuse(null, 'only the mailed link signs this account in')
    const behindLink = step.intent.kind === 'mailed_link_button'
    if (behindLink && step.press === 'awaited')
      return this.#refuse(null, 'Kovo had not pressed the button of the page yet')
    const typed = carriesTyped(request, step)
    const signed = credentialHeaderLines(request).find(
      line => !(typed && signsWithTyped(line[1], step.intent)) && !this.#accountService.signs(line),
    )
    if (signed) return this.#refuse(signedWith(signed[0]))
    if (this.#accountService.asked) {
      const handOff = this.#accountService.asHandOff(request)
      if (handOff.kind === 'refused') return this.#refuse(handOff.reason)
      return handOff.kind === 'user'
        ? { kind: 'names_user' }
        : { kind: 'commit', by: 'idp_handoff' }
    }
    // The secret itself says more than any other value beside it.
    if (typed) return { kind: 'commit', by: 'typed_value' }
    if (this.#headersCarry(request, this.#fromIdp)) return this.#refuse(FROM_IDP)
    if (this.#headersCarry(request, this.#fromApp))
      return this.#refuse('its headers carried a value an earlier answer had given')
    if (step.press === 'pressed' && request.target === 'page_navigation')
      return { kind: 'commit', by: 'host_navigation' }
    const withCookies = cookieValues(request).length > 0
    if (this.#handoff.kind === 'open') {
      const given = [...request.carried].some(value => this.#fromIdp.has(value))
      if (given || request.target === 'page_navigation')
        return { kind: 'commit', by: 'idp_handoff' }
      if (this.#handoff.signedIn && withCookies)
        return this.#refuse('the way back from the identity provider had already set a cookie')
      // Nobody saw what the provider gave, so this may be it.
      if (this.#fromIdp.size === 0) return { kind: 'commit', by: 'idp_handoff' }
    }
    // The answer to the link itself was no sign-in when its page has a button for that.
    if (step.intent.kind === 'mfa' || (this.#epoch === 'secret_committed' && !behindLink))
      return this.#refuse('Kovo had already typed a secret, and it did not carry the next one')
    if ([...request.carried].flatMap(carriedForms).some(value => this.#fromApp.has(value)))
      return this.#refuse('its URL or body carried a value an earlier answer had given')
    if (step.latch.kind === 'refuse_all') return this.#refuse(step.latch.reason)
    if (step.latch.kind === 'refuse_with_cookies' && withCookies)
      return this.#refuse('an earlier answer had set a cookie, and it did not carry what was typed')
    if (this.#opening.isOpening(request, step)) return { kind: 'opening' }
    if (step.wroteUncommitted)
      return this.#refuse(
        'another write had already left in this step, and neither carried what was typed',
      )
    if (!this.#opening.isFollowedBy(request, step))
      return this.#refuse(
        'the page had asked about the account first, and it neither named it nor carried what that gave',
      )
    return { kind: 'uncommitted' }
  }

  /** Whether the answer to `request` must be read before the page has it. */
  inspects(request: SignInRequest): 'nothing' | 'cookies' | 'everything' {
    const sent = this.#dispatched.get(request.id)
    if (this.#isOver()) return 'nothing'
    if (sent?.role.kind === 'identity_provider') return 'everything'
    const learns = sent?.role.kind === 'uncommitted' || sent?.role.kind === 'opening'
    if (learns && this.#phase === sent.step) return 'everything'
    const back = request.destination === 'exact' && this.#handoff.kind === 'open'
    return sent === undefined && back ? 'cookies' : 'nothing'
  }

  /** The app never answered `request`, whatever the page is told: Kovo's proxy answers in its place when a connection breaks. */
  onNoAppAnswer(request: SignInRequest): void {
    this.#accountService.handedOver(request, null)
    const sent = this.#dispatched.get(request.id)
    if (sent !== undefined && toApp(sent) && !sent.answered) this.#ended = 'unknown'
  }

  /** The answer to `request` has begun: it no longer waits for a connection, however long its body takes to read. */
  onAnswerHead(request: SignInRequest): void {
    const sent = this.#dispatched.get(request.id)
    // The answer to a commit is ruled on at once, and what it holds goes by that ruling.
    if (sent === undefined || sent.role.kind === 'commit') return
    sent.answered = true
    this.#wake()
  }

  /** The answer to `request` is here and the page does not have it: what it changes, and whether the page may. */
  onBeforeResponse(request: SignInRequest, answer: SignInAnswer): SignInAnswerRuling {
    if (answer.kind === 'lost') this.onNoAppAnswer(request)
    const sent = this.#dispatched.get(request.id)
    this.#dispatched.delete(request.id)
    const step = sent !== undefined && this.#phase === sent.step ? sent.step : null
    if (answer.kind === 'answered') this.#accountService.handedOver(request, answer.status)
    if (answer.kind === 'lost') {
      if (step !== null && sent?.role.kind === 'commit')
        step.latch = { kind: 'refuse_all', reason: 'the answer to the sign-in never came' }
      this.#wake()
      return CONTINUE
    }
    const { status, redirect, delivery } = answer
    const repeats =
      !isReplaySafeReadMethod(request.method) &&
      redirect !== null &&
      repeatsWrite(request.method, status)
    if (sent === undefined) {
      const signsIn =
        delivery.kind === 'unreadable' || (delivery.kind === 'read' && delivery.setsCookie)
      if (signsIn && this.#handoff.kind === 'open') {
        this.#handoff = { kind: 'open', signedIn: true }
        this.#provider.mayHoldOther()
      }
    } else this.#learn(sent, step, answer)
    this.#wake()
    // The operator's own page may write at will (`#write`), so the hop a redirect repeats is admitted all the same.
    if (!repeats || this.#phase.kind === 'operator_step') return CONTINUE
    const { origin, pathname } = redirect.url
    return {
      kind: 'veto',
      reason: `a ${status} would have repeated the write at ${origin}${pathname}`,
    }
  }

  #learn(
    { role, opaque }: Dispatched,
    step: HostStep | null,
    { status, redirect, delivery }: Extract<SignInAnswer, { kind: 'answered' }>,
  ): void {
    switch (role.kind) {
      case 'identity_provider':
        if (role.spends && step !== null && status < 400 && step.intent.kind !== 'identifier')
          this.#provider.accepted()
        if (delivery.kind === 'read') {
          const fresh = delivery.values.filter(value => !this.#fromIdp.has(value))
          this.#provider.gave(fresh.filter(value => !this.#sent.has(value)))
          this.#index(this.#fromIdp, delivery.values)
        } else this.#provider.mayHoldOther()
        if (delivery.kind === 'unreadable' && step !== null)
          step.latch = {
            ...{ kind: 'refuse_all', reason: "an identity provider's answer could not be read" },
          }
        if (role.spends && step !== null && status < 400) step.spent = true
        return
      case 'account_service':
        this.#accountService.answered(
          status >= 400 ? null : delivery.kind === 'tokens' ? delivery : NO_TOKENS,
        )
        if (status >= 400) return
        this.#index(this.#fromIdp, this.#accountService.given())
        this.#handoff = { kind: 'open', signedIn: false }
        if (step !== null) step.spent = true
        return
      case 'renewal':
        if (status >= 400 || delivery.kind !== 'tokens') return
        this.#accountService.renewed(delivery)
        this.#index(this.#fromIdp, this.#accountService.given())
        return
      case 'anonymous':
      case 'later_hand_off':
      case 'names_user':
        return
      case 'opening':
        if (step !== null && delivery.kind === 'read') this.#opening.answered(step, delivery.values)
        return
      case 'uncommitted':
        // A step that is over takes no more notice, and an error signs nobody in.
        if (step === null || status >= 400) return
        if (opaque || delivery.kind !== 'read')
          step.latch = { kind: 'refuse_all', reason: 'an earlier exchange could not be read whole' }
        else {
          this.#index(this.#fromApp, delivery.values)
          if (delivery.setsCookie && step.latch.kind === 'open')
            step.latch = { kind: 'refuse_with_cookies' }
        }
        return
      case 'commit':
        if (status >= 400) {
          if (role.by === 'idp_handoff') this.#handoff = { kind: 'open', signedIn: false }
          return
        }
        if (redirect?.destination === 'idp') return
        // The app answered the sign-in itself.
        this.#provider.forget()
        if (step === null) return
        if (
          step.intent.kind !== 'identifier' &&
          !(step.intent.kind === 'handoff' && role.by === 'host_navigation')
        )
          this.#reach('secret_committed')
        this.#end(step, 'the sign-in had already been answered')
        return
      default:
        assertNever(role)
    }
  }
}
