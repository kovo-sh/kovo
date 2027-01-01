/**
 * Persona-auth `browser_session` credential login: one universal headless-Chromium login for every app, whether
 * the sign-in form is same-origin, identifier-first, or on an allowlisted cross-origin IdP, with optional TOTP.
 * Inputs and submit controls are found by structural affordances (`login-affordances.data.json`), never by visible
 * text, so a localized login page works exactly like an English one. The strategy calls back into
 * `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { PersonaAuthError, PersonaRateLimitedError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  CredentialAuthRequest,
  PersonaAuthStrategyDeps,
} from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { decodeJwtPayload } from './auth-credential-codec.ts'
import {
  passwordLoginCadence,
  type SecondSignInNeeded,
  type SignedIn,
} from './browser-login-session.ts'
import { hasLabFirebase, isLabFirebaseOrigin } from '../egress/lab-firebase-service.ts'
import { asksFirestore } from '../egress/lab-firestore-service.ts'
import { openSignInBrowser, type SignInBrowser } from './sign-in-browser.ts'
import { isMailSignIn, type PersonaLoginConfig } from '../../../domain.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { chooseSubmitControl, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { hiddenValues, hideValues, isAnswered, logDerivedSignIn } from './login-observation.ts'
import { isOriginInScope } from './persona-auth-cookies.ts'
import { unreadPlanesNote } from './context-storage-state.ts'
import { broughtSession, SignInHoldings, type Held } from './sign-in-holdings.ts'
import { detectInteractiveProxyResponseError } from './browser-session-auth-interactive.ts'
import { isLabCredentialOrigin } from './auth-origin-policy.ts'
import { assertNoDroppedSecureCookie } from './dropped-secure-cookie.ts'
import type { SignInPass } from './issued-session-custody.ts'
import { issuedSessionHeaders } from './issued-session-headers.ts'
import {
  assertPersonalCredentials,
  candidateHeaders,
  candidateValues,
  settleSessionHeaders,
  UnprovenSessionHeadersError,
  unprovenHeadersMessage,
} from './session-header-settlement.ts'
import {
  firstReached,
  eitherShown,
  isEmptied,
  isRenderedInput,
  isShown,
  loginFieldSelector,
  OTP_INPUT,
  SSO_HANDOFF_LINK,
  type Sought,
  type StepWait,
} from './sign-in-fields.ts'
import { signedInPageGets } from './signed-in-page-gets.ts'
import { accountAnswers } from './account-answers.ts'
import { deriveSignInOperation } from './observed-sign-in-operation.ts'
import type { SignInStepHandle, SignInStepIntent } from './form-login-write-guard.ts'
import { createSignInBlockRecorder, unopenedPage } from './sign-in-blocked-requests.ts'
import { describeSignInFailure } from './sign-in-failure.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import { failedOpening, pageOpening } from './sign-in-observation.ts'
import type { SignInResponder, SignInStep } from './sign-in-seen.ts'
import { signInFactorCode, type SignInFactorRun } from './factor-custody.ts'
import {
  awaitMailedSecret,
  mailedSecrets,
  NO_LAB_MAIL,
  oneTimeSecrets,
  refusedMailMessage,
  type MailedSecret,
} from './sign-in-mail.ts'
import { defaultTotpStepAt, parseTotpSeed } from './totp.ts'
import {
  answerLabIdp,
  assertTakesAccount,
  hasLabIdp,
  LAB_IDP_FORM,
  labIdpRequest,
  labIdpShown,
  signInProviderOrigin,
  signInThrough,
} from './lab-idp-sign-in.ts'
import { reachSignInProvider } from './provider-control.ts'
import { reachSignInForm } from './sign-in-form-control.ts'
import { failedReturn } from './sign-in-return.ts'
import { SignInNetwork } from './sign-in-network-change.ts'
import { mailFormOn, mailNotRequested, SignInForms, type Typing } from './sign-in-mail-form.ts'
import { openMailedLink } from './sign-in-mailed-link.ts'
import type { PageJudge } from './sign-in-on-page.ts'
import {
  accountTyping,
  asksAddressAgain,
  assertDeclaredField,
  noFormOn,
  pressHandOff,
  signInPageByPage,
  typeAndSendCode,
} from './sign-in-page-steps.ts'
import { answerToPress, prepareSubmit, type SubmitCovering } from './sign-in-submit.ts'
import {
  askedAgain,
  NoSessionError,
  provenSignIn,
  refusalCode,
  signInByHand,
  withCode,
  type SoFar,
} from './sign-in-proof.ts'
import { openSignedInAtProvider } from './provider-session.ts'
import { keepSignedInPage } from './signed-in-page.ts'
import { heldAfter, readSignedIn, sessionHeld, SignedInSession } from './signed-in-session.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/**
 * The one browser of the sign-in now: the search for a provider's control opens a fresh one for each control it follows. A closed
 * one stays here until the next one is open: a failure is described by it. `wroteBefore`: a write left in one before it.
 */
type Browsing =
  | { readonly kind: 'none' }
  | { readonly kind: 'opened'; readonly browser: SignInBrowser; readonly wroteBefore: boolean }

/** What the page got of the account's secret. `before`: what the browser held right before Kovo first typed the password. */
type Given =
  | { readonly kind: 'nothing' }
  | { readonly kind: 'password_typed'; readonly before: Held }
  | { readonly kind: 'password_pressed'; readonly before: Held }
  | { readonly kind: 'mailed'; readonly secret: MailedSecret }

/**
 * Universal browser credential login through the persona's origin allowlist plus the lab sign-in identity providers
 * the host registered for it (`labSignIn`: navigate and submit only, never a credential origin), answering a one-time
 * code step from the persona's TOTP seed or the provider's development test code. Every navigation/subresource is
 * origin-guarded and DNS-pinned.
 * Without a configured `loginUrl` the login page is the app root (`<targetOrigin>/`): an app signing in elsewhere
 * sets `loginUrl` (`kovo persona add --login-url`); Kovo never guesses sign-in paths.
 *
 * Only the first `pass` may ask for a second sign-in (`sign-in-pair.ts`, the one caller); it then stores nothing and
 * leaves `afterSignIn` to the sign-in that finishes.
 */
export function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  pass: Extract<SignInPass, { kind: 'second' }>,
  factorRun: SignInFactorRun,
): Promise<SignedIn>
export function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  pass: SignInPass,
  factorRun: SignInFactorRun,
): Promise<SignedIn | SecondSignInNeeded>
export async function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  pass: SignInPass,
  /** The run whose spent-step record this sign-in's TOTP code joins (`factor-custody.ts`). */
  factorRun: SignInFactorRun,
): Promise<SignedIn | SecondSignInNeeded> {
  const { persona, config, email, password, targetOrigin, plaintext, signal, tenantId } = request
  const { signIn: labSignIn, afterSignIn, persist } = request
  deps.killSwitch.assertAllowed(tenantId)
  if (signal?.aborted) {
    throw signal.reason instanceof Error
      ? signal.reason
      : new PersonaAuthError('AUTH_FAILED', 'Browser login aborted.')
  }
  const ext = config as PersonaLoginConfig & {
    totpSeed?: string
    headers?: Record<string, string>
    postLoginUrl?: string
  }
  const loginUrl = config.loginUrl || `${targetOrigin}/`
  const loginTarget = await deps.assertCredentialTarget(
    loginUrl,
    { allowlist: persona.originAllowlist, plaintext },
    'Browser login URL',
    { requireResolution: false },
  )
  const totpSeed = typeof ext.totpSeed === 'string' ? ext.totpSeed : ''
  if (totpSeed && !parseTotpSeed(totpSeed)) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Persona TOTP seed is not valid base32 or a supported otpauth:// URI.',
    )
  }
  const validatedLoginUrl = loginTarget.url.toString()

  let browsing = { kind: 'none' } as Browsing
  const last = () => (browsing.kind === 'none' ? null : browsing.browser)
  const opened = (): SignInBrowser => {
    if (browsing.kind === 'none') throw new Error('The sign-in has no browser open.')
    return browsing.browser
  }
  const blocks = createSignInBlockRecorder()

  const otpVisible = async (p: AuthBrowserPage): Promise<boolean> =>
    (await p.locator(OTP_INPUT).first().count()) > 0
  // A sign-in that kept no session because the browser dropped a plain-HTTP `Secure` cookie fails with that reason.
  const assertKeptCookies = () => assertNoDroppedSecureCookie(opened(), validatedLoginUrl)
  const emailField = loginFieldSelector(config.emailField, LOGIN_AFFORDANCES.identifier)
  const passwordField = loginFieldSelector(config.passwordField, LOGIN_AFFORDANCES.password)
  // The step a failure happens on, set as each step starts.
  let step: SignInStep = 'open_sign_in'
  let openedPage = blocks.openPage()
  // Every value typed into the page, so the observation can name the app's or IdP's error answer to it.
  const typed: string[] = []
  const wroteAnything = (): boolean =>
    browsing.kind !== 'none' && (browsing.wroteBefore || browsing.browser.writes.wroteAnything())
  const typedSecrets = () => typed.filter(value => value !== email)
  const network = new SignInNetwork(() => typed.length === 0 && !wroteAnything(), typedSecrets)
  // What kept the press of the step under way from its control.
  const covering: SubmitCovering = { cover: null, pressed: null, spentMs: 0 }
  let codeTyped = false
  // The form Kovo last typed the password into, and whether the page then asks for the password without an address.
  const typing: Typing = { into: null }
  let asksWithoutAddress = false
  const byHand = signInByHand(hasLabFirebase(labSignIn.vendorRoutes))
  /** The one rule for what Kovo types or presses in a form: the page that is open by then has to be one that may have it. */
  const takes: PageJudge = url => assertTakesAccount(labSignIn.vendorRoutes, url, responderOf)
  // Submit a step and wait for what the page shows next. A form that only went away may not have posted yet (it reads
  // first, or an identity provider sends the browser back to post), so such a step lasts until the page falls silent.
  // Either way it then waits for the answers still due (`withSubmit`): none may reach the page of the next step. An empty
  // `next`: the page need not show anything in particular.
  const submitStep = async (
    { page: p, activity, writes }: SignInBrowser,
    intent: SignInStepIntent,
    act: (submitting: SignInStepHandle) => Promise<void>,
    next: readonly StepWait[],
  ): Promise<void> => {
    if (!('typed' in intent)) covering.cover = null
    if (intent.kind === 'identifier') activity.begin({ kind: 'account', value: intent.typed })
    else activity.begin(intent.kind === 'mfa' ? { kind: 'exact', value: intent.typed } : null)
    await writes.withSubmit(intent, deps.timeoutMs, async submitting => {
      await act(submitting)
      const pressing = { submitting, activity }
      const reached = await answerToPress(p, covering, next, pressing, deps.timeoutMs)
      if (next.length === 0 || reached?.state === 'hidden' || submitting.stopped.aborted) {
        const untilMs = Date.now() + deps.timeoutMs
        await activity.quiet(submitting.over, deps.timeoutMs)
        // The app's answer may end the step while the page it leads to has yet to come.
        await activity.arrived(containment.signal, Math.max(1, untilMs - Date.now()))
      }
    })
  }
  const isLabFirebase = whenCanonicalOrigin(origin =>
    isLabFirebaseOrigin(labSignIn.vendorRoutes, origin),
  )
  const responderOf = (origin: string): SignInResponder | null => {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return null
    const { policy } = opened()
    if (policy.personaOrigins.has(normalized)) return 'app'
    if (policy.idpOrigins.has(normalized)) return 'identity_provider'
    return isLabFirebase(normalized) ? 'identity_provider' : null
  }

  // Never sent to a faked vendor page; the lab's own Firebase sign-in service gets the password (`lab-firebase-service.ts`).
  const ownSecrets = [password, totpSeed, ...Object.values(ext.headers ?? {})]
  const areFor = !totpSeed && labSignIn.emailCode.kind === 'vendor_test_code' ? 'provider' : 'app'
  const typedCodes = () => typedSecrets().filter(value => value !== password)
  const codes = () => oneTimeSecrets({ codes: typedCodes(), areFor }, mailed())
  const vendorSecrets = () => [...ownSecrets, ...codes()]
  // The app's own token headers, as its signed-in page sent them: candidates until the app's answers prove them.
  const receivesCredentials = whenCanonicalOrigin(origin =>
    isOriginInScope(origin, persona.originAllowlist),
  )
  const candidatesIn = (exchanges: readonly CapturedExchange[]) =>
    issuedSessionHeaders({
      exchanges,
      signIn: { kind: 'typed_credentials', typed },
      issuesSessions: origin => responderOf(origin) !== null,
      receivesCredentials,
    })
  /** Every secret the sign-in handled so far, and what `exchanges` issued. */
  const secretsIn = (exchanges: readonly CapturedExchange[]): string[] => [
    ...ownSecrets,
    ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
    ...candidateValues(candidateHeaders(candidatesIn(exchanges))),
    ...mailedParts(),
    ...(last()?.writes.serviceTokens() ?? []),
    ...(last()?.writes.proof.hidden() ?? []),
  ]
  /** What no address of this sign-in may show, in a message or a log. */
  const hiddenNow = (exchanges: readonly CapturedExchange[]) =>
    hiddenValues(secretsIn(exchanges), typed).everywhere
  const everythingHidden = () => hiddenValues(secretsIn([]), typed)
  /** A text of the page as Kovo may show it. */
  const shown = (text: string): string => {
    const { everywhere, asWords } = everythingHidden()
    return hideValues(text, everywhere, asWords)
  }
  const isApp = (origin: string): boolean => responderOf(origin) === 'app'
  // The mailed link works once and is itself a credential: neither it nor what its token went to is a page to ask for again.
  const isForOnce = (url: string): boolean =>
    mailed()?.kind === 'link' && mailedParts().some(part => url.includes(part))
  const signedInGets = (exchanges: readonly CapturedExchange[]): string[] =>
    signedInPageGets(exchanges, typed).filter(url => !isForOnce(url))
  // The account belongs to the lab's sign-in provider: a password form on the same page is never filled in.
  const provider = isMailSignIn(config.signInVia) ? undefined : config.signInVia
  const viaProvider = provider !== undefined
  // The account has no password: its secret step is the mail the app sends it, a fresh one for each sign-in.
  const mail = labSignIn.emailCode.kind === 'lab_mail' ? labSignIn.emailCode : null
  if (isMailSignIn(config.signInVia) && (mail === null || plaintext !== 'local_lab'))
    throw new PersonaAuthError('AUTH_FAILED', NO_LAB_MAIL)
  let given = { kind: 'nothing' } as Given
  const mailed = () => (given.kind === 'mailed' ? given.secret : null)
  const mailedParts = () => (given.kind === 'mailed' ? mailedSecrets(given.secret) : [])
  // A trip closes the browser at once and stays decisive for this sign-in, even when the switch is reset meanwhile.
  const containment = deps.killSwitch.bindSignal(new AbortController().signal, tenantId)
  const cleanUp = new AsyncDisposableStack()
  // The last one deferred runs first.
  cleanUp.defer(async () => await last()?.close())
  cleanUp.defer(containment.release)
  const assertNotContained = (): void => {
    containment.signal.throwIfAborted()
    deps.killSwitch.assertAllowed(tenantId)
  }
  const assertLive = (): void => {
    assertNotContained()
    signal?.throwIfAborted()
  }
  // Only a kill-switch trip closes the browser: `signal` ends the sign-in at its next check (`assertLive`,
  // `settleSessionHeaders`).
  const openSignInPage = async (): Promise<SignInBrowser> => {
    const wroteBefore = wroteAnything()
    await last()?.close()
    // A page opened again answers for itself, never with the status of the one before it.
    openedPage = blocks.openPage()
    const fresh = await openSignInBrowser({
      ...{ deps, request, vendorSecrets, blocks, signal: containment.signal },
      // What the app's answers issued is read when the sign-in is over: until then, every bearer seen on the wire.
      hidden: () => [...hiddenNow([]), ...(last()?.observer.snapshot().interceptedBearers ?? [])],
      loginUrl: loginTarget.url,
      declaredHeaders: {
        operator: asRawCallerHeaders(ext.headers ?? {}),
        lab: labSignIn.publicHeaders,
      },
    })
    browsing = { kind: 'opened', browser: fresh, wroteBefore }
    network.attach(fresh.context, fresh.observer.observeNetworkChange)
    const navRes = await fresh.page
      .goto(validatedLoginUrl, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs })
      .catch((error: unknown) => {
        openedPage(failedOpening(error))
        throw error
      })
    openedPage(pageOpening(navRes))
    // An egress-gateway denial (`x-kovo-egress-denied`) is the login failure itself, never a page without inputs.
    const egressDenial = await detectInteractiveProxyResponseError(navRes, validatedLoginUrl)
    if (egressDenial) throw new PersonaAuthError('AUTH_FAILED', egressDenial)
    return fresh
  }
  const providerSearch = {
    ...{ loginUrl: validatedLoginUrl, timeoutMs: deps.timeoutMs, blocks, openSignInPage },
    signIn: signInThrough(labSignIn, provider),
    assertLive: () => {
      assertLive()
      if (network.opensAgain()) throw new Error('The sign-in page has to be opened again.')
    },
  }
  try {
    const [emailSelector, passwordSelector] = [emailField.selector, passwordField.selector]
    // Each step waits for what the page renders next (a client-rendered sign-in form appears after load), bounded by
    // the sign-in step budget (`deps.timeoutMs`); a page that never renders it fails at that step.
    const renders = (selector: string) => ({ selector, state: 'visible' as const })
    // A lab with Kovo's fake sign-in provider: its page is one more way a sign-in starts (`lab-idp-sign-in.ts`).
    // Only the providers this account may be sent to: the page of another one is none to answer.
    const { vendorRoutes } = providerSearch.signIn
    const labIdp = hasLabIdp(vendorRoutes)
    const onLabIdp = (what: 'form' | 'none') => labIdpShown(() => opened().page, vendorRoutes, what)
    const signInInputs = [
      renders(emailSelector),
      renders(passwordSelector),
      ...(labIdp ? [renders(LAB_IDP_FORM), onLabIdp('none')] : []),
    ]
    const hasCredentialInput = async (p: AuthBrowserPage): Promise<boolean> =>
      (await p.locator(emailSelector).first().count()) > 0 ||
      (await p.locator(passwordSelector).first().count()) > 0
    // In such a lab the hand-off may also be the page's one submit button (a "continue with the provider" form).
    const continueButton = async (p: AuthBrowserPage) => {
      if (!labIdp || (await hasCredentialInput(p))) return null
      const only = await chooseSubmitControl(p, LOGIN_AFFORDANCES.submitControls)
      return only.kind === 'click' && atLabIdp(p) === null ? only.control : null
    }
    const noForm = noFormOn(validatedLoginUrl, mail === null ? 'password' : 'mail')
    const atLabIdp = (p: AuthBrowserPage) => labIdpRequest(vendorRoutes, p.url())
    const reachForm = async (landed: SignInBrowser) => {
      const reached = await reachSignInForm(landed, {
        ...{ ...providerSearch, identifier: emailSelector, password: passwordSelector },
        ...{ noForm, byHand },
        ...{ typesPassword: mail === null, pressesControls: plaintext === 'local_lab' },
        pageLost: network.pageLost(),
        starts: [...signInInputs, renders(SSO_HANDOFF_LINK)],
        handOff: labIdp
          ? { kind: 'one_button', shown: async p => (await continueButton(p)) !== null }
          : { kind: 'none' },
      })
      const { page } = reached.tab
      // A page with no credential inputs that links into an authorization endpoint is an SSO hand-off; a page that
      // already renders a login form is never derailed into a side IdP link, such as a social sign-in button (an account
      // that signs in there says so: `signInVia`).
      if (network.opensAgain() || atLabIdp(page) !== null || (await hasCredentialInput(page)))
        return reached
      const ssoLink = page.locator(SSO_HANDOFF_LINK).first()
      const handOff = (await ssoLink.count()) > 0 ? ssoLink : await continueButton(page)
      if (handOff === null) return reached
      const go = (submitting: SignInStepHandle): Promise<void> =>
        pressHandOff(page, handOff, { shown, ledOn: () => atLabIdp(page) !== null }, submitting)
      await submitStep(reached.tab, { kind: 'handoff' }, go, signInInputs)
      return reached
    }
    const { tab: signInBrowser, by } = await network.whileItHolds(
      async () => {
        step = 'open_sign_in'
        const landed = await openSignInPage()
        if (!viaProvider) return await reachForm(landed)
        step = 'provider_control'
        const tab = await reachSignInProvider(landed, providerSearch, signInInputs)
        return { tab, by: 'itself' as const }
      },
      () => {
        blocks.startOver()
        assertLive()
      },
    )
    // Then Escape would close the form again.
    const formPressedOpen = by === 'pressed'
    const { fill, typeCode } = accountTyping({
      ...{ page: () => opened().page, takes, shown: text => shown(text) },
      assertLive: () => assertNotContained(),
      formPressedOpen: () => formPressedOpen,
      onTyping: (value, how) => {
        const { writes, observer } = opened()
        writes.beforeTyping()
        observer.observeTyping()
        typed.push(value)
        codeTyped ||= how === 'key_by_key'
      },
    })
    const submitOf = (
      p: AuthBrowserPage,
      filled: AuthBrowserLocator,
      typeAgain: (() => Promise<void>) | null,
      { within = '', instead = null }: { within?: string; instead?: Sought | null } = {},
    ) =>
      prepareSubmit(p, filled, {
        ...{ within, step, covering, shown, formPressedOpen, typeAgain, instead, byHand, takes },
        ...{ persona: persona.handle, timeoutMs: deps.timeoutMs },
      })
    const { context, activity, page, observer, writes } = signInBrowser
    const hasCode = totpSeed !== '' || labSignIn.emailCode.kind === 'vendor_test_code'
    const codeSelector = hasCode ? OTP_INPUT : null
    const forms = new SignInForms(page, emailSelector, passwordSelector, codeSelector)
    const holdings = new SignInHoldings(context, page, persona.originAllowlist)
    const heldNow = () => holdings.now(targetOrigin, observer.snapshot().wireBearers)
    /** Types the password into the form that asks for it on the page as it is now, and submits it; null without one. */
    const enterPassword = async (
      time: 'first' | 'again',
      pageChanged: boolean,
    ): Promise<SoFar | null> => {
      const asked = await forms.passwordForm(time)
      if (asked === null || !(await isRenderedInput(asked.password))) return null
      const { password: passwordInput, identifier, within } = asked
      const before = 'before' in given ? given.before : await heldNow()
      if (given.kind !== 'password_pressed') given = { kind: 'password_typed', before }
      typing.into = asked
      step = 'password'
      const type = async (again: boolean): Promise<void> => {
        if (again && identifier && (await isEmptied(identifier))) await fill(identifier, email)
        await fill(passwordInput, password)
      }
      activity.typesPassword({ typed: password, account: email })
      await type(pageChanged)
      // The password page goes away (signed in, or on to a code step) or the code step renders on it.
      const gone = { selector: forms.secret('left'), state: 'hidden' } as const
      const intent = { kind: 'secret', typed: password, account: email } as const
      const submit = await submitOf(page, passwordInput, () => type(true), { within })
      if (submit.kind === 'went_on') return { kind: 'none', because: 'password_not_sent' }
      const give = (submitting: SignInStepHandle): Promise<void> => {
        const press = () => ((given = { kind: 'password_pressed', before }), submitting.press())
        return submit.press({ ...submitting, press })
      }
      await submitStep(signInBrowser, intent, give, [renders(OTP_INPUT), gone])
      return { kind: viaProvider ? 'provider_page' : 'password' }
    }
    let soFar = { kind: 'none', because: 'password_not_asked' } as SoFar
    const settle = async (): Promise<void> => {
      // The answer to the app's first hand-off ended the step; one more, which may leave too, may be what sets its session.
      if (writes.handedOver()) await activity.quiet(containment.signal, deps.timeoutMs)
      await activity.networkIdle(containment.signal, 5_000)
      // The code field may show a moment after the password page went away; a page that asked for no password was waited for.
      if (soFar.kind !== 'none' || soFar.because !== 'password_not_asked')
        await firstReached(page, [renders(OTP_INPUT)], 500)
    }
    /** Signs in on the page that is open, by what that page is. */
    const signInHere = async (): Promise<void> => {
      assertLive()
      if (atLabIdp(page) !== null) {
        step = 'identifier'
        const gone = { selector: LAB_IDP_FORM, state: 'hidden' } as const
        const account = { email, password }
        const answer = () => answerLabIdp(signInBrowser, vendorRoutes, account, deps.timeoutMs)
        blocks.onProvider('asked')
        await submitStep(signInBrowser, { kind: 'handoff' }, answer, [gone])
        blocks.onProvider('accepted')
        soFar = { kind: 'lab_provider' }
        // A password typed on a page before this one was handed to nobody.
        given = { kind: 'nothing' }
        return
      }
      if (mail !== null) {
        await assertDeclaredField(page, emailField, 'emailField')
        const form = await mailFormOn(page, emailSelector, passwordSelector)
        if (!(await isRenderedInput(form.field))) throw new PersonaAuthError('AUTH_FAILED', noForm)
        step = 'identifier'
        const { field, within } = form
        await fill(field, email)
        const submit = await submitOf(page, field, () => fill(field, email), { within })
        // Only a message that comes after the press is this sign-in's own.
        const sinceId = await mail.mailbox.newestId()
        const next = mail.secret === 'code' ? [renders(OTP_INPUT)] : []
        if (submit.kind === 'press')
          await submitStep(signInBrowser, { kind: 'identifier', typed: email }, submit.press, next)
        step = 'mail'
        const secret = await awaitMailedSecret({
          ...{ mail, email, sinceId, timeoutMs: deps.timeoutMs, timers: deps.signInTimers },
          account: persona.handle,
          notRequested: () =>
            mailNotRequested({
              ...{ account: persona.handle, loginUrl: validatedLoginUrl, form },
              sent: activity.submitted(),
            }),
          isLabOrigin: whenCanonicalOrigin(origin =>
            isLabCredentialOrigin(signInBrowser.policy, origin),
          ),
          assertLive,
        })
        given = { kind: 'mailed', secret }
        if (secret.kind === 'link') {
          soFar = { kind: 'mailed', secret: 'link' }
          await openMailedLink(signInBrowser, {
            ...{ url: secret.url, account: persona.handle, timeoutMs: deps.timeoutMs },
            ...{ shown, takes, byHand },
            step: (intent, act) => submitStep(signInBrowser, intent, act, []),
            ...{ settled: settle, held: heldNow },
            asksAddress: () => isShown(page, emailField.selector),
            onAnswered: status => openedPage({ kind: 'answered', status }),
          })
        } else if (!(await otpVisible(page)))
          throw new PersonaAuthError(
            'AUTH_FAILED',
            `The app mailed ${persona.handle} a code, but ${page.url()} shows no one-time-code field to type it in ` +
              '(an input with autocomplete="one-time-code").',
          )
        else soFar = { kind: 'none', because: 'mailed_code_not_typed' }
        return
      }
      soFar = { kind: 'none', because: 'password_not_asked' }
      await assertDeclaredField(page, emailField, 'emailField')
      if (!(await hasCredentialInput(page))) throw new PersonaAuthError('AUTH_FAILED', noForm)

      const form = await forms.addressForm()
      const emailInput = form.identifier
      let formChanged = false
      if ((await emailInput.count()) > 0) {
        step = 'identifier'
        await fill(emailInput, email)
        // Identifier-first IdPs reveal the password step only after submitting the identifier; a single-page
        // form already renders it, so both fields are filled and submitted once (never an empty password).
        if (form.password === null || !(await isRenderedInput(form.password))) {
          // A password input in this form is a single-page form, not an identifier-first step: a declared password
          // field it lacks fails closed here, before any submit could send an empty password.
          if (form.asksPassword) await assertDeclaredField(page, passwordField, 'passwordField')
          // The next step is the password page, or an email-code page for a passwordless identifier.
          const asks = forms.secret('first')
          // Or the page leads on to the lab's sign-in page, by itself or because of the address.
          const secret = labIdp ? eitherShown(page, asks, onLabIdp('form').selector) : asks
          const next = [{ selector: secret, state: 'visible' as const }, renders(OTP_INPUT)]
          const intent = { kind: 'identifier', typed: email } as const
          const where = { within: form.within, instead: secret }
          const untilMs = Date.now() + deps.timeoutMs
          const submit = await submitOf(page, emailInput, () => fill(emailInput, email), where)
          if (submit.kind === 'press') await submitStep(signInBrowser, intent, submit.press, next)
          else formChanged = true
          // Either may still come, or come back: the time of this step is its time too, whatever the page shows meanwhile.
          await firstReached(page, next, Math.max(1, untilMs - Date.now()))
        }
      }

      await assertDeclaredField(page, passwordField, 'passwordField')
      // Asked again: the page may have gone on since the address was typed.
      soFar = (await enterPassword('first', formChanged)) ?? soFar
    }
    const untilMs = Date.now() + deps.timeoutMs
    await signInPageByPage({
      at: () => atLabIdp(page),
      signInHere,
      isDone: () => soFar.kind !== 'none',
      // Not once a page was handed anything secret. An account of a provider never falls back to a form of the app.
      mayGoOn: async () => {
        const isGiven = given.kind === 'password_pressed' || given.kind === 'mailed'
        if (isGiven || writes.proof.hidden().length > 0 || Date.now() >= untilMs) return false
        // What was looked at last may be gone before its successor is there.
        await page.locator(':root').count().catch(reportCustodyFailure('page_settle'))
        return !viaProvider || signInProviderOrigin(providerSearch.signIn, page.url()) !== null
      },
    })

    await settle()
    // The page asks for the password and never sent the one Kovo typed, as when that went into a field only password managers
    // see: the step is still to be done. No loop: whatever the page does with it, it is typed once more at most. A sign-in that
    // never sends the password itself may have worked: then the browser holds a session, and that page asks for something else.
    const asking = (await otpVisible(page))
      ? null
      : // A page that is just going elsewhere cannot be read, and asks for nothing.
        await forms.passwordForm('again').catch(reportCustodyFailure('page_settle'))
    asksWithoutAddress = asking?.identifier === null
    const isKept = () => activity.keptPassword(containment.signal, deps.timeoutMs)
    if (asking && 'before' in given && (await isKept())) {
      const { sinceTyped } = await observer.settleCustody()
      if (!broughtSession(given.before, await heldNow(), sinceTyped.exchanges)) {
        soFar = (await enterPassword('again', true)) ?? soFar
        await settle()
      }
    }
    let usedTotpStep: number | null = null
    // One-time-code challenge (only when the IdP actually presents a code field): the persona's TOTP seed, else the
    // development test code a registered lab sign-in provider accepts for this persona's test address.
    if (await otpVisible(page)) {
      step = 'one_time_code'
      const secret = mailed()
      const mailedCode = secret?.kind === 'code' ? secret.code : null
      const code =
        mailedCode ??
        (totpSeed
          ? await signInFactorCode(factorRun, persona.id, totpSeed, signal)
          : labSignIn.emailCode.kind === 'vendor_test_code'
            ? labSignIn.emailCode.code
            : null)
      // After the draw, which may wait out a step the run already spent: the pair's second sign-in skips this one.
      if (totpSeed && mailedCode === null) usedTotpStep = defaultTotpStepAt(Date.now())
      if (code === null) {
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      const codeInput = page.locator(OTP_INPUT).first()
      const enterCode = (submitting: SignInStepHandle): Promise<void> =>
        typeAndSendCode(signInBrowser, codeInput, submitting, {
          type: () => typeCode(codeInput, code),
          prepare: () => submitOf(page, codeInput, null),
          timeoutMs: deps.timeoutMs,
        })
      const intent = { kind: 'mfa', typed: code } as const
      await submitStep(signInBrowser, intent, enterCode, [{ selector: OTP_INPUT, state: 'hidden' }])
      // A refused code may show its field again only once the page has settled.
      await activity.quiet(signal ?? new AbortController().signal, 5_000)
      if ((await otpVisible(page)) && !writes.stoppedAfterProvider()) {
        if (secret?.kind === 'code')
          throw new PersonaAuthError('AUTH_FAILED', refusedMailMessage(persona.handle, secret.kind))
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      soFar = withCode(soFar, viaProvider)
    }
    const signedInAt = { account: persona.handle, loginUrl: validatedLoginUrl }
    const proof = provenSignIn(soFar, { ...signedInAt, page: shown(page.url()), byHand })
    step = 'completion'
    const appCookies = () => holdings.cookies()
    // The provider signed the account in, and the page still asks: it stands at a write Kovo refused.
    if (writes.stoppedAfterProvider() && ((await otpVisible(page)) || (await forms.rendered()))) {
      const urls = { appUrl: `${targetOrigin}/`, signInUrl: validatedLoginUrl }
      const opening = { ...urls, timeoutMs: deps.timeoutMs, assertLive, appCookies }
      await openSignedInAtProvider(signInBrowser, opening)
    }
    // The page stays open while its session is read and proven: from here on it writes nothing.
    await signInBrowser.endSignIn(deps.timeoutMs)
    // A throttled sign-in request signs nobody in, whatever anonymous cookies (such as a CSRF one) the app set.
    const seen = await observer.settleCustody()
    const limited = signInRateLimit({
      ...{ exchanges: seen.exchanges, typed, responderOf, secrets: secretsIn(seen.exchanges) },
    })
    if (limited?.stoppedSignIn)
      throw new PersonaRateLimitedError(limited.message, limited.retryAfterSec)
    // The password or code may have been typed at a provider too, without a word of it in the account (`signInVia`).
    if (proof.kind !== 'mailed') {
      const hidden = hiddenValues(secretsIn(seen.exchanges), typed)
      const at = { exchanges: seen.exchanges, page, signIn: labSignIn, isApp, hidden }
      const failed = await failedReturn(at)
      if (failed !== null) throw failed
    }
    // Structural completion check (vendor-agnostic): still on the login origin with the sign-in form rendered means
    // the login did not complete — rejected credentials, or any interactive challenge (CAPTCHA, anti-bot) blocking it.
    if (
      (proof.kind === 'mailed' && (await asksAddressAgain(page, loginTarget.url, emailField))) ||
      (new URL(page.url()).origin === loginTarget.url.origin && (await forms.rendered()))
    ) {
      await assertKeptCookies()
      const otherwise =
        'Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based persona instead'
      throw askedAgain(proof, { ...signedInAt, otherwise })
    }

    const cookieRecords = await appCookies()
    const candidates = candidatesIn(seen.exchanges)
    const settled = await settleSessionHeaders({
      ...{ deps, persona: persona.handle, identifier: email, candidates, pass, signal, tenantId },
      held: persona.session ?? null,
      verifyUrl: config.verifyPath
        ? URL.parse(config.verifyPath, config.verifyOrigin ?? targetOrigin)
        : null,
      pages: signedInGets(seen.exchanges).filter(url => receivesCredentials(new URL(url).origin)),
      scope: { allowlist: persona.originAllowlist, plaintext },
      cookies: cookieRecords,
      declared: ext.headers ?? {},
    })
    const { provenOrigins } = settled
    const signedIn = {
      ...{ holdings, observer, writes, targetOrigin, allowlist: persona.originAllowlist },
      ...{ fallbackOrigin: loginTarget.url.origin, gateway: labSignIn.gateway },
    }
    const found = await readSignedIn(signedIn, provenOrigins)
    const { capture, sentBearer } = found
    const { unread } = found.stored
    const { primary: bearerToken } = found.bearers
    // Beside candidate headers, cookies are a session only when the app's answers say so, and a bearer only when the
    // page sent it (a token merely found in storage may be one of those headers).
    const stands =
      candidates.size === 0
        ? bearerToken !== null || cookieRecords.length > 0
        : provenOrigins.size > 0 || settled.cookies === 'stand' || sentBearer
    const { cookies } = settled
    const first = { byOrigin: candidateHeaders(candidates), usedTotpStep, cookies }
    if (!stands) {
      if (settled.needsSecondSignIn || cookies === 'undecided')
        return { kind: 'needs_second_sign_in', first, standing: null }
      await assertKeptCookies()
      if (candidates.size > 0)
        throw new UnprovenSessionHeadersError(
          unprovenHeadersMessage(validatedLoginUrl, settled.unproven),
        )
      throw new NoSessionError(
        refusalCode(proof),
        `Browser login on ${validatedLoginUrl} produced no session cookies, token headers or Bearer JWT for allowlisted origins.` +
          (unread.length > 0 ? ` ${unreadPlanesNote(unread)}` : ''),
      )
    }

    logDerivedSignIn(deriveSignInOperation(capture.exchanges, password), {
      ...{ persona: persona.handle, provedBy: proof.kind },
      everywhere: hiddenNow(capture.exchanges),
    })
    const held = heldAfter(settled, found, cookieRecords)
    const session = sessionHeld(signedIn, held)
    const claims = session.headerType === 'bearer' ? decodeJwtPayload(session.value) : null
    const result: AuthenticateResult = {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'browser_session',
      headerType: session.headerType,
      ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
      // Same wire credentials the session carries: the bearer, token headers + jar cookie values (JWT-shaped ones schedule).
      ...passwordLoginCadence(config, [
        ...(bearerToken ? [bearerToken] : []),
        ...settled.provenValues,
        ...cookieRecords.map(c => c.value),
      ]),
      pageGets: signedInGets(capture.exchanges),
      accountAnswers: accountAnswers(capture.exchanges, {
        ...{ typed, isApp, signInName: email, gateway: labSignIn.gateway },
      }).filter(({ url }) => !isForOnce(url)),
      heldBack: blocks.heldBack(
        hiddenNow(capture.exchanges),
        origin => responderOf(origin) !== null || asksFirestore(new URL(origin)),
      ),
      unopenedPage: unopenedPage(page.url(), blocks.failedWindows(hiddenNow(capture.exchanges))),
      session,
    }
    if (settled.needsSecondSignIn)
      return { kind: 'needs_second_sign_in', first, standing: { session, result } }
    assertPersonalCredentials(validatedLoginUrl, session, request.peerCredentials())
    assertNotContained()
    deps.finishSession(persona.sessionPath, session, persist)
    if (afterSignIn.kind === 'use_page') {
      assertNotContained()
      signInBrowser.beginOperatorStep()
      await afterSignIn.run(page)
    }
    // An interval that the operator set means a new sign-in at each one.
    if (afterSignIn.kind === 'keep_open' && config.refreshIntervalSec === undefined) {
      const refresh = keepSignedInPage(
        {
          ...{ deps, request, afterSignIn, containment, isForOnce, hidden: everythingHidden },
          ...{ browser: signInBrowser, loginUrl: validatedLoginUrl },
          session: new SignedInSession(signedIn, held),
          isProvider: origin => responderOf(origin) === 'identity_provider',
          answered: capture.exchanges.filter(isAnswered).map(({ url }) => new URL(url).origin),
        },
        session.headerCustody === undefined ? 'none' : 'proven',
      )
      if (refresh !== null) {
        // The page that stays open releases and closes both itself.
        cleanUp.move()
        return { kind: 'signed_in', result: { ...result, refresh } }
      }
    }
    return { kind: 'signed_in', result }
  } catch (error) {
    // What a closed browser or a severed proxy reports after a trip is no sign-in failure.
    assertNotContained()
    // Every sign-in failure on an open page (Kovo's own refusal or a browser error such as a Playwright timeout)
    // carries what the browser saw: step, page, status, rendered inputs and the app's or IdP's error answers.
    // A kill-switch trip is no sign-in failure and propagates as is.
    const browser = last()
    if (browser === null || error instanceof KillSwitchTrippedError) throw error
    if (error instanceof PersonaAuthError && error.observation !== null) throw error
    throw await describeSignInFailure({
      ...{ error, step, blocks, typed, responderOf, isLabFirebase, secretsIn, codeTyped },
      cover: covering.cover,
      ...{ typedSecrets: typedSecrets(), account: email },
      ...{ typedInto: typing.into, asksWithoutAddress },
      ...{ mailed: mailed() !== null, networkChanged: network.dropped() },
      droppedBeforeSecret: network.droppedBeforeSecret(),
      ...{ subtleAskedAt: browser.subtleAskedAt(), pageError: browser.pageError() },
      ...{ page: browser.page, policy: browser.policy, observer: browser.observer },
      atProvider: browser.writes.standsAtProvider(),
      ...{ providerSearch, emailField, passwordField, validatedLoginUrl },
    })
  } finally {
    await cleanUp.disposeAsync()
  }
}
