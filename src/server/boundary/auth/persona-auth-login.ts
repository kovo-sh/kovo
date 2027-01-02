/**
 * Persona-auth `browser_session` credential login: one universal headless-Chromium login for every app, whether
 * the sign-in form is same-origin, identifier-first, or on an allowlisted cross-origin IdP, with optional TOTP.
 * Inputs and submit controls are found by structural affordances (`login-affordances.data.json`), never by visible
 * text, so a localized login page works exactly like an English one. The strategy calls back into
 * `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { credentialTargetError } from './credential-unanswered.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { CredentialAuthRequest, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { type SecondSignInNeeded, type SignedIn } from './browser-login-session.ts'
import { hasLabFirebase } from '../egress/lab-firebase-service.ts'
import { openSignInBrowser, type Browsing, type SignInBrowser } from './sign-in-browser.ts'
import { isMailSignIn, type PersonaLoginConfig } from '../../../domain.ts'
import { chooseSubmitControl, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { broughtSession, SignInHoldings, type Given } from './sign-in-holdings.ts'
import { detectInteractiveProxyResponseError } from './browser-session-auth-interactive.ts'
import { isLabCredentialOrigin } from './auth-origin-policy.ts'
import type { SignInPass } from './issued-session-custody.ts'
import { settleSessionHeaders } from './session-header-settlement.ts'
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
import type { SignInStepHandle, SignInStepIntent } from './sign-in-step.ts'
import { createSignInBlockRecorder } from './sign-in-blocked-requests.ts'
import { describeSignInFailure, type FailedOnPage, type StoppedBy } from './sign-in-failure.ts'
import { failedOpening, pageOpening } from './sign-in-observation.ts'
import type { SignInStep } from './sign-in-seen.ts'
import { signInFactorCode, type SignInFactorRun } from './factor-custody.ts'
import { awaitMailedSecret, NO_LAB_MAIL, refusedMailMessage } from './sign-in-mail.ts'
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
import { SignInNetwork } from './sign-in-network-change.ts'
import { mailFormOn, mailNotRequested, SignInForms, type Typing } from './sign-in-mail-form.ts'
import { openMailedLink } from './sign-in-mailed-link.ts'
import type { NamedStop } from './sign-in-cause.ts'
import type { Covered } from './sign-in-cover.ts'
import type { PageJudge } from './sign-in-on-page.ts'
import {
  accountTyping,
  assertDeclaredField,
  noFormOn,
  pressHandOff,
  signInPageByPage,
  typeAndSendCode,
} from './sign-in-page-steps.ts'
import { answerToPress, prepareSubmit, type SubmitCovering } from './sign-in-submit.ts'
import { provenSignIn, signInByHand, withCode, type SoFar } from './sign-in-proof.ts'
import { completeSignIn } from './sign-in-completion.ts'
import { signInRecord } from './sign-in-record.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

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
): Promise<Result<SignedIn, FailedOnPage>>
export function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  pass: SignInPass,
  factorRun: SignInFactorRun,
): Promise<Result<SignedIn | SecondSignInNeeded, FailedOnPage>>
export async function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  request: CredentialAuthRequest,
  pass: SignInPass,
  /** The run whose spent-step record this sign-in's TOTP code joins (`factor-custody.ts`). */
  factorRun: SignInFactorRun,
): Promise<Result<SignedIn | SecondSignInNeeded, FailedOnPage>> {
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
  const scope = { allowlist: persona.originAllowlist, plaintext }
  const admitted = await deps.assertCredentialTarget(loginUrl, scope, 'Browser login URL', {
    requireResolution: false,
  })
  const loginTarget = unwrapOrThrow(admitted, credentialTargetError)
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
  const emailField = loginFieldSelector(config.emailField, LOGIN_AFFORDANCES.identifier)
  const passwordField = loginFieldSelector(config.passwordField, LOGIN_AFFORDANCES.password)
  // The step a failure happens on, set as each step starts.
  let step: SignInStep = 'open_sign_in'
  let openedPage = blocks.openPage()
  let given = { kind: 'nothing' } as Given
  const mailed = () => (given.kind === 'mailed' ? given.secret : null)
  const declared = ext.headers ?? {}
  const record = signInRecord({ request, pass, totpSeed, declared, last, opened, mailed })
  const { typed, typedAt, typedSecrets, vendorSecrets, responderOf, isLabFirebase } = record
  const { secretsIn, hiddenNow, shown } = record
  const wroteAnything = (): boolean =>
    browsing.kind !== 'none' && (browsing.wroteBefore || browsing.browser.writes.wroteAnything())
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
  // `next`: the page need not show anything in particular. After a stop nothing more is done or waited for.
  const submitStep = async (
    { page: p, activity, writes }: SignInBrowser,
    intent: SignInStepIntent,
    act: (submitting: SignInStepHandle) => Promise<Result<void, Covered>>,
    next: readonly StepWait[],
  ): Promise<Result<void, NamedStop>> => {
    if (!('typed' in intent)) covering.cover = null
    if (intent.kind === 'identifier') activity.begin({ kind: 'account', value: intent.typed })
    else activity.begin(intent.kind === 'mfa' ? { kind: 'exact', value: intent.typed } : null)
    return await writes.withSubmit(intent, deps.timeoutMs, async submitting => {
      const acted = await act(submitting)
      const pressing = { submitting, activity }
      const answer = isErr(acted)
        ? acted
        : await answerToPress(p, covering, next, pressing, deps.timeoutMs)
      if (isErr(answer)) {
        submitting.giveUp()
        return answer
      }
      if (next.length === 0 || answer.value?.state === 'hidden' || submitting.stopped.aborted) {
        const untilMs = Date.now() + deps.timeoutMs
        await activity.quiet(submitting.over, deps.timeoutMs)
        // The app's answer may end the step while the page it leads to has yet to come.
        await activity.arrived(containment.signal, Math.max(1, untilMs - Date.now()))
      }
      return ok(undefined)
    })
  }
  // The account belongs to the lab's sign-in provider: a password form on the same page is never filled in.
  const provider = isMailSignIn(config.signInVia) ? undefined : config.signInVia
  const viaProvider = provider !== undefined
  // The account has no password: its secret step is the mail the app sends it, a fresh one for each sign-in.
  const mail = labSignIn.emailCode.kind === 'lab_mail' ? labSignIn.emailCode : null
  if (isMailSignIn(config.signInVia) && (mail === null || plaintext !== 'local_lab'))
    throw new PersonaAuthError('AUTH_FAILED', NO_LAB_MAIL)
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
        operator: asRawCallerHeaders(declared),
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
  /**
   * Every sign-in failure on an open page (a throttled answer, Kovo's own refusal or a browser error such as a Playwright
   * timeout) carries what the browser saw: step, page, status, rendered inputs and the app's or IdP's error answers.
   */
  const failedOn = async (browser: SignInBrowser, stopped: StoppedBy) => {
    assertNotContained()
    return err(
      await describeSignInFailure({
        ...{ stopped, step, blocks, typed, responderOf, isLabFirebase, secretsIn, codeTyped },
        ...{ typedSecrets: typedSecrets(), account: email, cover: covering.cover },
        ...{ typedInto: typing.into, asksWithoutAddress, mailed: mailed() !== null },
        networkChanged: network.dropped(),
        droppedBeforeSecret: network.droppedBeforeSecret(),
        ...{ subtleAskedAt: browser.subtleAskedAt(), pageError: browser.pageError() },
        ...{ page: browser.page, policy: browser.policy, observer: browser.observer },
        atProvider: browser.writes.standsAtProvider(),
        ...{ providerSearch, emailField, passwordField, validatedLoginUrl },
      }),
    )
  }
  const endedBy = (stop: NamedStop) => failedOn(opened(), { kind: 'stopped', stop })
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
        return ok(reached)
      const ssoLink = page.locator(SSO_HANDOFF_LINK).first()
      const handOff = (await ssoLink.count()) > 0 ? ssoLink : await continueButton(page)
      if (handOff === null) return ok(reached)
      const go = (submitting: SignInStepHandle) =>
        pressHandOff(page, handOff, { shown, ledOn: () => atLabIdp(page) !== null }, submitting)
      const handedOff = await submitStep(reached.tab, { kind: 'handoff' }, go, signInInputs)
      return isErr(handedOff) ? handedOff : ok(reached)
    }
    const reachedForm = await network.whileItHolds(
      async () => {
        step = 'open_sign_in'
        const landed = await openSignInPage()
        if (!viaProvider) return await reachForm(landed)
        step = 'provider_control'
        const tab = await reachSignInProvider(landed, providerSearch, signInInputs)
        return ok({ tab, by: 'itself' as const })
      },
      () => {
        blocks.startOver()
        assertLive()
      },
    )
    if (isErr(reachedForm)) return await endedBy(reachedForm.error)
    const { tab: signInBrowser, by } = reachedForm.value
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
        typedAt.add(new URL(opened().page.url()).origin)
        codeTyped ||= how === 'key_by_key'
      },
    })
    const submitOf = (
      p: AuthBrowserPage,
      filled: AuthBrowserLocator,
      typeAgain: (() => Promise<Result<void, Covered>>) | null,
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
    ): Promise<Result<SoFar | null, NamedStop>> => {
      const asked = await forms.passwordForm(time)
      if (asked === null || !(await isRenderedInput(asked.password))) return ok(null)
      const { password: passwordInput, identifier, within } = asked
      const before = 'before' in given ? given.before : await heldNow()
      if (given.kind !== 'password_pressed') given = { kind: 'password_typed', before }
      typing.into = asked
      step = 'password'
      const type = async (again: boolean): Promise<Result<void, Covered>> => {
        if (again && identifier && (await isEmptied(identifier))) {
          const named = await fill(identifier, email)
          if (isErr(named)) return named
        }
        return await fill(passwordInput, password)
      }
      activity.typesPassword({ typed: password, account: email })
      const filled = await type(pageChanged)
      if (isErr(filled)) return filled
      // The password page goes away (signed in, or on to a code step) or the code step renders on it.
      const gone = { selector: forms.secret('left'), state: 'hidden' } as const
      const intent = { kind: 'secret', typed: password, account: email } as const
      const prepared = await submitOf(page, passwordInput, () => type(true), { within })
      if (isErr(prepared)) return prepared
      const submit = prepared.value
      if (submit.kind === 'went_on') return ok({ kind: 'none', because: 'password_not_sent' })
      const give = (submitting: SignInStepHandle) => {
        const press = () => ((given = { kind: 'password_pressed', before }), submitting.press())
        return submit.press({ ...submitting, press })
      }
      const sent = await submitStep(signInBrowser, intent, give, [renders(OTP_INPUT), gone])
      return isErr(sent) ? sent : ok({ kind: viaProvider ? 'provider_page' : 'password' })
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
    const signInHere = async (): Promise<Result<void, NamedStop>> => {
      assertLive()
      if (atLabIdp(page) !== null) {
        step = 'identifier'
        const gone = { selector: LAB_IDP_FORM, state: 'hidden' } as const
        const account = { email, password }
        const answer = async () =>
          ok(await answerLabIdp(signInBrowser, vendorRoutes, account, deps.timeoutMs))
        blocks.onProvider('asked')
        const answered = await submitStep(signInBrowser, { kind: 'handoff' }, answer, [gone])
        if (isErr(answered)) return answered
        blocks.onProvider('accepted')
        soFar = { kind: 'lab_provider' }
        // A password typed on a page before this one was handed to nobody.
        given = { kind: 'nothing' }
        return ok(undefined)
      }
      if (mail !== null) {
        await assertDeclaredField(page, emailField, 'emailField')
        const form = await mailFormOn(page, emailSelector, passwordSelector)
        if (!(await isRenderedInput(form.field))) throw new PersonaAuthError('AUTH_FAILED', noForm)
        step = 'identifier'
        const { field, within } = form
        const filled = await fill(field, email)
        if (isErr(filled)) return filled
        const prepared = await submitOf(page, field, () => fill(field, email), { within })
        if (isErr(prepared)) return prepared
        const submit = prepared.value
        // Only a message that comes after the press is this sign-in's own.
        const sinceId = await mail.mailbox.newestId()
        const next = mail.secret === 'code' ? [renders(OTP_INPUT)] : []
        if (submit.kind === 'press') {
          const intent = { kind: 'identifier', typed: email } as const
          const sent = await submitStep(signInBrowser, intent, submit.press, next)
          if (isErr(sent)) return sent
        }
        step = 'mail'
        const came = await awaitMailedSecret({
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
        if (isErr(came)) return came
        const secret = came.value
        given = { kind: 'mailed', secret }
        if (secret.kind === 'link') {
          soFar = { kind: 'mailed', secret: 'link' }
          return await openMailedLink(signInBrowser, {
            ...{ url: secret.url, account: persona.handle, timeoutMs: deps.timeoutMs },
            ...{ shown, takes, byHand },
            step: (intent, act) => submitStep(signInBrowser, intent, act, []),
            ...{ settled: settle, held: heldNow },
            asksAddress: () => isShown(page, emailField.selector),
            onAnswered: status => openedPage({ kind: 'answered', status }),
          })
        }
        if (!(await otpVisible(page)))
          throw new PersonaAuthError(
            'AUTH_FAILED',
            `The app mailed ${persona.handle} a code, but ${page.url()} shows no one-time-code field to type it in ` +
              '(an input with autocomplete="one-time-code").',
          )
        soFar = { kind: 'none', because: 'mailed_code_not_typed' }
        return ok(undefined)
      }
      soFar = { kind: 'none', because: 'password_not_asked' }
      await assertDeclaredField(page, emailField, 'emailField')
      if (!(await hasCredentialInput(page))) throw new PersonaAuthError('AUTH_FAILED', noForm)

      const form = await forms.addressForm()
      const emailInput = form.identifier
      let formChanged = false
      if ((await emailInput.count()) > 0) {
        step = 'identifier'
        const filled = await fill(emailInput, email)
        if (isErr(filled)) return filled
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
          const prepared = await submitOf(page, emailInput, () => fill(emailInput, email), where)
          if (isErr(prepared)) return prepared
          const submit = prepared.value
          if (submit.kind === 'press') {
            const sent = await submitStep(signInBrowser, intent, submit.press, next)
            if (isErr(sent)) return sent
          } else formChanged = true
          // Either may still come, or come back: the time of this step is its time too, whatever the page shows meanwhile.
          await firstReached(page, next, Math.max(1, untilMs - Date.now()))
        }
      }

      await assertDeclaredField(page, passwordField, 'passwordField')
      // Asked again: the page may have gone on since the address was typed.
      const entered = await enterPassword('first', formChanged)
      if (isErr(entered)) return entered
      soFar = entered.value ?? soFar
      return ok(undefined)
    }
    const untilMs = Date.now() + deps.timeoutMs
    const signedIn = await signInPageByPage({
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
    if (isErr(signedIn)) return await endedBy(signedIn.error)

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
        const entered = await enterPassword('again', true)
        if (isErr(entered)) return await endedBy(entered.error)
        soFar = entered.value ?? soFar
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
      const enterCode = (submitting: SignInStepHandle) =>
        typeAndSendCode(signInBrowser, codeInput, submitting, {
          type: () => typeCode(codeInput, code),
          prepare: () => submitOf(page, codeInput, null),
          timeoutMs: deps.timeoutMs,
        })
      const intent = { kind: 'mfa', typed: code } as const
      const left = { selector: OTP_INPUT, state: 'hidden' } as const
      const sent = await submitStep(signInBrowser, intent, enterCode, [left])
      if (isErr(sent)) return await endedBy(sent.error)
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
    return await completeSignIn({
      ...{ deps, request, pass, signInBrowser, opened, record, blocks, forms, holdings },
      ...{ emailField, loginUrl: loginTarget.url, declared, proof, usedTotpStep },
      ...{ containment, cleanUp, assertNotContained, assertLive, otpVisible, failedOn },
    })
  } catch (error) {
    // What a closed browser or a severed proxy reports after a trip is no sign-in failure.
    assertNotContained()
    // A kill-switch trip is no sign-in failure and propagates as is.
    const browser = last()
    if (browser === null || error instanceof KillSwitchTrippedError) throw error
    return await failedOn(browser, { kind: 'threw', error })
  } finally {
    await cleanUp.disposeAsync()
  }
}
