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
  browserLoginSession,
  passwordLoginCadence,
  type SecondSignInNeeded,
  type SignedIn,
} from './browser-login-session.ts'
import { isLabFirebaseOrigin } from '../egress/lab-firebase-service.ts'
import { openSignInBrowser, type SignInBrowser } from './sign-in-browser.ts'
import { normalizePlaywrightStorageState, type MintedPersonaSession } from '../custody/vault.ts'
import { cookieAppliesToOrigin } from '../custody/vault-bundle.ts'
import { isMailSignIn, type PersonaLoginConfig } from '../../../domain.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { chooseSubmitControl, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { hiddenValues, hideValues, shownPath } from './login-observation.ts'
import {
  isOriginInScope,
  personaCookieRecords,
  storageByOriginInScope,
} from './persona-auth-cookies.ts'
import { selectLoginWireTruthBearers, storageStateTokenCandidates } from './session-liveness.ts'
import { readContextStorageState, unreadPlanesNote } from './context-storage-state.ts'
import { detectInteractiveProxyResponseError } from './browser-session-auth-interactive.ts'
import { isLabCredentialOrigin } from './auth-origin-policy.ts'
import { droppedSecureCookieReason } from './lab-secure-cookie.ts'
import type { SignInPass } from './issued-session-custody.ts'
import { attestIssuedSameSite } from './issued-same-site.ts'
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
  isEmptied,
  isRenderedInput,
  loginFieldSelector,
  OTP_INPUT,
  SSO_HANDOFF_LINK,
  type LoginFieldSelector,
  type StepWait,
} from './sign-in-fields.ts'
import { signedInPageGets } from './signed-in-page-gets.ts'
import { captureCustodyManifest } from './observed-custody-manifest.ts'
import { deriveSignInOperation } from './observed-sign-in-operation.ts'
import type { SignInStepHandle, SignInStepIntent } from './form-login-write-guard.ts'
import { createSignInBlockRecorder } from './sign-in-blocked-requests.ts'
import { describeSignInFailure } from './sign-in-failure.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import { failedOpening, navigationStatus, pageOpening } from './sign-in-observation.ts'
import type { SignInResponder, SignInStep } from './sign-in-seen.ts'
import { signInFactorCode, type SignInFactorRun } from './factor-custody.ts'
import {
  awaitMailedSecret,
  mailedSecrets,
  NO_LAB_MAIL,
  refusedMailMessage,
  type MailedSecret,
} from './sign-in-mail.ts'
import { parseTotpSeed } from './totp.ts'
import {
  answerLabIdp,
  hasLabIdp,
  LAB_IDP_FORM,
  labIdpRequest,
  signInThrough,
} from './lab-idp-sign-in.ts'
import { reachSignInProvider } from './provider-control.ts'
import { reachSignInForm } from './sign-in-form-control.ts'
import { SignInNetwork } from './sign-in-network-change.ts'
import { mailFormOn, mailNotRequested, passwordFormOn } from './sign-in-mail-form.ts'
import { actOn, CoveredFormError, fillField } from './sign-in-cover.ts'
import { assertTaken, prepareSubmit, type SubmitCovering } from './sign-in-submit.ts'
import { askedAgain, provenSignIn, refusalCode, withCode, type SoFar } from './sign-in-proof.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { onceAborted, openSignedInAtProvider } from './provider-session.ts'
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

  /** The one browser of the sign-in now: the search for a provider's control opens a fresh one for each control it follows. */
  let browser: SignInBrowser | undefined
  const opened = (): SignInBrowser => {
    if (browser === undefined) throw new Error('The sign-in has no browser open.')
    return browser
  }
  const blocks = createSignInBlockRecorder()

  const otpVisible = async (p: AuthBrowserPage): Promise<boolean> =>
    (await p.locator(OTP_INPUT).first().count()) > 0
  // A sign-in that kept no session because the browser dropped a plain-HTTP `Secure` cookie fails with that reason.
  const assertNoDroppedSecureCookie = async (): Promise<void> => {
    const { observer, policy } = opened()
    const { exchanges } = await observer.settleCustody()
    const reason = droppedSecureCookieReason(
      `Browser login on ${validatedLoginUrl}`,
      exchanges,
      whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin)),
    )
    if (reason) throw new PersonaAuthError('AUTH_FAILED', reason)
  }
  const emailField = loginFieldSelector(config.emailField, LOGIN_AFFORDANCES.identifier)
  const passwordField = loginFieldSelector(config.passwordField, LOGIN_AFFORDANCES.password)
  // A signed-in page may keep a hidden password input (a change-password dialog); a sign-in form that hid its password
  // input again still renders its identifier.
  const signInFormRendered = async (p: AuthBrowserPage): Promise<boolean> => {
    const passwords = p.locator(passwordField.selector)
    if ((await passwords.count()) === 0) return false
    if ((await passwords.filter({ visible: true }).count()) > 0) return true
    return (await p.locator(emailField.selector).filter({ visible: true }).count()) > 0
  }
  // A page without passwords is its sign-in page again when it is the same address and still asks for the email.
  const asksToSignInAgain = async (p: AuthBrowserPage): Promise<boolean> => {
    const at = new URL(p.url())
    const { origin, pathname } = loginTarget.url
    if (at.origin !== origin || at.pathname !== pathname) return false
    return (await p.locator(emailField.selector).filter({ visible: true }).count()) > 0
  }
  // The step a failure happens on, set as each step starts.
  let step: SignInStep = 'open_sign_in'
  let openedPage = blocks.openPage()
  // Every value typed into the page, so the observation can name the app's or IdP's error answer to it.
  const typed: string[] = []
  // A write left in a browser that is closed by now.
  let wrote = false
  const wroteNow = (): boolean => browser?.writes.wroteAnything() ?? false
  const typedSecrets = () => typed.filter(value => value !== email)
  const network = new SignInNetwork(() => typed.length === 0 && !wrote && !wroteNow(), typedSecrets)
  // What kept the press of the step under way from its control.
  const covering: SubmitCovering = { cover: null, off: null, spentMs: 0 }
  // Kovo opened the form with a press: Escape would close it again.
  let formPressedOpen = false
  let codeTyped = false
  const typeInto = async (
    field: AuthBrowserLocator,
    value: string,
    act: () => Promise<void>,
  ): Promise<void> => {
    assertNotContained()
    const { page, writes, observer } = opened()
    writes.beforeTyping()
    observer.observeTyping()
    typed.push(value)
    const form = formPressedOpen ? 'keep_open' : field
    await actOn(page, field, { could: 'fill in', form, shown }, act)
  }
  const fill = (field: AuthBrowserLocator, value: string): Promise<void> =>
    typeInto(field, value, () => fillField(field, value))
  // Key by key, as a person types it: a code split over one-character boxes moves the focus on after each digit.
  const typeCode = (field: AuthBrowserLocator, code: string): Promise<void> =>
    typeInto(field, code, async () => {
      await fillField(field, '')
      codeTyped = true
      await field.pressSequentially(code, { timeout: 5_000 })
    })
  const submitOf = (
    p: AuthBrowserPage,
    filled: AuthBrowserLocator,
    typeAgain: (() => Promise<void>) | null,
    { within = '', instead = null }: { within?: string; instead?: string | null } = {},
  ) =>
    prepareSubmit(p, filled, {
      ...{ within, step, covering, shown, formPressedOpen, typeAgain, instead },
      ...{ persona: persona.handle, timeoutMs: deps.timeoutMs },
    })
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
    if (intent.kind === 'handoff' || intent.kind === 'mailed_link') covering.cover = null
    if (intent.kind === 'identifier') activity.begin({ kind: 'account', value: intent.typed })
    else activity.begin(intent.kind === 'mfa' ? { kind: 'exact', value: intent.typed } : null)
    await writes.withSubmit(intent, deps.timeoutMs, async submitting => {
      await act(submitting)
      const { over, stopped } = submitting
      // What the window or the button took counts as the step's, and as no later one's.
      const { spentMs, off } = covering
      Object.assign(covering, { spentMs: 0, off: null })
      // A page that stands at a write Kovo refused shows nothing next.
      const showing = Promise.race([
        firstReached(p, next, Math.max(1, deps.timeoutMs - spentMs)),
        onceAborted(stopped),
      ])
      if (covering.cover !== null) {
        // Enter in a covered field may still submit it; a page that then sends nothing kept the key to its window.
        const shown = new AbortController()
        void showing.then(() => shown.abort())
        const answered = AbortSignal.any([over, shown.signal])
        await activity.quiet(answered, deps.timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs)
        if (!answered.aborted && !activity.sentAnything())
          throw new CoveredFormError('submit', covering.cover)
      }
      const reached = await showing
      if (off !== null && reached === null && !stopped.aborted)
        await assertTaken(p, off, next, activity, { over, timeoutMs: deps.timeoutMs })
      if (next.length === 0 || reached?.state === 'hidden' || stopped.aborted)
        await activity.quiet(submitting.over, deps.timeoutMs)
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
  const vendorSecrets = [password, totpSeed, ...Object.values(ext.headers ?? {})]
  let usedTotpStep: number | null = null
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
    ...vendorSecrets,
    ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
    ...candidateValues(candidateHeaders(candidatesIn(exchanges))),
    ...(mailed === null ? [] : mailedSecrets(mailed)),
    ...(browser?.writes.serviceTokens() ?? []),
  ]
  /** What no address of this sign-in may show, in a message or a log. */
  const hiddenNow = (exchanges: readonly CapturedExchange[]) =>
    hiddenValues(secretsIn(exchanges), typed).everywhere
  /** A text of the page as Kovo may show it. */
  const shown = (text: string): string => {
    const { everywhere, asWords } = hiddenValues(secretsIn([]), typed)
    return hideValues(text, everywhere, asWords)
  }
  // The mailed link works once and is itself a credential: it is no page to ask for again.
  const signedInGets = (exchanges: readonly CapturedExchange[]): string[] =>
    signedInPageGets(exchanges, typed).filter(url => mailed?.kind !== 'link' || url !== mailed.url)
  // The account belongs to the lab's sign-in provider: a password form on the same page is never filled in.
  const provider = isMailSignIn(config.signInVia) ? undefined : config.signInVia
  const viaProvider = provider !== undefined
  // The account has no password: its secret step is the mail the app sends it, a fresh one for each sign-in.
  const mail = labSignIn.emailCode.kind === 'lab_mail' ? labSignIn.emailCode : null
  if (isMailSignIn(config.signInVia) && (mail === null || plaintext !== 'local_lab'))
    throw new PersonaAuthError('AUTH_FAILED', NO_LAB_MAIL)
  let mailed: MailedSecret | null = null
  // A trip closes the browser at once and stays decisive for this sign-in, even when the switch is reset meanwhile.
  const containment = deps.killSwitch.bindSignal(new AbortController().signal, tenantId)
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
    // A closed browser stays the one a failure is described by until the next one is open.
    wrote ||= wroteNow()
    await browser?.close()
    // A page opened again answers for itself, never with the status of the one before it.
    openedPage = blocks.openPage()
    const fresh = await openSignInBrowser({
      ...{ deps, request, vendorSecrets, blocks, signal: containment.signal },
      // What the app's answers issued is read when the sign-in is over: until then, every bearer seen on the wire.
      hidden: () => [...hiddenNow([]), ...(browser?.observer.snapshot().interceptedBearers ?? [])],
      loginUrl: loginTarget.url,
      declaredHeaders: {
        operator: asRawCallerHeaders(ext.headers ?? {}),
        lab: labSignIn.publicHeaders,
      },
    })
    browser = fresh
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
    const emailSelector = emailField.selector
    const passwordSelector = passwordField.selector
    // Each step waits for what the page renders next (a client-rendered sign-in form appears after load), bounded by
    // the sign-in step budget (`deps.timeoutMs`); a page that never renders it fails at that step.
    const renders = (selector: string) => ({ selector, state: 'visible' as const })
    // A lab with Kovo's fake sign-in provider: its page is one more way a sign-in starts (`lab-idp-sign-in.ts`).
    const { vendorRoutes } = labSignIn
    const labIdp = hasLabIdp(vendorRoutes)
    const signInInputs = [
      renders(emailSelector),
      renders(passwordSelector),
      ...(labIdp ? [renders(LAB_IDP_FORM)] : []),
    ]
    const hasCredentialInput = async (p: AuthBrowserPage): Promise<boolean> =>
      (await p.locator(emailSelector).first().count()) > 0 ||
      (await p.locator(passwordSelector).first().count()) > 0
    // In such a lab the hand-off may also be the page's one submit button (a "continue with the provider" form).
    const continueButton = async (p: AuthBrowserPage) => {
      if (!labIdp || (await hasCredentialInput(p))) return null
      const only = await chooseSubmitControl(p, LOGIN_AFFORDANCES.submitControls)
      return only.kind === 'click' ? only.control : null
    }
    const noForm =
      mail === null
        ? `Could not locate an email/username or password input on ${validatedLoginUrl}.`
        : `Could not locate an email input on ${validatedLoginUrl} to ask for the account's mail.`
    const atLabIdp = (p: AuthBrowserPage) => labIdpRequest(vendorRoutes, p.url())
    const reachForm = async (landed: SignInBrowser): Promise<SignInBrowser> => {
      const { tab, by } = await reachSignInForm(landed, {
        ...{ ...providerSearch, identifier: emailSelector, password: passwordSelector, noForm },
        ...{ typesPassword: mail === null, pressesControls: plaintext === 'local_lab' },
        pageLost: network.pageLost(),
        starts: [...signInInputs, renders(SSO_HANDOFF_LINK)],
        handOff: labIdp
          ? { kind: 'one_button', shown: async p => (await continueButton(p)) !== null }
          : { kind: 'none' },
      })
      formPressedOpen = by === 'pressed'
      const { page } = tab
      // A page with no credential inputs that links into an authorization endpoint is an SSO hand-off; a page that
      // already renders a login form is never derailed into a side IdP link, such as a social sign-in button (an account
      // that signs in there says so: `signInVia`).
      if (network.opensAgain() || atLabIdp(page) !== null || (await hasCredentialInput(page)))
        return tab
      const ssoLink = page.locator(SSO_HANDOFF_LINK).first()
      const handOff = (await ssoLink.count()) > 0 ? ssoLink : await continueButton(page)
      if (handOff === null) return tab
      const go = async ({ press }: SignInStepHandle): Promise<void> => {
        await actOn(page, handOff, { could: 'open', form: 'none', shown }, async () => {
          await handOff.hover?.({ timeout: 5_000 })
        })
        press()
        await handOff.click({ timeout: 5_000 })
      }
      await submitStep(tab, { kind: 'handoff' }, go, signInInputs)
      return tab
    }
    const signInBrowser = await network.whileItHolds(
      async () => {
        step = 'open_sign_in'
        const landed = await openSignInPage()
        if (!viaProvider) return await reachForm(landed)
        step = 'provider_control'
        return await reachSignInProvider(landed, providerSearch, signInInputs)
      },
      () => {
        blocks.startOver()
        assertLive()
      },
    )
    const { context, activity, page, observer, writes } = signInBrowser
    // A declared field the page does not render fails closed (never a fallback guess or an empty credential).
    const assertDeclaredFieldRendered = async (
      field: LoginFieldSelector,
      label: 'emailField' | 'passwordField',
    ): Promise<void> => {
      if (field.kind !== 'declared') return
      if (await isRenderedInput(page.locator(field.selector).first())) return
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Declared login ${label} "${field.name}" was not found on ${page.url()}; refusing to submit credentials.`,
      )
    }
    let soFar: SoFar
    const labRequest = atLabIdp(page)
    if (labRequest !== null) {
      step = 'identifier'
      const account = { email, password }
      const answer = () => answerLabIdp(page, vendorRoutes, labRequest, account, deps.timeoutMs)
      const gone = { selector: LAB_IDP_FORM, state: 'hidden' } as const
      blocks.onProvider('asked')
      await submitStep(signInBrowser, { kind: 'handoff' }, answer, [gone])
      blocks.onProvider('accepted')
      soFar = { kind: 'lab_provider' }
    } else if (mail !== null) {
      await assertDeclaredFieldRendered(emailField, 'emailField')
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
      mailed = await awaitMailedSecret({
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
      if (mailed.kind === 'link') {
        const { url } = mailed
        const open = async ({ press }: SignInStepHandle): Promise<void> => {
          press()
          const answered = await page.goto(url, {
            ...{ waitUntil: 'domcontentloaded', timeout: deps.timeoutMs },
          })
          openedPage({ kind: 'answered', status: navigationStatus(answered) })
        }
        await submitStep(signInBrowser, { kind: 'mailed_link', url }, open, [])
        soFar = { kind: 'mailed', secret: 'link' }
      } else if (!(await otpVisible(page)))
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `The app mailed ${persona.handle} a code, but ${page.url()} shows no one-time-code field to type it in ` +
            '(an input with autocomplete="one-time-code").',
        )
      else soFar = { kind: 'none', because: 'mailed_code_not_typed' }
    } else {
      soFar = { kind: 'none', because: 'password_not_asked' }
      await assertDeclaredFieldRendered(emailField, 'emailField')
      if (!(await hasCredentialInput(page))) throw new PersonaAuthError('AUTH_FAILED', noForm)

      const form = await passwordFormOn(page, emailSelector, passwordSelector)
      const emailInput = form.identifier
      let formChanged = false
      if ((await emailInput.count()) > 0) {
        step = 'identifier'
        await fill(emailInput, email)
        // Identifier-first IdPs reveal the password step only after submitting the identifier; a single-page
        // form already renders it, so both fields are filled and submitted once (never an empty password).
        if (!(await isRenderedInput(form.password))) {
          // A rendered password input is a single-page form, not an identifier-first step: a declared password
          // field it lacks fails closed here, before any submit could send an empty password.
          if (
            passwordField.kind === 'declared' &&
            (await isRenderedInput(page.locator(LOGIN_AFFORDANCES.password).first()))
          ) {
            await assertDeclaredFieldRendered(passwordField, 'passwordField')
          }
          // The next step is the password page, or an email-code page for a passwordless identifier.
          const next = [renders(passwordSelector), renders(OTP_INPUT)]
          const intent = { kind: 'identifier', typed: email } as const
          const where = { within: form.identifierWithin, instead: passwordSelector }
          const submit = await submitOf(page, emailInput, () => fill(emailInput, email), where)
          if (submit.kind === 'press') await submitStep(signInBrowser, intent, submit.press, next)
          else formChanged = true
        }
      }

      await assertDeclaredFieldRendered(passwordField, 'passwordField')
      // Asked again: the page may have gone on since the address was typed.
      const asked = await passwordFormOn(page, emailSelector, passwordSelector)
      const { password: passwordInput, passwordWithin: within } = asked
      if (await isRenderedInput(passwordInput)) {
        step = 'password'
        const typeAgain = async (): Promise<void> => {
          if (await isEmptied(asked.identifier)) await fill(asked.identifier, email)
          await fill(passwordInput, password)
        }
        await (formChanged ? typeAgain() : fill(passwordInput, password))
        // The password page goes away (signed in, or on to a code step) or the code step renders on it.
        const intent = { kind: 'secret', typed: password, account: email } as const
        const submit = await submitOf(page, passwordInput, typeAgain, { within })
        if (submit.kind === 'press') {
          await submitStep(signInBrowser, intent, submit.press, [
            renders(OTP_INPUT),
            { selector: passwordSelector, state: 'hidden' },
          ])
          soFar = { kind: viaProvider ? 'provider_page' : 'password' }
        } else soFar = { kind: 'none', because: 'password_not_sent' }
      }
    }

    await page
      .waitForLoadState?.('networkidle', { timeout: 5_000 })
      .catch(reportCustodyFailure('page_settle'))
    // The code field may show a moment after the password page went away.
    await firstReached(page, [renders(OTP_INPUT)], 500)
    // One-time-code challenge (only when the IdP actually presents a code field): the persona's TOTP seed, else the
    // development test code a registered lab sign-in provider accepts for this persona's test address.
    if (await otpVisible(page)) {
      step = 'one_time_code'
      const mailedCode = mailed?.kind === 'code' ? mailed.code : null
      const code =
        mailedCode ??
        (totpSeed
          ? await signInFactorCode(factorRun, persona.id, totpSeed, signal)
          : labSignIn.emailCode.kind === 'vendor_test_code'
            ? labSignIn.emailCode.code
            : null)
      // After the draw, which may wait out a step the run already spent: the pair's second sign-in skips this one.
      if (totpSeed && mailedCode === null) usedTotpStep = totpStepAt(Date.now())
      if (code === null) {
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      const codeInput = page.locator(OTP_INPUT).first()
      // A code field may submit itself on its last digit, so typing the code is part of this submit.
      const enterCode = async (submitting: SignInStepHandle): Promise<void> => {
        await typeCode(codeInput, code)
        // It may read, or wait a moment, before it posts the code: press nothing until it is silent.
        const left = new AbortController()
        const gone = codeInput.waitFor({ state: 'hidden', timeout: deps.timeoutMs })
        gone.then(
          () => left.abort(),
          // It stayed: the page falling silent, or the step's end, says when to go on.
          reportCustodyFailure('page_settle'),
        )
        await activity.quiet(AbortSignal.any([submitting.over, left.signal]), deps.timeoutMs)
        if (activity.submitted() || !(await isRenderedInput(codeInput))) return
        const submit = await submitOf(page, codeInput, null)
        // Asked again right before the press: a click now would send the code twice, or hit a button of the next page.
        if (submit.kind === 'press' && !activity.submitted()) await submit.press(submitting)
      }
      const intent = { kind: 'mfa', typed: code } as const
      await submitStep(signInBrowser, intent, enterCode, [{ selector: OTP_INPUT, state: 'hidden' }])
      // A refused code may show its field again only once the page has settled.
      await activity.quiet(signal ?? new AbortController().signal, 5_000)
      if ((await otpVisible(page)) && !writes.stoppedAfterProvider()) {
        if (mailed?.kind === 'code')
          throw new PersonaAuthError('AUTH_FAILED', refusedMailMessage(persona.handle, mailed.kind))
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      soFar = withCode(soFar, viaProvider)
    }
    const signedInAt = { account: persona.handle, loginUrl: validatedLoginUrl }
    const proof = provenSignIn(soFar, { ...signedInAt, page: shown(page.url()) })
    step = 'completion'
    // Every path's cookies: a `urls` argument would also path-match and drop `Path=/app` ones. Identity-provider
    // cookies stay out, so they never pass for this app's session.
    const appCookies = async () =>
      personaCookieRecords(await context.cookies()).filter(cookie =>
        persona.originAllowlist.some(entry => {
          const origin = URL.parse(entry)
          return origin !== null && cookieAppliesToOrigin(cookie, origin)
        }),
      )
    // The provider signed the account in, and the page still asks: it stands at a write Kovo refused.
    if (
      writes.stoppedAfterProvider() &&
      ((await otpVisible(page)) || (await signInFormRendered(page)))
    ) {
      const urls = { appUrl: `${targetOrigin}/`, signInUrl: validatedLoginUrl }
      const opening = { ...urls, timeoutMs: deps.timeoutMs, assertLive, appCookies }
      await openSignedInAtProvider(signInBrowser, opening)
    }
    // The page stays open while its session is read and proven: from here on it writes nothing.
    writes.markSignedIn()
    // A throttled sign-in request signs nobody in, whatever anonymous cookies (such as a CSRF one) the app set.
    const seen = await observer.settleCustody()
    const limited = signInRateLimit({
      ...{ exchanges: seen.exchanges, typed, responderOf, secrets: secretsIn(seen.exchanges) },
    })
    if (limited?.stoppedSignIn)
      throw new PersonaRateLimitedError(limited.message, limited.retryAfterSec)
    // Structural completion check (vendor-agnostic): still on the login origin with the sign-in form rendered means
    // the login did not complete — rejected credentials, or any interactive challenge (CAPTCHA, anti-bot) blocking it.
    if (
      (proof.kind === 'mailed' && (await asksToSignInAgain(page))) ||
      (new URL(page.url()).origin === loginTarget.url.origin && (await signInFormRendered(page)))
    ) {
      await assertNoDroppedSecureCookie()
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
    // Every in-scope origin's own storage: its tokens are candidates for that origin only, below what the wire showed.
    const storageRead = await readContextStorageState(context, page)
    const storageState = normalizePlaywrightStorageState(storageRead.state)
    const storage = storageStateTokenCandidates(
      storageState,
      whenCanonicalOrigin(origin => isOriginInScope(origin, persona.originAllowlist)),
    )
    const storageTokens = storage.map(candidate => candidate.value)
    const storageByOrigin = storageByOriginInScope(storageState, persona.originAllowlist)
    // Value-flow sign-in custody: the capture exchange that carried the vault password into a consumed credential.
    const capture = await observer.settleCustody()
    // Token headers seen on the wire are that origin's credential: its storage never adds a guessed bearer beside them.
    const { wireBearers } = observer.snapshot()
    const loginBearers = selectLoginWireTruthBearers(
      targetOrigin,
      wireBearers,
      storage.filter(candidate => !provenOrigins.has(candidate.origin)),
    )
    const { primary: bearerToken } = loginBearers
    // Beside candidate headers, cookies are a session only when the app's answers say so, and a bearer only when the
    // page sent it (a token merely found in storage may be one of those headers).
    const stands =
      candidates.size === 0
        ? bearerToken !== null || cookieRecords.length > 0
        : provenOrigins.size > 0 ||
          settled.cookies === 'stand' ||
          selectLoginWireTruthBearers(targetOrigin, wireBearers, []).primary !== null
    const { cookies } = settled
    const first = { byOrigin: candidateHeaders(candidates), usedTotpStep, cookies }
    if (!stands) {
      if (settled.needsSecondSignIn || cookies === 'undecided')
        return { kind: 'needs_second_sign_in', first, standing: null }
      await assertNoDroppedSecureCookie()
      if (candidates.size > 0)
        throw new UnprovenSessionHeadersError(
          unprovenHeadersMessage(validatedLoginUrl, settled.unproven),
        )
      throw new PersonaAuthError(
        refusalCode(proof),
        `Browser login on ${validatedLoginUrl} produced no session cookies, token headers or Bearer JWT for allowlisted origins.` +
          (storageRead.unread.length > 0 ? ` ${unreadPlanesNote(storageRead.unread)}` : ''),
      )
    }

    const signIn = deriveSignInOperation(capture.exchanges, password)
    console.info(
      JSON.stringify({
        type: 'auth.sign_in_operation.derived',
        ...{ persona: persona.handle, provedBy: proof.kind },
        ...(signIn.kind === 'ok'
          ? {
              target: {
                ...signIn.target,
                path: shownPath(signIn.target.path, hiddenNow(capture.exchanges)),
              },
            }
          : { refused: signIn.reason }),
      }),
    )
    const session = browserLoginSession({
      ...{ settled, bearers: loginBearers, storageTokens, storageByOrigin },
      cookies: attestIssuedSameSite(cookieRecords, capture.exchanges, []),
      interceptedBearers: observer.snapshot().interceptedBearers,
      serviceTokens: writes.serviceTokens(),
      exchanges: capture.exchanges,
      allowlist: persona.originAllowlist,
      fallbackOrigin: loginTarget.url.origin,
      custodyManifest: captureCustodyManifest(capture),
    })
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
      session,
    }
    if (settled.needsSecondSignIn)
      return { kind: 'needs_second_sign_in', first, standing: { session, result } }
    assertPersonalCredentials(validatedLoginUrl, session, request.peerCredentials())
    assertNotContained()
    deps.finishSession(persona.sessionPath, session, persist)
    if (afterSignIn.kind === 'use_page') {
      assertNotContained()
      writes.beginOperatorStep()
      await afterSignIn.run(page)
    }
    return { kind: 'signed_in', result }
  } catch (error) {
    // What a closed browser or a severed proxy reports after a trip is no sign-in failure.
    assertNotContained()
    // Every sign-in failure on an open page (Kovo's own refusal or a browser error such as a Playwright timeout)
    // carries what the browser saw: step, page, status, rendered inputs and the app's or IdP's error answers.
    // A kill-switch trip is no sign-in failure and propagates as is.
    if (browser === undefined || error instanceof KillSwitchTrippedError) throw error
    if (error instanceof PersonaAuthError && error.observation !== null) throw error
    throw await describeSignInFailure({
      ...{ error, step, blocks, typed, responderOf, secretsIn, codeTyped },
      cover: covering.cover,
      ...{ typedSecrets: typedSecrets(), account: email },
      ...{ mailed: mailed !== null, networkChanged: network.dropped() },
      droppedBeforeSecret: network.droppedBeforeSecret(),
      ...{ page: browser.page, policy: browser.policy, observer: browser.observer },
      atProvider: browser.writes.standsAtProvider(),
      ...{ providerSearch, emailField, passwordField, validatedLoginUrl },
    })
  } finally {
    containment.release()
    await browser?.close()
  }
}

/** The RFC 6238 default time step. */
export const TOTP_STEP_MS = 30_000

/** The RFC 6238 time step `atMs` falls in; a code of one step signs in once. */
export const totpStepAt = (atMs: number): number => Math.floor(atMs / TOTP_STEP_MS)
