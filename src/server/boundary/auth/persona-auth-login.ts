/**
 * Persona-auth `browser_session` credential login: one universal headless-Chromium login for every app, whether
 * the sign-in form is same-origin, identifier-first, or on an allowlisted cross-origin IdP, with optional TOTP.
 * Inputs and submit controls are found by structural affordances (`login-affordances.data.json`), never by visible
 * text, so a localized login page works exactly like an English one. The strategy calls back into
 * `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { PersonaAuthError, PersonaRateLimitedError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
  PlaywrightFormLocator,
  PlaywrightFormPage,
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
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { cookieAppliesToOrigin } from '../custody/vault-bundle.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import { openLabVendorRelay } from '../browser/lab-vendor-relay.ts'
import type { LabVendorRelay } from '../browser/lab-vendor-relay.ts'
import { isMailSignIn, type PersonaLoginConfig } from '../../../domain.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { chooseSubmitControl, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { signInErrorResponses, withoutSecrets, type SignInResponder } from './login-observation.ts'
import {
  allowedHostnames,
  captureStorageSnapshot,
  isOriginInScope,
  personaCookieRecords,
} from './persona-auth-cookies.ts'
import { harvestStorageTokenCandidates, selectLoginWireTruthBearers } from './session-liveness.ts'
import {
  installFormContextEgressGuards,
  installFormLoginRouteGuard,
  resolveValidatedFormHosts,
  type InstalledFormLoginGuard,
} from './persona-auth-browser.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { newHardenedBrowserContext } from '../browser/launch.ts'
import { detectInteractiveProxyResponseError } from './browser-session-auth-interactive.ts'
import { isLabCredentialOrigin, resolveAuthOriginPolicy } from './auth-origin-policy.ts'
import { droppedSecureCookieReason } from './lab-secure-cookie.ts'
import { createAuthWireObserver } from './auth-wire-observer.ts'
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
  isRenderedInput,
  loginFieldSelector,
  OTP_INPUT,
  SSO_HANDOFF_LINK,
  type LoginFieldSelector,
  type StepWait,
} from './sign-in-fields.ts'
import type { CredentialAuthRequest } from './spi.ts'
import { signedInPageGets } from './signed-in-page-gets.ts'
import { captureCustodyManifest } from './observed-custody-manifest.ts'
import { deriveSignInOperation } from './observed-sign-in-operation.ts'
import { blockedSignInReason, createSignInBlockRecorder } from './sign-in-blocked-requests.ts'
import type { SignInStepHandle, SignInStepIntent } from './form-login-write-guard.ts'
import { SignInPageActivity } from './sign-in-page-activity.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import {
  navigationStatus,
  observeSignInPage,
  refusedBeforeControl,
  type SignInStep,
} from './sign-in-observation.ts'
import { signInFactorCode, type SignInFactorRun } from './factor-custody.ts'
import {
  awaitMailedSecret,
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
import { otherWayIn, reachSignInProvider } from './provider-control.ts'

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
  // The persona's own origins carry its credentials; the host-registered lab sign-in providers are auth-only.
  const policy = resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: loginTarget.url,
    allowlist: persona.originAllowlist,
    allowLocalLab: plaintext === 'local_lab',
    idpOrigins: labSignIn.idpOrigins,
    assetOrigins: labSignIn.assetOrigins,
    scopePolicy: undefined,
    custodyManifest: undefined,
  })
  const writes = policy.signInWrites
  if (writes === null)
    throw new Error('A form_login policy always guards the writes of its sign-in.')
  const totpSeed = typeof ext.totpSeed === 'string' ? ext.totpSeed : ''
  if (totpSeed && !parseTotpSeed(totpSeed)) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Persona TOTP seed is not valid base32 or a supported otpauth:// URI.',
    )
  }
  const validatedLoginUrl = loginTarget.url.toString()

  const pinnedHosts = await resolveValidatedFormHosts(
    deps,
    [
      normalizeHostname(loginTarget.url.hostname),
      normalizeHostname(new URL(targetOrigin).hostname),
      ...allowedHostnames(persona.originAllowlist),
      ...[...policy.personaOrigins, ...policy.idpOrigins, ...labSignIn.assetOrigins].map(origin => {
        try {
          return normalizeHostname(new URL(origin).hostname)
        } catch {
          return ''
        }
      }),
    ],
    policy,
  )

  let browser: PlaywrightFormBrowserLike | undefined
  let context: PlaywrightFormContext | undefined
  let page: PlaywrightFormPage | undefined
  let loopbackProxy: EgressLoopbackProxy | undefined
  let vendorRelay: LabVendorRelay | undefined
  let guard: InstalledFormLoginGuard | undefined
  const observer = createAuthWireObserver({
    policy,
    exactOriginHeadersOnly: false,
    recordCustody: true,
    onNavigationOrigin: undefined,
    publicHeaders: labSignIn.publicHeaders,
  })
  const blocks = createSignInBlockRecorder()
  const activity = new SignInPageActivity(deps.signInTimers)

  const otpVisible = async (p: PlaywrightFormPage): Promise<boolean> =>
    (await p.locator(OTP_INPUT).first().count()) > 0
  // A sign-in that kept no session because the browser dropped a plain-HTTP `Secure` cookie fails with that reason.
  const assertNoDroppedSecureCookie = async (): Promise<void> => {
    const { exchanges } = await observer.settleCustody()
    const reason = droppedSecureCookieReason(
      `Browser login on ${validatedLoginUrl}`,
      exchanges,
      origin => isLabCredentialOrigin(policy, origin),
    )
    if (reason) throw new PersonaAuthError('AUTH_FAILED', reason)
  }
  const emailField = loginFieldSelector(config.emailField, LOGIN_AFFORDANCES.identifier)
  const passwordField = loginFieldSelector(config.passwordField, LOGIN_AFFORDANCES.password)
  // A signed-in page may keep a hidden password input (a change-password dialog); a sign-in form that hid its password
  // input again still renders its identifier.
  const signInFormRendered = async (p: PlaywrightFormPage): Promise<boolean> => {
    const passwords = p.locator(passwordField.selector)
    if ((await passwords.count()) === 0) return false
    if ((await passwords.filter({ visible: true }).count()) > 0) return true
    return (await p.locator(emailField.selector).filter({ visible: true }).count()) > 0
  }
  // A page without passwords is its sign-in page again when it is the same address and still asks for the email.
  const asksToSignInAgain = async (p: PlaywrightFormPage): Promise<boolean> => {
    const at = new URL(p.url())
    const { origin, pathname } = loginTarget.url
    if (at.origin !== origin || at.pathname !== pathname) return false
    return (await p.locator(emailField.selector).filter({ visible: true }).count()) > 0
  }
  // The step a failure happens on (set as each step starts) and the sign-in page's status (`SignInObservation`).
  let step: SignInStep = 'open_sign_in'
  let navStatus: number | null = null
  // Every value typed into the page, so the observation can name the app's or IdP's error answer to it.
  const typed: string[] = []
  const fill = async (field: PlaywrightFormLocator, value: string): Promise<void> => {
    writes.beforeTyping()
    typed.push(value)
    await field.fill(value, { timeout: 5_000 })
  }
  // The one actionable submit control to click; with none (or several) Enter in the field just filled.
  const submitOf = async (p: PlaywrightFormPage, filled: PlaywrightFormLocator) => {
    const choice = await chooseSubmitControl(p, LOGIN_AFFORDANCES.submitControls)
    return async (submitting: SignInStepHandle): Promise<void> => {
      console.info(
        JSON.stringify({
          type: 'auth.sign_in_submit',
          persona: persona.handle,
          step,
          ...(choice.kind === 'click'
            ? { via: 'click', selector: choice.selector }
            : { via: 'enter', reason: choice.reason }),
        }),
      )
      // Until the control takes a click, whatever the page submits is its own doing and not the press.
      if (choice.kind === 'click') await choice.control.hover?.({ timeout: 5_000 })
      submitting.press()
      await (choice.kind === 'click'
        ? choice.control.click({ timeout: 5_000 })
        : filled.press('Enter', { timeout: 5_000 }))
    }
  }
  // Submit a step and wait for what the page shows next. A form that only went away may not have posted yet (it reads
  // first, or an identity provider sends the browser back to post), so such a step lasts until the page falls silent.
  // Either way it then waits for the answers still due (`withSubmit`): none may reach the page of the next step. An empty
  // `next`: the page need not show anything in particular.
  const submitStep = async (
    p: PlaywrightFormPage,
    intent: SignInStepIntent,
    act: (submitting: SignInStepHandle) => Promise<void>,
    next: readonly StepWait[],
  ): Promise<void> => {
    activity.begin(intent.kind === 'mfa' ? intent.typed : null)
    await writes.withSubmit(intent, deps.timeoutMs, async submitting => {
      await act(submitting)
      const reached = await firstReached(p, next, deps.timeoutMs)
      if (next.length === 0 || reached?.state === 'hidden')
        await activity.quiet(submitting.over, deps.timeoutMs)
    })
  }
  const responderOf = (origin: string): SignInResponder | null => {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return null
    if (policy.personaOrigins.has(normalized)) return 'app'
    return policy.idpOrigins.has(normalized) ? 'identity_provider' : null
  }

  // Faked vendor pages carry no persona credential: the typed password, TOTP seed and configured headers never leave.
  const vendorSecrets = [password, totpSeed, ...Object.values(ext.headers ?? {})]
  let usedTotpStep: number | null = null
  // The app's own token headers, as its signed-in page sent them: candidates until the app's answers prove them.
  const candidatesIn = (exchanges: readonly CapturedExchange[]) =>
    issuedSessionHeaders({
      exchanges,
      typed,
      issuesSessions: origin => responderOf(origin) !== null,
      receivesCredentials: origin => isOriginInScope(origin, persona.originAllowlist),
    })
  // The mailed link works once and is itself a credential: it is no page to ask for again.
  const signedInGets = (exchanges: readonly CapturedExchange[]): string[] =>
    signedInPageGets(exchanges, typed).filter(url => mailed?.kind !== 'link' || url !== mailed.url)
  // One vendor session per sign-in context: routed vendor requests and the relay's redirect hops share its cookies.
  const vendorCustody = { session: new LabVendorSession(), secrets: () => vendorSecrets }
  // The account belongs to the lab's sign-in provider: a password form on the same page is never filled in.
  const provider = isMailSignIn(config.signInVia) ? undefined : config.signInVia
  const viaProvider = provider !== undefined
  // The account has no password: its secret step is the mail the app sends it, a fresh one for each sign-in.
  const mail = labSignIn.emailCode.kind === 'lab_mail' ? labSignIn.emailCode : null
  if (isMailSignIn(config.signInVia) && (mail === null || plaintext !== 'local_lab'))
    throw new PersonaAuthError('AUTH_FAILED', NO_LAB_MAIL)
  let mailed: MailedSecret | null = null
  const refusedCode = viaProvider || mail !== null ? 'AUTH_FAILED' : 'INVALID_CREDENTIALS'
  const providerSearch = {
    ...{ loginUrl: validatedLoginUrl, timeoutMs: deps.timeoutMs, blocks },
    signIn: signInThrough(labSignIn, provider),
    assertLive: () => {
      deps.killSwitch.assertAllowed(tenantId)
      signal?.throwIfAborted()
    },
  }

  try {
    vendorRelay = await openLabVendorRelay(labSignIn.vendorRoutes, {
      custody: vendorCustody,
      // The sign-in page itself shows a refused hop (`x-kovo-egress-denied`); nothing reaches a vendor host.
      onRefused: () => undefined,
    })
    loopbackProxy = await deps.createFormLoopbackProxy({
      policy,
      pinnedHosts,
      labVendorUpstreams: vendorRelay.upstreams,
      onDenied: blocks.onDenied,
    })
    browser = await deps.launchBrowser(pinnedHosts)
    context = await newHardenedBrowserContext(browser, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: loopbackProxy.proxyConfig,
    })
    activity.attach(context)
    await installFormContextEgressGuards(deps, context, policy)
    guard = await installFormLoginRouteGuard(deps, context, {
      policy,
      pinnedHosts,
      observer,
      vendor: {
        routes: labSignIn.vendorRoutes,
        session: vendorCustody.session,
        secrets: vendorSecrets,
      },
      declaredHeaders: {
        operator: asRawCallerHeaders(ext.headers ?? {}),
        lab: labSignIn.publicHeaders,
      },
      ...{ onRefusedWrite: blocks.onRefusedWrite, onRefusedHop: blocks.onRefusedHop },
    })

    page = await context.newPage()
    await guard.attachPage(page)
    activity.attachPage(page)
    observer.attach(page)
    blocks.attach(page)
    const navRes = await page.goto(validatedLoginUrl, {
      waitUntil: 'domcontentloaded',
      timeout: deps.timeoutMs,
    })
    navStatus = navigationStatus(navRes)
    // An egress-gateway denial (`x-kovo-egress-denied`) is the login failure itself, never a page without inputs.
    const egressDenial = await detectInteractiveProxyResponseError(navRes, validatedLoginUrl)
    if (egressDenial) throw new PersonaAuthError('AUTH_FAILED', egressDenial)

    const emailSelector = emailField.selector
    const passwordSelector = passwordField.selector
    // Each step waits for what the page renders next (a client-rendered sign-in form appears after load), bounded by
    // the sign-in step budget (`deps.timeoutMs`); a page that never renders it fails at that step.
    const renders = (selector: string) => ({ selector, state: 'visible' as const })
    // A declared field the page does not render fails closed (never a fallback guess or an empty credential).
    const assertDeclaredFieldRendered = async (
      field: LoginFieldSelector,
      label: 'emailField' | 'passwordField',
    ): Promise<void> => {
      if (field.kind !== 'declared') return
      if (await isRenderedInput(page!.locator(field.selector).first())) return
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Declared login ${label} "${field.name}" was not found on ${page!.url()}; refusing to submit credentials.`,
      )
    }
    const hasCredentialInput = async (): Promise<boolean> =>
      (await page!.locator(emailSelector).first().count()) > 0 ||
      (await page!.locator(passwordSelector).first().count()) > 0
    // A lab with Kovo's fake sign-in provider: its page is one more way a sign-in starts (`lab-idp-sign-in.ts`).
    const { vendorRoutes } = labSignIn
    const labIdp = hasLabIdp(vendorRoutes)
    const signInInputs = [
      renders(emailSelector),
      renders(passwordSelector),
      ...(labIdp ? [renders(LAB_IDP_FORM)] : []),
    ]
    const atLabIdp = () => labIdpRequest(vendorRoutes, page!.url())
    // In such a lab the hand-off may also be the page's one submit button (a "continue with the provider" form).
    const continueButton = async () => {
      if (!labIdp || (await hasCredentialInput())) return null
      const only = await chooseSubmitControl(page!, LOGIN_AFFORDANCES.submitControls)
      return only.kind === 'click' ? only.control : null
    }
    if (viaProvider) {
      step = 'provider_control'
      await reachSignInProvider(page, providerSearch, signInInputs)
    } else {
      const reached = [...signInInputs, renders(SSO_HANDOFF_LINK)]
      const started = firstReached(page, reached, deps.timeoutMs)
      if (labIdp) {
        // That page renders none of the inputs waited for: once it has loaded, its button is enough to go on.
        const loaded = page.waitForLoadState?.('networkidle', { timeout: deps.timeoutMs })
        await Promise.race([started, loaded?.catch(() => undefined) ?? started])
      }
      if ((await continueButton()) === null) await started
      // A page with no credential inputs that links into an authorization endpoint is an SSO hand-off; a page that
      // already renders a login form is never derailed into a side IdP link, such as a social sign-in button (an account
      // that signs in there says so: `signInVia`).
      if (atLabIdp() === null && !(await hasCredentialInput())) {
        const ssoLink = page.locator(SSO_HANDOFF_LINK).first()
        const handOff = (await ssoLink.count()) > 0 ? ssoLink : await continueButton()
        if (handOff !== null) {
          const go = async ({ press }: SignInStepHandle): Promise<void> => {
            press()
            await handOff.click({ timeout: 5_000 })
          }
          await submitStep(page, { kind: 'handoff' }, go, signInInputs)
        }
      }
    }
    const labRequest = atLabIdp()
    if (labRequest !== null) {
      step = 'identifier'
      const account = { email, password }
      const idpPage = page
      const answer = () => answerLabIdp(idpPage, vendorRoutes, labRequest, account, deps.timeoutMs)
      const gone = { selector: LAB_IDP_FORM, state: 'hidden' } as const
      await submitStep(idpPage, { kind: 'handoff' }, answer, [gone])
    } else if (mail !== null) {
      await assertDeclaredFieldRendered(emailField, 'emailField')
      const emailInput = page.locator(emailSelector).first()
      if (!(await isRenderedInput(emailInput)))
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `Could not locate an email input on ${validatedLoginUrl} to ask for the account's mail.`,
        )
      step = 'identifier'
      await fill(emailInput, email)
      const submit = await submitOf(page, emailInput)
      // Only a message that comes after the press is this sign-in's own.
      const sinceId = await mail.mailbox.newestId()
      const next = mail.secret === 'code' ? [renders(OTP_INPUT)] : []
      await submitStep(page, { kind: 'identifier', typed: email }, submit, next)
      step = 'mail'
      mailed = await awaitMailedSecret({
        ...{ mail, email, sinceId, timeoutMs: deps.timeoutMs, timers: deps.signInTimers },
        isLabOrigin: origin => isLabCredentialOrigin(policy, origin),
        assertLive: providerSearch.assertLive,
      })
      if (mailed.kind === 'link') {
        const { url } = mailed
        const mailPage = page
        const open = async ({ press }: SignInStepHandle): Promise<void> => {
          press()
          navStatus = navigationStatus(
            await mailPage.goto(url, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs }),
          )
        }
        await submitStep(page, { kind: 'mailed_link', url }, open, [])
      } else if (!(await otpVisible(page)))
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `The app mailed ${email} a code, but ${page.url()} shows no one-time-code field to type it in ` +
            '(an input with autocomplete="one-time-code").',
        )
    } else {
      await assertDeclaredFieldRendered(emailField, 'emailField')
      if (!(await hasCredentialInput())) {
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `Could not locate an email/username or password input on ${validatedLoginUrl}.`,
        )
      }

      const emailInput = page.locator(emailSelector).first()
      if ((await emailInput.count()) > 0) {
        step = 'identifier'
        await fill(emailInput, email)
        // Identifier-first IdPs reveal the password step only after submitting the identifier; a single-page
        // form already renders it, so both fields are filled and submitted once (never an empty password).
        if (!(await isRenderedInput(page.locator(passwordSelector).first()))) {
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
          await submitStep(page, intent, await submitOf(page, emailInput), next)
        }
      }

      await assertDeclaredFieldRendered(passwordField, 'passwordField')
      const passwordInput = page.locator(passwordSelector).first()
      if ((await passwordInput.count()) > 0) {
        step = 'password'
        await fill(passwordInput, password)
        // The password page goes away (signed in, or on to a code step) or the code step renders on it.
        const intent = { kind: 'secret', typed: password, account: email } as const
        await submitStep(page, intent, await submitOf(page, passwordInput), [
          renders(OTP_INPUT),
          { selector: passwordSelector, state: 'hidden' },
        ])
      }
    }

    await page.waitForLoadState?.('networkidle', { timeout: 5_000 }).catch(() => undefined)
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
      const codePage = page
      // A code field may submit itself on its last digit, so typing the code is part of this submit.
      const enterCode = async (submitting: SignInStepHandle): Promise<void> => {
        await fill(codeInput, code)
        // It may read, or wait a moment, before it posts the code: press nothing until it is silent.
        const left = new AbortController()
        const gone = codeInput.waitFor({ state: 'hidden', timeout: deps.timeoutMs })
        gone.then(
          () => left.abort(),
          () => undefined, // It stayed: the page falling silent, or the step's end, says when to go on.
        )
        await activity.quiet(AbortSignal.any([submitting.over, left.signal]), deps.timeoutMs)
        if (activity.submitted() || !(await isRenderedInput(codeInput))) return
        const submit = await submitOf(codePage, codeInput)
        // Asked again right before the press: a click now would send the code twice, or hit a button of the next page.
        if (!activity.submitted()) await submit(submitting)
      }
      const intent = { kind: 'mfa', typed: code } as const
      await submitStep(codePage, intent, enterCode, [{ selector: OTP_INPUT, state: 'hidden' }])
      await page.waitForLoadState?.('networkidle', { timeout: 5_000 }).catch(() => undefined)
    }
    await page.waitForTimeout(500)

    if (await otpVisible(page)) {
      if (mailed?.kind === 'code')
        throw new PersonaAuthError('AUTH_FAILED', refusedMailMessage(email, mailed.kind))
      throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
    }
    step = 'completion'
    // The page stays open while its session is read and proven: from here on it writes nothing.
    writes.markSignedIn()
    // A throttled sign-in request signs nobody in, whatever anonymous cookies (such as a CSRF one) the app set.
    const seen = await observer.settleCustody()
    const limited = signInRateLimit({ exchanges: seen.exchanges, typed, responderOf })
    if (limited?.stoppedSignIn)
      throw new PersonaRateLimitedError(limited.message, limited.retryAfterSec)
    // Structural completion check (vendor-agnostic): still on the login origin with the sign-in form rendered means
    // the login did not complete — rejected credentials, or any interactive challenge (CAPTCHA, anti-bot) blocking it.
    if (mailed !== null && (await asksToSignInAgain(page))) {
      await assertNoDroppedSecureCookie()
      throw new PersonaAuthError('AUTH_FAILED', refusedMailMessage(email, mailed.kind))
    }
    if (new URL(page.url()).origin === loginTarget.url.origin && (await signInFormRendered(page))) {
      await assertNoDroppedSecureCookie()
      throw new PersonaAuthError(
        refusedCode,
        viaProvider
          ? `The lab's sign-in provider signed the account in, but the app came back to its sign-in page ` +
              `${validatedLoginUrl}: the app refused the provider's answer (its log says why).`
          : `Browser login on ${validatedLoginUrl} did not complete (credentials rejected or an interactive challenge ` +
              'blocked the submit; Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based ' +
              'persona instead).',
      )
    }

    // Every path's cookies: a `urls` argument would also path-match and drop `Path=/app` ones. Identity-provider
    // cookies stay out, so they never pass for this app's session.
    const cookieRecords = personaCookieRecords(await context.cookies()).filter(cookie =>
      persona.originAllowlist.some(entry => {
        const origin = URL.parse(entry)
        return origin !== null && cookieAppliesToOrigin(cookie, origin)
      }),
    )
    const candidates = candidatesIn(seen.exchanges)
    const settled = await settleSessionHeaders({
      ...{ deps, persona: persona.handle, identifier: email, candidates, pass, signal, tenantId },
      held: persona.session ?? null,
      verifyUrl: config.verifyPath
        ? URL.parse(config.verifyPath, config.verifyOrigin ?? targetOrigin)
        : null,
      pages: signedInGets(seen.exchanges).filter(url =>
        isOriginInScope(new URL(url).origin, persona.originAllowlist),
      ),
      scope: { allowlist: persona.originAllowlist, plaintext },
      cookies: cookieRecords,
      declared: ext.headers ?? {},
    })
    const { provenOrigins } = settled
    const storage = await harvestStorageTokenCandidates(page)
    const storageTokens = storage.map(candidate => candidate.value)
    const storageByOrigin = await captureStorageSnapshot(page, persona.originAllowlist)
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
          settled.cookieStands ||
          selectLoginWireTruthBearers(targetOrigin, wireBearers, []).primary !== null
    const first = { byOrigin: candidateHeaders(candidates), usedTotpStep }
    if (!stands) {
      if (settled.needsSecondSignIn) return { kind: 'needs_second_sign_in', first, standing: null }
      await assertNoDroppedSecureCookie()
      if (candidates.size > 0)
        throw new UnprovenSessionHeadersError(
          unprovenHeadersMessage(validatedLoginUrl, settled.unproven),
        )
      throw new PersonaAuthError(
        refusedCode,
        `Browser login on ${validatedLoginUrl} produced no session cookies, token headers or Bearer JWT for allowlisted origins.`,
      )
    }

    const signIn = deriveSignInOperation(capture.exchanges, password)
    console.info(
      JSON.stringify({
        type: 'auth.sign_in_operation.derived',
        persona: persona.handle,
        ...(signIn.kind === 'ok' ? { target: signIn.target } : { refused: signIn.reason }),
      }),
    )
    const session = browserLoginSession({
      ...{ settled, bearers: loginBearers, storageTokens, storageByOrigin },
      cookies: attestIssuedSameSite(cookieRecords, capture.exchanges, []),
      interceptedBearers: observer.snapshot().interceptedBearers,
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
    deps.finishSession(persona.sessionPath, session, persist)
    if (afterSignIn.kind === 'use_page') {
      deps.killSwitch.assertAllowed(tenantId)
      writes.beginOperatorStep()
      await afterSignIn.run(page)
    }
    return { kind: 'signed_in', result }
  } catch (error) {
    // Every sign-in failure on an open page (Kovo's own refusal or a browser error such as a Playwright timeout)
    // carries what the browser saw: step, page, status, rendered inputs and the app's or IdP's error answers.
    // A kill-switch trip is no sign-in failure and propagates as is.
    if (!page || error instanceof KillSwitchTrippedError) throw error
    if (error instanceof PersonaAuthError && error.observation !== null) throw error
    const { exchanges } = await observer.settleCustody()
    // What either sign-in of a pair was issued may be a live token: an error answer never repeats it.
    const secrets = [
      ...vendorSecrets,
      ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
      ...candidateValues(candidateHeaders(candidatesIn(exchanges))),
    ]
    const errorResponses = signInErrorResponses({
      exchanges,
      typed,
      responderOf,
      secrets,
    })
    const blockedRequests = blocks.blockedRequests(secrets)
    // A request Kovo itself refused is said first, and never reads as a refusal of the credentials.
    const blocked = blockedSignInReason(blockedRequests, errorResponses)
    const failedPage = page
    // The app refused what Kovo typed into its password form: the account may be one of the lab's sign-in provider.
    const formRefused =
      blocked === null &&
      typed.length > 0 &&
      error instanceof PersonaAuthError &&
      error.code === 'INVALID_CREDENTIALS'
    const observation = await observeSignInPage(
      page,
      step,
      navStatus,
      {
        identifier: emailField.selector,
        password: passwordField.selector,
        oneTimeCode: OTP_INPUT,
        ssoLink: SSO_HANDOFF_LINK,
      },
      errorResponses,
      blockedRequests,
      async () => (formRefused ? await otherWayIn(failedPage, providerSearch) : null),
    )
    const lead = blocked === null ? refusedBeforeControl(observation) : `${blocked} `
    // The throttled sign-in request itself stays rate limiting, whatever else was refused beside it.
    if (error instanceof PersonaRateLimitedError)
      throw new PersonaRateLimitedError(
        lead + withoutSecrets(error.message, secrets),
        error.retryAfterSec,
        observation,
      )
    // A throttled request explains the failure at any step, and never reads as a refusal of the credentials. An MFA or
    // origin-policy stop is its own verdict.
    const limited =
      blocked === null &&
      !(
        error instanceof PersonaAuthError &&
        (error.code === 'MFA_REQUIRED' || error.code === 'ORIGIN_REFUSED')
      )
        ? signInRateLimit({ exchanges, typed, responderOf })
        : null
    if (limited !== null)
      throw new PersonaRateLimitedError(
        withoutSecrets(limited.message, secrets),
        limited.retryAfterSec,
        observation,
      )
    if (error instanceof UnprovenSessionHeadersError)
      throw new UnprovenSessionHeadersError(`${lead}${error.message}`, observation)
    if (error instanceof PersonaAuthError) {
      // The page stayed on its form because Kovo stopped the sign-in: what a refused form may mean is no second cause.
      if (blocked !== null && error.code === 'INVALID_CREDENTIALS')
        throw new PersonaAuthError('AUTH_FAILED', blocked, observation)
      throw new PersonaAuthError(error.code, `${lead}${error.message}`, observation)
    }
    const reason = error instanceof Error ? error.message : String(error)
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${lead}The sign-in browser failed at step ${step} on ${validatedLoginUrl}: ${reason}`,
      observation,
    )
  } finally {
    await page?.close().catch(() => undefined)
    await context?.close().catch(() => undefined)
    await guard?.dispose()
    await browser?.close().catch(() => undefined)
    await loopbackProxy?.close().catch(() => undefined)
    await vendorRelay?.close()
  }
}

/** The RFC 6238 default time step. */
export const TOTP_STEP_MS = 30_000

/** The RFC 6238 time step `atMs` falls in; a code of one step signs in once. */
export const totpStepAt = (atMs: number): number => Math.floor(atMs / TOTP_STEP_MS)
