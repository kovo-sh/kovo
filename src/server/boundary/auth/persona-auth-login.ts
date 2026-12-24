/**
 * Persona-auth `browser_session` credential login: one universal headless-Chromium login for every app, whether
 * the sign-in form is same-origin, identifier-first, or on an allowlisted cross-origin IdP, with optional TOTP.
 * Inputs and submit controls are found by structural affordances (`login-affordances.data.json`), never by visible
 * text, so a localized login page works exactly like an English one. The strategy calls back into
 * `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { createHmac } from 'node:crypto'
import {
  CLOSE_AFTER_SIGN_IN,
  PersonaAuthError,
  PersonaRateLimitedError,
} from './persona-auth-types.ts'
import type {
  AfterSignIn,
  AuthenticateResult,
  CredentialPlaintextGrant,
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
import { refreshIntervalSecOf, resolveRefreshCadence } from './persona-refresh-flight.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import { openLabVendorRelay } from '../browser/lab-vendor-relay.ts'
import type { LabVendorRelay } from '../browser/lab-vendor-relay.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { chooseSubmitControl, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { signInErrorResponses, type SignInResponder } from './login-observation.ts'
import {
  allowedHostnames,
  allowlistOrigins,
  buildImportedBundle,
  captureStorageSnapshot,
  isOriginInScope,
  personaCookieRecords,
} from './persona-auth-cookies.ts'
import {
  bindWireTruthBearers,
  harvestStorageTokenCandidates,
  selectLoginWireTruthBearers,
} from './session-liveness.ts'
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
import { proveIssuedSessionHeaders } from './issued-session-custody.ts'
import { recordIssuedHeaders } from '../custody/vault-browser-session.ts'
import type { SignInPeers } from './issued-header-peers.ts'
import { issuedSessionHeaders } from './issued-session-headers.ts'
import { signedInPageGets } from './signed-in-page-gets.ts'
import { captureCustodyManifest } from './observed-custody-manifest.ts'
import { deriveSignInOperation } from './observed-sign-in-operation.ts'
import { blockedSignInReason, createSignInBlockRecorder } from './sign-in-blocked-requests.ts'
import type { SignInStepHandle, SignInStepIntent } from './form-login-write-guard.ts'
import { SignInPageActivity } from './sign-in-page-activity.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import { navigationStatus, observeSignInPage, type SignInStep } from './sign-in-observation.ts'
import { answerLabIdp, hasLabIdp, LAB_IDP_FORM, labIdpRequest } from './lab-idp-sign-in.ts'

/** One-time-code input by its HTML autofill token / OTP field name (never by label copy). */
const OTP_INPUT = 'input[autocomplete="one-time-code"], input[name*="otp" i]'
/** OAuth authorization-request link (RFC 6749 §4.1.1 required parameters) or an explicit operator marker. */
const SSO_HANDOFF_LINK = '[data-kovo-sso], a[href*="client_id="][href*="response_type="]'

/** Present in the DOM and, when the driver can tell, visible (a hidden autofill decoy is not the next step). */
async function isRenderedInput(locator: PlaywrightFormLocator): Promise<boolean> {
  if ((await locator.count()) === 0) return false
  return locator.isVisible ? await locator.isVisible() : true
}

/** One state a sign-in step waits for: Playwright `locator.waitFor` on the selector's first match. */
interface StepWait {
  readonly selector: string
  readonly state: 'visible' | 'hidden'
}

/**
 * Wait until the first of `waits` holds (Playwright `locator.waitFor`), within `timeoutMs`; null when none does.
 * Not reaching any of them is no error here: the step's own structural check right after names the failure.
 */
async function firstReached(
  page: PlaywrightFormPage,
  waits: readonly StepWait[],
  timeoutMs: number,
): Promise<StepWait | null> {
  return await Promise.any(
    waits.map(async w => {
      await page.locator(w.selector).first().waitFor({ state: w.state, timeout: timeoutMs })
      return w
    }),
  ).catch(() => null)
}

/**
 * Exact `name` attribute match for an operator-declared login field (`config.emailField` / `passwordField`).
 * The value is a CSS double-quoted string, so only `\` and `"` need escaping; bracketed form names such as
 * `person[login_identity]` match verbatim.
 */
function declaredFieldSelector(name: string): string {
  const escaped = name.replaceAll('\\', '\\\\').replaceAll('"', '\\"')
  return `input[name="${escaped}"]`
}

/** A declared field resolves to its exact selector (no affordance fallback); an undeclared one to the catalog. */
type LoginFieldSelector =
  | { readonly kind: 'declared'; readonly name: string; readonly selector: string }
  | { readonly kind: 'affordance'; readonly selector: string }

function loginFieldSelector(declared: string | undefined, affordance: string): LoginFieldSelector {
  return declared
    ? { kind: 'declared', name: declared, selector: declaredFieldSelector(declared) }
    : { kind: 'affordance', selector: affordance }
}

/**
 * Universal browser credential login through the persona's origin allowlist plus the lab sign-in identity providers
 * the host registered for it (`labSignIn`: navigate and submit only, never a credential origin), answering a one-time
 * code step from the persona's TOTP seed or the provider's development test code. Every navigation/subresource is
 * origin-guarded and DNS-pinned.
 * Without a configured `loginUrl` the login page is the app root (`<targetOrigin>/`): an app signing in elsewhere
 * sets `loginUrl` (`kovo persona add --login-url`); Kovo never guesses sign-in paths.
 */
export async function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  plaintext: CredentialPlaintextGrant,
  labSignIn: PersonaSignIn,
  peers: SignInPeers,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
  afterSignIn: AfterSignIn = CLOSE_AFTER_SIGN_IN,
): Promise<AuthenticateResult> {
  deps.killSwitch.assertAllowed(tenantId ?? null)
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
  if (totpSeed && !normalizeTotpSeed(totpSeed)) {
    throw new PersonaAuthError('AUTH_FAILED', 'Persona TOTP seed is not valid base32.')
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
  })
  const blocks = createSignInBlockRecorder()
  const activity = new SignInPageActivity()

  const otpVisible = async (p: PlaywrightFormPage): Promise<boolean> =>
    (await p.locator(OTP_INPUT).first().count()) > 0
  // A sign-in that kept no session because the browser dropped a plain-HTTP `Secure` cookie fails with that reason.
  const assertNoDroppedSecureCookie = async (): Promise<void> => {
    const { exchanges } = await observer.settleCustody()
    const reason = droppedSecureCookieReason(validatedLoginUrl, exchanges, origin =>
      isLabCredentialOrigin(policy, origin),
    )
    if (reason) throw new PersonaAuthError('AUTH_FAILED', reason)
  }
  const emailField = loginFieldSelector(config.emailField, LOGIN_AFFORDANCES.identifier)
  const passwordField = loginFieldSelector(config.passwordField, LOGIN_AFFORDANCES.password)
  // The step a failure happens on (set as each step starts) and the sign-in page's status (`SignInObservation`).
  let step: SignInStep = 'open_sign_in'
  let navStatus: number | null = null
  // Every value typed into the page, so the observation can name the app's or IdP's error answer to it.
  const typed: string[] = []
  const fill = async (field: PlaywrightFormLocator, value: string): Promise<void> => {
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
  // Either way it then waits for the answers still due (`withSubmit`): none may reach the page of the next step.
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
      if (reached?.state === 'hidden') await activity.quiet(submitting.over, deps.timeoutMs)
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
  // One vendor session per sign-in context: routed vendor requests and the relay's redirect hops share its cookies.
  const vendorCustody = { session: new LabVendorSession(), secrets: () => vendorSecrets }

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
      declaredHeaders: asRawCallerHeaders(ext.headers ?? {}),
      onRefusedWrite: blocks.onDenied,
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
    const started = firstReached(page, [...signInInputs, renders(SSO_HANDOFF_LINK)], deps.timeoutMs)
    if (labIdp) {
      // That page renders none of the inputs waited for: once it has loaded, its button is enough to go on.
      const loaded = page.waitForLoadState?.('networkidle', { timeout: deps.timeoutMs })
      await Promise.race([started, loaded?.catch(() => undefined) ?? started])
    }
    if ((await continueButton()) === null) await started
    // A page with no credential inputs that links into an authorization endpoint is an SSO hand-off; a page
    // that already renders a login form is never derailed into a side IdP link (e.g. a social sign-in button).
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
    const labRequest = atLabIdp()
    if (labRequest !== null) {
      step = 'identifier'
      const account = { email, password }
      const idpPage = page
      const answer = () => answerLabIdp(idpPage, vendorRoutes, labRequest, account, deps.timeoutMs)
      const gone = { selector: LAB_IDP_FORM, state: 'hidden' } as const
      await submitStep(idpPage, { kind: 'handoff' }, answer, [gone])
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
      const code = totpSeed
        ? generateTotp(totpSeed)
        : labSignIn.emailCode.kind === 'vendor_test_code'
          ? labSignIn.emailCode.code
          : null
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
    // Structural completion check (vendor-agnostic): still on the login origin with a password field rendered means
    // the login did not complete — rejected credentials, or any interactive challenge (CAPTCHA, anti-bot) blocking it.
    const finalUrl = page.url()
    if (
      new URL(finalUrl).origin === loginTarget.url.origin &&
      (await page.locator(passwordSelector).first().count()) > 0
    ) {
      await assertNoDroppedSecureCookie()
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `Browser login on ${validatedLoginUrl} did not complete (credentials rejected or an interactive challenge ` +
          'blocked the submit; Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based ' +
          'persona instead).',
      )
    }

    const cookieRecords = personaCookieRecords(await context.cookies([...persona.originAllowlist]))
    // The app's own token headers, as its signed-in page sent them: only those the app's answers prove sign it in.
    const candidateHeaders = issuedSessionHeaders({
      exchanges: seen.exchanges,
      typed,
      issuesSessions: origin => responderOf(origin) !== null,
      receivesCredentials: origin => isOriginInScope(origin, persona.originAllowlist),
    })
    const verifyUrl = config.verifyPath
      ? URL.parse(config.verifyPath, config.verifyOrigin ?? targetOrigin)
      : null
    const settleHeaders = await proveIssuedSessionHeaders({
      deps,
      persona: persona.handle,
      identifier: email,
      candidates: candidateHeaders,
      peers,
      verifyUrl,
      scope: { allowlist: persona.originAllowlist, plaintext },
      signal,
      tenantId: tenantId ?? null,
    })
    const storage = await harvestStorageTokenCandidates(page)
    const storageTokens = storage.map(candidate => candidate.value)
    const storageByOrigin = await captureStorageSnapshot(page, persona.originAllowlist)
    // Value-flow sign-in custody: the capture exchange that carried the vault password into a consumed credential.
    const capture = await observer.settleCustody()
    // No `await` from here to `finishSession` on the way to a session (`proveIssuedSessionHeaders`).
    const { proven: issuedHeaders, context: contextHeaders, unproven } = settleHeaders()
    const observedHeaders = Object.fromEntries(
      [...candidateHeaders].map(([origin, { headers }]) => [origin, Object.fromEntries(headers)]),
    )
    const issuedValues = [...issuedHeaders.values()].flatMap(headers => [...headers.values()])
    // Token headers seen on the wire are that origin's credential: its storage never adds a guessed bearer beside them.
    const loginBearers = selectLoginWireTruthBearers(
      targetOrigin,
      observer.snapshot().wireBearers,
      storage.filter(candidate => !issuedHeaders.has(candidate.origin)),
    )
    const { primary: bearerToken } = loginBearers
    const headersByOrigin = new Map<string, Record<string, string>>()
    if (ext.headers && typeof ext.headers === 'object') {
      for (const origin of allowlistOrigins(persona.originAllowlist)) {
        headersByOrigin.set(origin, { ...ext.headers })
      }
    }
    // An operator-declared header keeps its declared value.
    const declared = new Set(Object.keys(ext.headers ?? {}).map(name => name.toLowerCase()))
    for (const [origin, headers] of issuedHeaders) {
      const added = [...headers].filter(([name]) => !declared.has(name.toLowerCase()))
      headersByOrigin.set(origin, {
        ...headersByOrigin.get(origin),
        ...Object.fromEntries(added),
      })
      console.info(
        JSON.stringify({
          type: 'auth.session_headers.captured',
          persona: persona.handle,
          origin,
          names: added.map(([name]) => name),
        }),
      )
    }

    if (!cookieRecords.length && !bearerToken && issuedHeaders.size === 0) {
      await assertNoDroppedSecureCookie()
      if (candidateHeaders.size > 0) {
        // The next account to sign in needs these to compare with, or no account of a header-only app ever could.
        const recorded = persist && persona.sessionPath !== undefined
        if (recorded) recordIssuedHeaders(persona.sessionPath!, observedHeaders)
        const reasons = [...new Set(unproven.values())]
        const next = !reasons.includes('no_peer')
          ? "A header is kept only when another account's value in its place signs that account in, on a page or " +
            'verify path that names the account; otherwise use a token-based persona.'
          : recorded
            ? 'No other account has signed in yet to compare them with. They are recorded: sign a second account in, ' +
              'then sign this one in again.'
            : 'No other account has signed in yet to compare them with: sign a second account in first.'
        throw new PersonaAuthError(
          'AUTH_FAILED',
          `Browser login on ${validatedLoginUrl} issued request headers, but no replayed GET proved that they alone ` +
            `sign the persona in (${reasons.join(', ')}). ${next}`,
        )
      }
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `Browser login on ${validatedLoginUrl} produced no session cookies, token headers or Bearer JWT for allowlisted origins.`,
      )
    }

    // Cookies kept while the token headers beside them stayed unproven may be no session at all: say so.
    if (issuedHeaders.size === 0 && !bearerToken && unproven.size > 0)
      console.warn(
        JSON.stringify({
          type: 'auth.session_headers.cookies_only',
          persona: persona.handle,
          reasons: [...new Set(unproven.values())],
        }),
      )

    let session: MintedPersonaSession
    if (!cookieRecords.length && bearerToken && issuedHeaders.size === 0) {
      const claims = decodeJwtPayload(bearerToken)
      session = {
        headerType: 'bearer',
        value: bearerToken,
        adapterUsed: 'browser_session',
        ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
        scrubTokens: [bearerToken, ...storageTokens, ...observer.snapshot().interceptedBearers],
      }
    } else {
      bindWireTruthBearers(headersByOrigin, loginBearers.byOrigin, origin =>
        isOriginInScope(origin, persona.originAllowlist),
      )
      const imported = buildImportedBundle({
        cookies: cookieRecords,
        headersByOrigin,
        storageByOrigin,
        allowlist: persona.originAllowlist,
        fallbackOrigin: loginTarget.url.origin,
      })
      session = { ...imported.session, adapterUsed: 'browser_session' }
      session.scrubTokens = [
        ...new Set([
          ...(session.scrubTokens ?? []),
          ...issuedValues,
          ...(bearerToken
            ? [bearerToken, ...storageTokens, ...observer.snapshot().interceptedBearers]
            : []),
        ]),
      ]
    }
    const signIn = deriveSignInOperation(capture.exchanges, password)
    console.info(
      JSON.stringify({
        type: 'auth.sign_in_operation.derived',
        persona: persona.handle,
        ...(signIn.kind === 'ok' ? { target: signIn.target } : { refused: signIn.reason }),
      }),
    )
    session.custodyManifest = captureCustodyManifest(capture)
    if (candidateHeaders.size > 0) session.issuedHeaders = observedHeaders
    deps.finishSession(persona.sessionPath, session, persist)
    if (persist && contextHeaders.size > 0) peers.withdraw(contextHeaders)
    if (afterSignIn.kind === 'use_page') {
      deps.killSwitch.assertAllowed(tenantId ?? null)
      writes.beginOperatorStep()
      await afterSignIn.run(page)
    }
    const claims = session.headerType === 'bearer' ? decodeJwtPayload(session.value) : null
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'browser_session',
      headerType: session.headerType,
      ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
      // Same wire credentials the session carries: the bearer, token headers + jar cookie values (JWT-shaped ones schedule).
      ...passwordLoginCadence(config, [
        ...(bearerToken ? [bearerToken] : []),
        ...issuedValues,
        ...cookieRecords.map(c => c.value),
      ]),
      pageGets: signedInPageGets(capture.exchanges, typed),
      session,
    }
  } catch (error) {
    // Every sign-in failure on an open page (Kovo's own refusal or a browser error such as a Playwright timeout)
    // carries what the browser saw: step, page, status, rendered inputs and the app's or IdP's error answers.
    // A kill-switch trip is no sign-in failure and propagates as is.
    if (!page || error instanceof KillSwitchTrippedError) throw error
    if (error instanceof PersonaAuthError && error.observation !== null) throw error
    const { exchanges } = await observer.settleCustody()
    const errorResponses = signInErrorResponses({
      exchanges,
      typed,
      responderOf,
      secrets: vendorSecrets,
    })
    const blockedRequests = blocks.blockedRequests(vendorSecrets)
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
    )
    // A request Kovo itself refused is said first, and never reads as a refusal of the credentials.
    const blocked = blockedSignInReason(blockedRequests, errorResponses)
    const lead = blocked === null ? '' : `${blocked} `
    // The throttled sign-in request itself stays rate limiting, whatever else was refused beside it.
    if (error instanceof PersonaRateLimitedError)
      throw new PersonaRateLimitedError(`${lead}${error.message}`, error.retryAfterSec, observation)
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
      throw new PersonaRateLimitedError(limited.message, limited.retryAfterSec, observation)
    if (error instanceof PersonaAuthError) {
      const code =
        blocked !== null && error.code === 'INVALID_CREDENTIALS' ? 'AUTH_FAILED' : error.code
      throw new PersonaAuthError(code, `${lead}${error.message}`, observation)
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

/**
 * Proactive re-login cadence of a password login (the run refresher re-runs this login on the interval): only when a
 * JWT was minted (its own `iat`/`exp` refresh point via `resolveRefreshCadence`) or the operator configured one; a
 * cookie session without either keeps the reactive expiry re-auth (no Chromium relaunch loop).
 */
function passwordLoginCadence(
  config: PersonaLoginConfig,
  credentials: readonly string[],
): { refreshIntervalSec?: number } {
  const cadence = resolveRefreshCadence('browser_session', {
    credentials,
    configuredSec: config.refreshIntervalSec,
    nowMs: Date.now(),
  })
  // The `exp`-less browser band interval is no JWT evidence: unconfigured, it schedules nothing.
  if (cadence.kind === 'fixed' && config.refreshIntervalSec === undefined) return {}
  const refreshIntervalSec = refreshIntervalSecOf('browser_session', cadence)
  return refreshIntervalSec === undefined ? {} : { refreshIntervalSec }
}

/** RFC 6238 TOTP over HMAC-SHA1 (6 digits / 30 s by default). */
export function generateTotp(
  seed: string,
  options: { digits?: number; period?: number; atMs?: number } = {},
): string {
  const normalized = normalizeTotpSeed(seed)
  if (!normalized) throw new PersonaAuthError('AUTH_FAILED', 'TOTP seed is not valid base32.')
  const digits = options.digits ?? 6
  const period = options.period ?? 30
  const counter = Math.floor((options.atMs ?? Date.now()) / 1000 / period)
  const message = Buffer.alloc(8)
  message.writeUInt32BE(Math.floor(counter / 2 ** 32), 0)
  message.writeUInt32BE(counter >>> 0, 4)
  const digest = createHmac('sha1', normalized).update(message).digest()
  // RFC 4226 dynamic truncation: 31-bit big-endian word at the low-nibble offset of the last byte.
  const offset = digest.readUInt8(digest.length - 1) & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 10 ** digits).padStart(digits, '0')
}

/** Accepts raw base32 or an `otpauth://totp/...?secret=...` URI. */
export function normalizeTotpSeed(seed: string): Buffer | null {
  const raw = seed.trim()
  if (!raw) return null
  let secret = raw
  if (/^otpauth:\/\//i.test(raw)) {
    try {
      const url = new URL(raw)
      secret = url.searchParams.get('secret') ?? ''
    } catch {
      return null
    }
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const cleaned = secret.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase()
  if (!cleaned || /[^A-Z2-7]/.test(cleaned)) return null
  let bits = 0
  let value = 0
  const bytes: number[] = []
  for (const char of cleaned) {
    value = (value << 5) | alphabet.indexOf(char)
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return bytes.length ? Buffer.from(bytes) : null
}
