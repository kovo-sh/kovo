/**
 * Persona-auth `browser_session` credential login: one universal headless-Chromium login for every app, whether
 * the sign-in form is same-origin, identifier-first, or on an allowlisted cross-origin IdP, with optional TOTP.
 * Inputs and submit controls are found by structural affordances (`login-affordances.data.json`), never by visible
 * text, so a localized login page works exactly like an English one. The strategy calls back into
 * `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
  PlaywrightFormPage,
} from './persona-auth-types.ts'
import {
  CAPTCHA_PATTERN,
  captchaAbortMessage,
  decodeJwtPayload,
  generateTotp,
  normalizeTotpSeed,
} from './persona-auth-tokens.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import { firstPresentLocator, LOGIN_AFFORDANCES } from './login-affordances.ts'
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
} from './persona-auth-browser.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { newHardenedBrowserContext } from '../browser/launch.ts'

/** Challenge probe: a blocked challenge route, a challenge frame, or a rendered widget / challenge copy. */
async function captchaChallengeVisible(
  p: PlaywrightFormPage,
  captchaRouteHit: boolean,
): Promise<boolean> {
  if (captchaRouteHit) return true
  const frameUrls = p.frames?.().map(f => f.url()) ?? []
  if (frameUrls.some(u => CAPTCHA_PATTERN.test(u))) return true
  const dom = (await p.evaluate(() => {
    const selectors = [
      'iframe[src*="challenges.cloudflare.com"]',
      'iframe[src*="turnstile"]',
      'iframe[src*="recaptcha"]',
      'iframe[src*="hcaptcha"]',
      'iframe[src*="arkoselabs"]',
      'input[name="cf-turnstile-response"]',
      '.cf-turnstile',
      '.g-recaptcha',
      '.h-captcha',
      '[data-captcha-provider]',
    ]
    if (selectors.some(selector => document.querySelector(selector))) return { captcha: true }
    const text = (document.body?.innerText || '').slice(0, 4000)
    return {
      captcha: /verify you are human|complete the captcha|cloudflare security check/i.test(text),
    }
  })) as unknown as { captcha?: boolean } | boolean
  if (typeof dom === 'boolean') return dom
  return Boolean(dom && typeof dom === 'object' && dom.captcha)
}

/** Present in the DOM and, when the driver can tell, visible (a hidden autofill decoy is not the next step). */
async function isRenderedInput(
  locator: ReturnType<PlaywrightFormPage['locator']>,
): Promise<boolean> {
  if ((await locator.count()) === 0) return false
  return locator.isVisible ? await locator.isVisible() : true
}

/**
 * Universal browser credential login through the persona's existing origin allowlist (the `authOrigins`
 * contract), with optional TOTP generation. Every navigation/subresource is origin-guarded and DNS-pinned.
 * Without a configured `loginUrl` the login page is `<targetOrigin>/login` (the historical default).
 */
export async function browserLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
): Promise<AuthenticateResult> {
  deps.killSwitch.assertAllowed(tenantId ?? null)
  if (signal?.aborted) {
    throw signal.reason instanceof Error
      ? signal.reason
      : new PersonaAuthError('AUTH_FAILED', 'Browser login aborted.')
  }
  const ext = config as PersonaLoginConfig & {
    authOrigins?: string[]
    totpSeed?: string
    headers?: Record<string, string>
    postLoginUrl?: string
  }
  const loginUrl = config.loginUrl || `${targetOrigin}/login`
  const loginTarget = await deps.assertCredentialTarget(
    loginUrl,
    persona.originAllowlist,
    'Browser login URL',
    { requireResolution: false },
  )
  // `authOrigins` are the existing allowlisted origins (target + IdP); a runtime extra list is
  // only honoured when every entry is already inside that allowlist.
  const authOrigins = [
    ...new Set([
      ...allowlistOrigins(persona.originAllowlist),
      loginTarget.url.origin,
      ...(Array.isArray(ext.authOrigins) ? ext.authOrigins : []),
    ]),
  ].filter(
    origin => origin === loginTarget.url.origin || isOriginInScope(origin, persona.originAllowlist),
  )
  const allowedOrigins = new Set<string>([...authOrigins, loginTarget.url.origin])
  const scopeForSubresources = [...persona.originAllowlist, loginTarget.url.origin]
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
      ...authOrigins.map(origin => {
        try {
          return normalizeHostname(new URL(origin).hostname)
        } catch {
          return ''
        }
      }),
    ],
    allowedOrigins,
  )

  let browser: PlaywrightFormBrowserLike | undefined
  let context: PlaywrightFormContext | undefined
  let page: PlaywrightFormPage | undefined
  let loopbackProxy: EgressLoopbackProxy | undefined
  let captchaRouteHit = false
  const interceptedBearer = new Set<string>()
  const wireBearers = new Map<string, Record<string, string>>()

  const captchaVisible = (p: PlaywrightFormPage): Promise<boolean> =>
    captchaChallengeVisible(p, captchaRouteHit)
  const otpVisible = async (p: PlaywrightFormPage): Promise<boolean> =>
    (await p
      .locator(
        'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="verification" i], input[id*="otp" i]',
      )
      .first()
      .count()) > 0
  const submit = async (p: PlaywrightFormPage, fallbackSelector: string): Promise<void> => {
    const btn = await firstPresentLocator(p, LOGIN_AFFORDANCES.submitControls)
    if (btn) await btn.click({ timeout: 5_000 })
    else await p.locator(fallbackSelector).first().press?.('Enter', { timeout: 5_000 })
  }

  try {
    loopbackProxy = await deps.createFormLoopbackProxy({
      allowedOrigins,
      scopeForSubresources,
      pinnedHosts,
    })
    browser = await deps.launchBrowser(pinnedHosts)
    context = await newHardenedBrowserContext(browser, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: loopbackProxy.proxyConfig,
    })
    await installFormContextEgressGuards(deps, context, allowedOrigins, scopeForSubresources)
    await installFormLoginRouteGuard(deps, context, {
      originAllowlist: persona.originAllowlist,
      allowedOrigins,
      scopeForSubresources,
      pinnedHosts,
      wireBearers,
      interceptedBearer,
      onCaptchaRoute: () => {
        captchaRouteHit = true
      },
    })

    page = await context.newPage()
    await page.goto(validatedLoginUrl, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs })
    await page.waitForTimeout(400)

    // A script tag alone is never proof of a challenge. Only a rendered widget/challenge
    // endpoint is; and after submission, only an actual challenge failure blocks the login.
    if (await captchaVisible(page)) {
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(validatedLoginUrl))
    }

    const emailSelector = LOGIN_AFFORDANCES.identifier
    const passwordSelector = LOGIN_AFFORDANCES.password
    const hasCredentialInput = async (): Promise<boolean> =>
      (await page!.locator(emailSelector).first().count()) > 0 ||
      (await page!.locator(passwordSelector).first().count()) > 0
    // A page with no credential inputs that links into an authorization endpoint is an SSO hand-off; a page
    // that already renders a login form is never derailed into a side IdP link (e.g. a social sign-in button).
    if (!(await hasCredentialInput())) {
      const ssoLink = page
        .locator(
          '[data-kovo-sso], a[href*="authorize?client_id"], a[href*="/oauth2/"], a[href*="/oidc/"]',
        )
        .first()
      if ((await ssoLink.count()) > 0) {
        await ssoLink.click({ timeout: 5_000 })
        await page.waitForLoadState?.('domcontentloaded', { timeout: 5_000 }).catch(() => undefined)
        await page.waitForTimeout(600)
      }
    }
    if (!(await hasCredentialInput())) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Could not locate an email/username or password input on ${validatedLoginUrl}.`,
      )
    }

    const emailInput = page.locator(emailSelector).first()
    if ((await emailInput.count()) > 0) {
      await emailInput.fill(email, { timeout: 5_000 })
      // Identifier-first IdPs reveal the password step only after submitting the identifier; a single-page
      // form already renders it, so both fields are filled and submitted once (never an empty password).
      if (!(await isRenderedInput(page.locator(passwordSelector).first()))) {
        await submit(page, emailSelector)
        await page.waitForTimeout(800)
      }
    }

    let passwordInput = page.locator(passwordSelector).first()
    if ((await passwordInput.count()) > 0) {
      await passwordInput.fill(password, { timeout: 5_000 })
      await submit(page, passwordSelector)
    }

    await page.waitForTimeout(800)
    // TOTP challenge (only when the IdP actually presents a code field).
    if (await otpVisible(page)) {
      if (!totpSeed) {
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      const otpInput = page
        .locator(
          'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="verification" i], input[id*="otp" i]',
        )
        .first()
      await otpInput.fill(generateTotp(totpSeed), { timeout: 5_000 })
      await submit(page, 'input[autocomplete="one-time-code"], input[name*="otp" i]')
      await page.waitForTimeout(800)
    }

    await page.waitForLoadState?.('networkidle', { timeout: 5_000 }).catch(() => undefined)
    await page.waitForTimeout(500)

    // Post-submit: a challenge that actually blocked the login is terminal; otherwise proceed.
    if (await captchaVisible(page)) {
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(validatedLoginUrl))
    }
    if (await otpVisible(page)) {
      throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
    }
    const finalUrl = page.url()
    if (
      new URL(finalUrl).origin === loginTarget.url.origin &&
      (await page.locator(passwordSelector).first().count()) > 0
    ) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `Browser login on ${validatedLoginUrl} did not complete.`,
      )
    }

    const cookieRecords = personaCookieRecords(await context.cookies([...persona.originAllowlist]))
    const loginBearers = selectLoginWireTruthBearers(
      targetOrigin,
      wireBearers,
      await harvestStorageTokenCandidates(page),
    )
    const { storageTokens, primary: bearerToken } = loginBearers
    const headersByOrigin = new Map<string, Record<string, string>>()
    if (ext.headers && typeof ext.headers === 'object') {
      for (const origin of allowlistOrigins(persona.originAllowlist)) {
        headersByOrigin.set(origin, { ...ext.headers })
      }
    }
    const storageByOrigin = await captureStorageSnapshot(page, persona.originAllowlist)

    if (!cookieRecords.length && !bearerToken) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `Browser login on ${validatedLoginUrl} produced no session cookies or Bearer JWT for allowlisted origins.`,
      )
    }

    let session: MintedPersonaSession
    if (!cookieRecords.length && bearerToken) {
      const claims = decodeJwtPayload(bearerToken)
      session = {
        headerType: 'bearer',
        value: bearerToken,
        adapterUsed: 'browser_session',
        ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
        scrubTokens: [bearerToken, ...storageTokens, ...interceptedBearer],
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
      if (bearerToken)
        session.scrubTokens = [
          ...new Set([
            ...(session.scrubTokens ?? []),
            bearerToken,
            ...storageTokens,
            ...interceptedBearer,
          ]),
        ]
    }
    deps.finishSession(persona.sessionPath, session, persist)
    const claims = session.headerType === 'bearer' ? decodeJwtPayload(session.value) : null
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'browser_session',
      headerType: session.headerType,
      ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
      session,
    }
  } finally {
    await page?.close().catch(() => undefined)
    await context?.close().catch(() => undefined)
    await browser?.close().catch(() => undefined)
    await loopbackProxy?.close().catch(() => undefined)
  }
}
