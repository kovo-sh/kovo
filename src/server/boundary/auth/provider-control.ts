/**
 * The control of an app's sign-in page that leads to the lab's sign-in provider, for an account that signs in there
 * (`signInVia`) while the page also has a password form, and to say so when the password form refused one.
 *
 * What a control says or looks like decides nothing: Kovo follows the page's visible controls one by one, each from a
 * freshly opened sign-in page, and the right one is the one whose navigation (a link, a form, a script's `location`, any
 * redirects in between) asks a provider origin of the persona's lab for a page. Links the page already points elsewhere are
 * not followed, and the password form's own submit button never is.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { signInProviderNames, signInProviderOrigin } from './lab-idp-sign-in.ts'
import { LOGIN_AFFORDANCES } from './login-affordances.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import { firstReached, SSO_HANDOFF_LINK } from './sign-in-fields.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** A followed control has done all it does once the page asked for nothing more for this long. */
const CONTROL_QUIET_MS = 1_000
const POLL_MS = 50

export interface ProviderSearch {
  readonly loginUrl: string
  /** The providers that count as reached (`signInThrough`). */
  readonly signIn: PersonaSignIn
  readonly timeoutMs: number
  readonly blocks: SignInBlockRecorder
  /** Throws once the run was stopped. */
  readonly assertLive: () => void
}

type ProviderControl =
  | { readonly kind: 'followed'; readonly origin: string }
  | { readonly kind: 'none'; readonly followed: number }

const PASSWORD_FORM = `form:has(${LOGIN_AFFORDANCES.password})`
const OWN_SUBMIT = ['button[type="submit"]', 'input[type="submit"]', 'input[type="image"]']
  .map(control => `${PASSWORD_FORM} ${control}:not([formaction])`)
  .join(', ')
/** An untyped button in the password form submits it too, unless its script does something else: followed last. */
const UNTYPED_SUBMIT = `${PASSWORD_FORM} button:not([type]):not([formaction])`
const ELSEWHERE = ['#', '//', 'http:', 'https:', 'mailto:', 'tel:']
  .map(start => `[href^="${start}" i]`)
  .join(', ')

/** Selectors of the controls to follow, the surest first: every one is a control of this page, whatever it says. */
function controlSelectors(loginUrl: string, signIn: PersonaSignIn): string[] {
  const { vendorRoutes, idpOrigins } = signIn
  const hosts = vendorRoutes.kind === 'gate' ? vendorRoutes.hosts.map(h => h.host) : []
  // Only a guess at the order: where the link really leads is seen when it is followed.
  const direct = [...idpOrigins, ...hosts.flatMap(host => [`https://${host}`, `http://${host}`])]
  const buttons = [
    'button:enabled',
    'input[type="submit"]:enabled',
    'input[type="image"]:enabled',
    'input[type="button"]:enabled',
    '[role="button"]:not(a, button, input)',
    '[role="link"]:not(a)',
  ].map(control => `${control}:not(${OWN_SUBMIT}, ${UNTYPED_SUBMIT})`)
  const ownLinks = [`a[href]:not(${ELSEWHERE})`, `a[href^="${new URL(loginUrl).origin}/"]`]
  return [
    [SSO_HANDOFF_LINK, ...direct.flatMap(o => [`a[href^="${o}/"]`, `a[href^="${o}:"]`])].join(', '),
    [...buttons, ...ownLinks].join(', '),
    UNTYPED_SUBMIT,
  ].map(selector => `${selector} >> visible=true`)
}

/** The Playwright `Request` members the watch reads. */
interface PageRequest {
  url(): string
  isNavigationRequest(): boolean
  frame(): unknown
}

/** What the page asks for from now on: the provider its main frame was sent to, and whether it is still busy. */
function watchPage(page: AuthBrowserPage, signIn: PersonaSignIn) {
  const open = new Set<unknown>()
  let provider: string | null = null
  let lastMs = Date.now()
  page.on?.('request', raw => {
    const request = raw as PageRequest
    open.add(raw)
    lastMs = Date.now()
    if (request.isNavigationRequest() && request.frame() === page.mainFrame?.())
      provider ??= signInProviderOrigin(signIn, request.url())
  })
  const ended = (raw: unknown): void => {
    open.delete(raw)
    lastMs = Date.now()
  }
  page.on?.('requestfinished', ended)
  page.on?.('requestfailed', ended)
  return {
    /** Start over for the next control. */
    reset(): void {
      open.clear()
      provider = null
      lastMs = Date.now()
    },
    provider: (): string | null => provider,
    quiet: (): boolean => open.size === 0 && Date.now() - lastMs >= CONTROL_QUIET_MS,
  }
}

async function until(page: AuthBrowserPage, done: () => boolean, timeoutMs: number): Promise<void> {
  const deadlineMs = Date.now() + timeoutMs
  while (!done() && Date.now() < deadlineMs) await page.waitForTimeout(POLL_MS)
}

const pathOf = (raw: string): string | null => {
  const url = URL.parse(raw)
  return url === null ? null : url.origin + url.pathname
}

/** Follow the controls of the sign-in page `page` shows until one leads to a provider; it is then on its way there. */
async function followProviderControl(
  page: AuthBrowserPage,
  search: ProviderSearch,
): Promise<ProviderControl> {
  const { loginUrl, signIn, timeoutMs, blocks, assertLive } = search
  const selectors = controlSelectors(loginUrl, signIn)
  const settled = async (): Promise<void> => {
    await firstReached(
      page,
      selectors.map(selector => ({ selector, state: 'visible' })),
      timeoutMs,
    )
    await page
      .waitForLoadState?.('networkidle', { timeout: 5_000 })
      .catch(reportCustodyFailure('page_settle'))
  }
  await settled()
  const signInPage = pathOf(page.url())
  const watch = watchPage(page, signIn)
  let followed = 0
  let left = false
  for (const selector of selectors) {
    for (let i = 0; ; i++) {
      assertLive()
      if (left) {
        await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
        await settled()
        left = false
        // A control signed somebody in (a guest, say): what the app shows now is no sign-in page to try things on.
        if (pathOf(page.url()) !== signInPage) return { kind: 'none', followed }
      }
      if (i >= (await page.locator(selector).count())) break
      const forgetRefusals = blocks.checkpoint()
      watch.reset()
      left = true
      followed++
      await page
        .locator(`${selector} >> nth=${i}`)
        .click({ timeout: 5_000 })
        .catch((error: unknown) => {
          const reason = error instanceof Error ? error.name : typeof error
          console.info(JSON.stringify({ type: 'auth.provider_control.click_failed', i, reason }))
        })
      await until(page, () => watch.provider() !== null || watch.quiet(), timeoutMs)
      const origin = watch.provider()
      if (origin !== null) return { kind: 'followed', origin }
      forgetRefusals()
    }
  }
  return { kind: 'none', followed }
}

/**
 * Bring the just-opened sign-in page to the lab's sign-in provider: it is there already when the sign-in URL redirects,
 * else through the page's control that leads there. Any other end is a typed failure, never a fall back to a password form.
 */
export async function reachSignInProvider(
  page: AuthBrowserPage,
  search: ProviderSearch,
  providerInputs: Parameters<typeof firstReached>[1],
): Promise<void> {
  const { loginUrl, signIn, timeoutMs } = search
  const names = signInProviderNames(signIn)
  if (names.length === 0)
    throw new PersonaAuthError(
      'AUTH_FAILED',
      "This account signs in through the lab's sign-in provider, but the project's lab does not run it: turn the " +
        'provider on under `signIn` in .kovo/lab.json and boot the lab again.',
    )
  const provider = `the lab's sign-in provider (${names.join(', ')})`
  const there = (): boolean => signInProviderOrigin(signIn, page.url()) !== null
  if (!there()) {
    const control = await followProviderControl(page, search)
    if (control.kind === 'none' && !there())
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `No control on ${loginUrl} leads to ${provider}; Kovo followed ${control.followed}.`,
      )
    await until(page, there, timeoutMs)
  }
  if (there()) await firstReached(page, providerInputs, timeoutMs)
  if (!there())
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `The app sent the browser from ${loginUrl} to ${provider}, but it showed no sign-in page there.`,
    )
}

/** The provider origin another control of a sign-in page leads to, after its password form refused the account. */
export async function otherWayIn(
  page: AuthBrowserPage,
  search: ProviderSearch,
): Promise<string | null> {
  if (signInProviderNames(search.signIn).length === 0) return null
  try {
    await page.goto(search.loginUrl, {
      waitUntil: 'domcontentloaded',
      timeout: search.timeoutMs,
    })
    const control = await followProviderControl(page, search)
    return control.kind === 'followed' ? control.origin : null
  } catch (error) {
    if (error instanceof KillSwitchTrippedError) throw error
    // The refusal itself is the verdict; this only adds what else the page offers.
    const reason = error instanceof Error ? error.name : typeof error
    console.warn(JSON.stringify({ type: 'auth.provider_control.unread', reason }))
    return null
  }
}
