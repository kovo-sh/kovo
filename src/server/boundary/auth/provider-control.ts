/**
 * The control of an app's sign-in page that leads to the lab's sign-in provider, for an account that signs in there
 * (`signInVia`) while the page also has a password form, and to say so when the password form refused one.
 *
 * What a control says or looks like decides nothing: Kovo follows the page's visible controls one by one, each on the
 * sign-in page of a new browser that holds nothing, so whatever an earlier control left behind (a provider's visit, a
 * cookie) changes neither what the page shows nor what it may send. The right one is the one whose navigation (a link, a form, a script's `location`, any
 * redirects in between) asks a provider origin of the persona's lab for a page. Links the page already points elsewhere are
 * not followed, and the password form's own submit button never is.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { readContextStorageState } from './context-storage-state.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { signInProviderNames, signInProviderOrigin } from './lab-idp-sign-in.ts'
import { LOGIN_AFFORDANCES } from './login-affordances.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import { firstReached, SSO_HANDOFF_LINK } from './sign-in-fields.ts'
import { onPage } from './sign-in-on-page.ts'
import type { SignInPageActivity } from './sign-in-page-activity.ts'

/** A control followed to a provider has done all it does once the page asked for nothing more for this long. */
const CONTROL_QUIET_MS = 1_000
const POLL_MS = 50

/** The sign-in page in a browser of its own, which held nothing before it opened the page. */
export interface SignInTab {
  readonly page: AuthBrowserPage
  readonly context: Pick<AuthBrowserContext, 'storageState'>
  readonly activity: Pick<SignInPageActivity, 'begin' | 'quiet' | 'networkIdle'>
  /** Whether `origin` is one the account's credentials may go to. */
  readonly isApp: (origin: string) => boolean
}

export interface ProviderSearch<Tab extends SignInTab = SignInTab> {
  readonly loginUrl: string
  /** The providers that count as reached (`signInThrough`). */
  readonly signIn: PersonaSignIn
  readonly timeoutMs: number
  readonly blocks: SignInBlockRecorder
  /** Throws once the run was stopped. */
  readonly assertLive: () => void
  /** Closes the browser of the sign-in page before, and opens the page in a new, empty one. */
  readonly openSignInPage: () => Promise<Tab>
}

type ProviderControl<Tab extends SignInTab> =
  | { readonly kind: 'followed'; readonly origin: string; readonly tab: Tab }
  | {
      readonly kind: 'none'
      readonly followed: number
      readonly tab: Tab
      /** Nothing was followed on its page, so it may still lead on by itself. */
      readonly isUntouched: boolean
    }

const PASSWORD_FORM = `form:has(${LOGIN_AFFORDANCES.password})`
const OWN_SUBMIT = ['button[type="submit"]', 'input[type="submit"]', 'input[type="image"]']
  .map(control => `${PASSWORD_FORM} ${control}:not([formaction])`)
  .join(', ')
/** An untyped button in the password form submits it too, unless its script does something else: followed last. */
const UNTYPED_SUBMIT = `${PASSWORD_FORM} button:not([type]):not([formaction])`
const ELSEWHERE = ['#', '//', 'http:', 'https:', 'mailto:', 'tel:']
  .map(start => `[href^="${start}" i]`)
  .join(', ')

/** The page's own controls, whatever they say, without the submit button of a password form. */
export function ownControls(loginUrl: string): {
  readonly buttons: readonly string[]
  readonly links: readonly string[]
} {
  const buttons = [
    'button:enabled',
    'input[type="submit"]:enabled',
    'input[type="image"]:enabled',
    'input[type="button"]:enabled',
    '[role="button"]:not(a, button, input)',
    '[role="link"]:not(a)',
  ].map(control => `${control}:not(${OWN_SUBMIT}, ${UNTYPED_SUBMIT})`)
  const links = [`a[href]:not(${ELSEWHERE})`, `a[href^="${new URL(loginUrl).origin}/"]`]
  return { buttons, links }
}

/** Selectors of the controls to follow, the surest first: every one is a control of this page, whatever it says. */
export function controlSelectors(loginUrl: string, signIn: PersonaSignIn): string[] {
  const { vendorRoutes, idpOrigins } = signIn
  const hosts = vendorRoutes.kind === 'gate' ? vendorRoutes.hosts.map(h => h.host) : []
  // Only a guess at the order: where the link really leads is seen when it is followed.
  const direct = [...idpOrigins, ...hosts.flatMap(host => [`https://${host}`, `http://${host}`])]
  const { buttons, links } = ownControls(loginUrl)
  return [
    [SSO_HANDOFF_LINK, ...direct.flatMap(o => [`a[href^="${o}/"]`, `a[href^="${o}:"]`])].join(', '),
    [...buttons, ...links].join(', '),
    UNTYPED_SUBMIT,
  ].map(selector => `${selector} >> visible=true`)
}

/** The Playwright `Request` members the watch reads. */
interface PageRequest {
  url(): string
  method(): string
  isNavigationRequest(): boolean
  redirectedFrom(): unknown
  frame(): unknown
}

/** What the page asks for once a control is followed. */
function watchPage(page: AuthBrowserPage, signIn: PersonaSignIn) {
  let provider: string | null = null
  let [navigated, acted] = [false, false]
  page.on?.('request', raw => {
    const request = raw as PageRequest
    if (!isReplaySafeReadMethod(request.method())) acted = true
    if (!request.isNavigationRequest() || request.frame() !== page.mainFrame?.()) return
    navigated = true
    if (request.redirectedFrom() !== null) acted = true
    provider ??= signInProviderOrigin(signIn, request.url())
  })
  return {
    /** The provider the page's main frame was sent to. */
    provider: (): string | null => provider,
    navigated: (): boolean => navigated,
    /** The page wrote something, or the app sent it on from where the control led: more than opening another page. */
    acted: (): boolean => acted,
  }
}

async function until(page: AuthBrowserPage, done: () => boolean, timeoutMs: number): Promise<void> {
  const deadlineMs = Date.now() + timeoutMs
  while (!done() && Date.now() < deadlineMs) await page.waitForTimeout(POLL_MS)
}

export const pathOf = (raw: string): string | null => {
  const url = URL.parse(raw)
  return url === null ? null : url.origin + url.pathname
}

/** Wait until the page shows a control and has loaded. */
export async function settled(
  { page, activity }: Pick<SignInTab, 'page' | 'activity'>,
  selectors: readonly string[],
  timeoutMs: number,
): Promise<void> {
  await firstReached(
    page,
    selectors.map(selector => ({ selector, state: 'visible' })),
    timeoutMs,
  )
  await activity.networkIdle(new AbortController().signal, 5_000)
}

/** The cookies and storage a session could be in. */
async function heldBy({ context, page }: SignInTab): Promise<string> {
  const { state } = await readContextStorageState(context, page)
  const cookies = state.cookies.map(({ name, value, domain, path }) => [name, value, domain, path])
  return JSON.stringify([cookies, state.origins])
}

/**
 * Whether the control just followed signed somebody in (a guest, say): each further one could make another account. Only
 * the app can tell, by where it sends this browser from the sign-in page. That costs it a page load, so it is asked only
 * when the browser holds something new that more than a plain link gave it, and the page did not show the answer already.
 */
async function signedSomebodyIn(
  tab: SignInTab,
  before: { readonly signInPage: string | null; readonly held: string },
  watch: ReturnType<typeof watchPage>,
  openAgain: () => Promise<void>,
): Promise<boolean> {
  const { page } = tab
  if (!watch.acted() || !tab.isApp(URL.parse(page.url())?.origin ?? '')) return false
  if (watch.navigated() && pathOf(page.url()) === before.signInPage) return false
  if ((await heldBy(tab)) === before.held) return false
  await openAgain()
  return pathOf(page.url()) !== before.signInPage
}

/** How long to wait for one followed control: for its click, and for the page to do what it does. */
interface FollowLimits {
  readonly clickMs: number
  readonly quietMs: number
  readonly timeoutMs: number
}

/**
 * Click one control of `tab`'s page, outside every sign-in step: what the page sends then is judged as its own, and
 * commits nothing. Waits until `reached`, or until the page has done all it does. When the page has led on to a provider by itself
 * meanwhile, nothing is clicked: the control would be one of the provider's page.
 */
export async function followControl(
  tab: SignInTab,
  control: string,
  { signIn, blocks }: Pick<ProviderSearch, 'signIn' | 'blocks'>,
  { clickMs, quietMs, timeoutMs }: FollowLimits,
  reached: (provider: string | null) => boolean,
) {
  const { page, activity } = tab
  const before = { signInPage: pathOf(page.url()), held: await heldBy(tab) }
  const forgetRefusals = blocks.checkpoint()
  const watch = watchPage(page, signIn)
  activity.begin(null)
  let clicked = true
  let ledOn: string | null = null
  const isOwn = (url: string): void => {
    ledOn = signInProviderOrigin(signIn, url)
    if (ledOn !== null) throw new Error('The page led on to a sign-in provider by itself.')
  }
  const click = onPage(
    page,
    page.locator(control),
    isOwn,
    async (element, leftMs) => {
      // A window may open as the mouse arrives: only this tells, for a click that waits for nothing does not.
      await element.hover({ timeout: leftMs() })
      await element.click({ timeout: leftMs(), noWaitAfter: true })
    },
    clickMs,
  )
  await click.catch((error: unknown) => {
    clicked = false
    const reason = error instanceof Error ? error.name : typeof error
    console.info(JSON.stringify({ type: 'auth.provider_control.click_failed', control, reason }))
  })
  const provider = (): string | null => ledOn ?? watch.provider()
  const over = new AbortController()
  const silent = activity.quiet(over.signal, timeoutMs, quietMs).then(() => over.abort())
  await until(page, () => reached(provider()) || over.signal.aborted, timeoutMs)
  over.abort()
  await silent
  return {
    provider: provider(),
    /** The control took the click. */
    clicked,
    /** The sign-in did not go through this control: what was refused since cost it nothing. */
    forgetRefusals,
    signedSomebodyIn: (openAgain: () => Promise<void>) =>
      signedSomebodyIn(tab, before, watch, openAgain),
  }
}

/**
 * Follow the controls of the sign-in page until one leads to a provider; its page is then on its way there. With `none`,
 * the page left open is a new sign-in page nothing was followed on, or the one of a browser that a control signed in.
 */
async function followProviderControl<Tab extends SignInTab>(
  first: Tab,
  search: ProviderSearch<Tab>,
): Promise<ProviderControl<Tab>> {
  const { loginUrl, signIn, timeoutMs, assertLive, openSignInPage } = search
  const selectors = controlSelectors(loginUrl, signIn)
  let tab = first
  await settled(tab, selectors, timeoutMs)
  const ledOn = () => signInProviderOrigin(signIn, tab.page.url())
  let followed = 0
  for (const selector of selectors) {
    for (let i = 0; ; i++) {
      assertLive()
      const { page } = tab
      const origin = ledOn()
      if (origin !== null) return { kind: 'followed', origin, tab }
      if (i >= (await page.locator(selector).count())) break
      followed++
      const limits = { clickMs: 5_000, quietMs: CONTROL_QUIET_MS, timeoutMs }
      const control = `${selector} >> nth=${i}`
      const went = await followControl(tab, control, search, limits, origin => origin !== null)
      if (went.provider !== null) return { kind: 'followed', origin: went.provider, tab }
      assertLive()
      const stop = await went.signedSomebodyIn(async () => {
        await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
        await settled(tab, selectors, timeoutMs)
      })
      went.forgetRefusals()
      if (stop) return { kind: 'none', followed, tab, isUntouched: false }
      tab = await openSignInPage()
      await settled(tab, selectors, timeoutMs)
    }
  }
  return { kind: 'none', followed, tab, isUntouched: true }
}

/**
 * Bring the just-opened sign-in page to the lab's sign-in provider, and return the browser that is there: the page is there
 * already when the sign-in URL redirects, else through its control that leads there. Any other end is a typed failure,
 * never a fall back to a password form.
 */
export async function reachSignInProvider<Tab extends SignInTab>(
  first: Tab,
  search: ProviderSearch<Tab>,
  providerInputs: Parameters<typeof firstReached>[1],
): Promise<Tab> {
  const { loginUrl, signIn, timeoutMs } = search
  const names = signInProviderNames(signIn)
  if (names.length === 0)
    throw new PersonaAuthError(
      'AUTH_FAILED',
      "This account signs in through the lab's sign-in provider, but the project's lab does not run it: turn the " +
        'provider on under `signIn` in .kovo/lab.json and boot the lab again.',
    )
  const provider = `the lab's sign-in provider (${names.join(', ')})`
  const there = ({ page }: Tab): boolean => signInProviderOrigin(signIn, page.url()) !== null
  let tab = first
  if (!there(tab)) {
    const control = await followProviderControl(first, search)
    tab = control.tab
    if (control.kind === 'none' && control.isUntouched)
      await until(tab.page, () => there(tab), timeoutMs)
    if (control.kind === 'none' && !there(tab))
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `No control on ${loginUrl} leads to ${provider}; Kovo followed ${control.followed}.`,
      )
    await until(tab.page, () => there(tab), timeoutMs)
  }
  if (there(tab)) await firstReached(tab.page, providerInputs, timeoutMs)
  if (!there(tab))
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `The app sent the browser from ${loginUrl} to ${provider}, but it showed no sign-in page there.`,
    )
  return tab
}

/** The provider origin another control of a sign-in page leads to, after its password form refused the account. */
export async function otherWayIn(search: ProviderSearch): Promise<string | null> {
  if (signInProviderNames(search.signIn).length === 0) return null
  try {
    const control = await followProviderControl(await search.openSignInPage(), search)
    return control.kind === 'followed' ? control.origin : null
  } catch (error) {
    if (error instanceof KillSwitchTrippedError) throw error
    // The refusal itself is the verdict; this only adds what else the page offers.
    const reason = error instanceof Error ? error.name : typeof error
    console.warn(JSON.stringify({ type: 'auth.provider_control.unread', reason }))
    return null
  }
}
