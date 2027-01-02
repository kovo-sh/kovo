/**
 * `kovo persona subscribe --checkout-path`: pay for a lab persona the way its user would. Kovo's sign-in browser signs
 * the persona in, opens the app's own checkout path on the signed-in page, follows the app to the lab's fake Stripe
 * Checkout (`assets/emulate-compat/stripe/pages.mjs`), pays there with Stripe's test card and lets the fake send it back to
 * the app.
 *
 * It pays only on a page served by the project's own faked Stripe route (`matchLabVendorHost`), which reaches the lab's
 * fake through the lab gate and never Stripe itself; any other page ends the step. What the payment did is for the
 * caller to read from the fake: this module reports only what the browser saw.
 */
import type { AuthBrowserElement, AuthBrowserPage } from './auth-browser-driver.ts'
import { onPage, typeOnPage, type PageJudge } from './sign-in-on-page.ts'
import type { z } from 'zod'
import type { LabVendorRoutes, payPersonaCheckoutSchema } from '../../../domain.ts'
import { canonicalPersonaLoginAdapter, personaSignsInWith } from '../../../domain.ts'
import { scanTargetRefusal } from '../../../domain/project-inputs.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { isErr } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { redact } from '../../redact.ts'
import { projectLabVendorRoutes } from '../custody/lab-vendor-routes.ts'
import { isBrowserSessionConfig, personaSecrets, resolveRunPersonas } from '../custody/vault.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import type { PersonaAuthManager } from './persona-auth.ts'
import { PersonaAuthError, type AfterSignIn } from './persona-auth-types.ts'
import { personaSignInFailureError, sanitizedOriginPath } from './session-liveness-refusal.ts'
import { navigationStatus } from './sign-in-observation.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** The vendor id of the fake's service file (`services/stripe.mjs`), as `kovo lab boot` registers its hosts. */
const STRIPE = 'stripe'
/** The fake Checkout page's form (`pages.mjs` `checkoutPage`), and Stripe's always-succeeding test card. */
const CHECKOUT_FORM = 'form[action^="/checkout/"]'
const CARD_FIELD = `${CHECKOUT_FORM} input[name="card"]`
/** The email field, only while the app's session gave it no address. */
const EMPTY_EMAIL_FIELD = `${CHECKOUT_FORM} input[name="email"][value=""]`
const PAY_BUTTON = `${CHECKOUT_FORM} button[type="submit"]`
const TEST_CARD = '4242 4242 4242 4242'
/** Budget of one page step (navigation, the Checkout form, the way back): the sign-in browser's own step budget. */
const STEP_TIMEOUT_MS = 15_000
/** How long the page the app returns to may keep loading (the sign-in's own `networkidle` wait). */
const SETTLE_TIMEOUT_MS = 5_000

export type PersonaCheckoutResult =
  /** Kovo never opened the app: not a lab with a fake Stripe, a persona no browser signs in, or one outside the labs. */
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'sign_in_failed'; readonly reason: string }
  /** The app's path did not lead to the lab's fake Checkout; `landedOn` is where the browser was (origin + path). */
  | {
      readonly kind: 'no_checkout'
      readonly landedOn: string | null
      readonly httpStatus: number | null
      readonly reason: string
    }
  /** The Checkout form was submitted; `httpStatus` is the answer of the app page the browser ended on, when seen. */
  | {
      readonly kind: 'submitted'
      readonly checkoutSession: string
      readonly landedOn: string | null
      readonly httpStatus: number | null
    }

type LabCheckoutOutcome = Extract<PersonaCheckoutResult, { kind: 'no_checkout' | 'submitted' }>

const withoutHash = (url: string): string => url.split('#', 1)[0] ?? url

/** The HTTP status of every response the page got, by URL (`page.on('response')`). */
function recordStatuses(page: AuthBrowserPage): ReadonlyMap<string, number> {
  const seen = new Map<string, number>()
  page.on?.('response', (response: unknown) => {
    const status = navigationStatus(response)
    const url = (response as { url?: () => unknown } | null)?.url?.()
    if (status !== null && typeof url === 'string') seen.set(withoutHash(url), status)
  })
  return seen
}

/** The Checkout session the page shows, only on the project's faked Stripe host (`/checkout/<session id>`). */
function labCheckoutSession(routes: LabVendorRoutes, raw: string): string | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  const match = matchLabVendorHost(routes, url)
  if (match.kind !== 'vendor') return null
  if (!match.routes.hosts.some(h => h.host === match.host && h.vendor === STRIPE)) return null
  const [, root, session] = url.pathname.split('/')
  return root === 'checkout' && session ? session : null
}

/** The first line of a browser error (Playwright appends its call log). */
const firstLine = (error: unknown): string =>
  (error instanceof Error ? error.message : String(error)).split('\n', 1)[0] ?? ''

/**
 * Drive one signed-in page through the app's checkout path and the lab's fake Checkout. Never throws: a browser error is
 * the outcome of the step it happened on.
 */
export async function payLabCheckout(
  page: AuthBrowserPage,
  input: {
    readonly startUrl: string
    readonly routes: LabVendorRoutes
    /** The account's address, null when it signs in by username: the page's optional field then stays empty. */
    readonly email: string | null
  },
): Promise<LabCheckoutOutcome> {
  const statuses = recordStatuses(page)
  const status = (): number | null => statuses.get(withoutHash(page.url())) ?? null
  const card = page.locator(CARD_FIELD).first()
  let checkoutSession: string | null = null
  try {
    await page.goto(input.startUrl, { waitUntil: 'domcontentloaded', timeout: STEP_TIMEOUT_MS })
    await card.waitFor({ state: 'visible', timeout: STEP_TIMEOUT_MS })
    checkoutSession = labCheckoutSession(input.routes, page.url())
  } catch (error) {
    return {
      kind: 'no_checkout',
      landedOn: sanitizedOriginPath(page.url()),
      httpStatus: status(),
      reason: firstLine(error),
    }
  }
  if (checkoutSession === null) {
    return {
      kind: 'no_checkout',
      landedOn: sanitizedOriginPath(page.url()),
      httpStatus: status(),
      reason: "The page asks for a card but is not the lab's fake Stripe Checkout.",
    }
  }
  const isSame: PageJudge = url => {
    if (labCheckoutSession(input.routes, url) !== checkoutSession)
      throw new Error('The page of the fake Stripe Checkout went away before it was paid.')
  }
  try {
    const email = page.locator(EMPTY_EMAIL_FIELD).first()
    if (input.email !== null && (await email.count()) > 0)
      await typeOnPage(page, email, input.email, isSame, STEP_TIMEOUT_MS)
    await typeOnPage(page, card, TEST_CARD, isSame, STEP_TIMEOUT_MS)
    const pay = page.locator(PAY_BUTTON).first()
    // The press has as long as the wait after it, so a page that comes too slowly for the one does for the other.
    const click = (button: AuthBrowserElement) =>
      button.click({ timeout: STEP_TIMEOUT_MS, noWaitAfter: false })
    await onPage(page, pay, isSame, click, STEP_TIMEOUT_MS)
    await card.waitFor({ state: 'hidden', timeout: STEP_TIMEOUT_MS })
    await page
      .waitForLoadState?.('networkidle', { timeout: SETTLE_TIMEOUT_MS })
      .catch(reportCustodyFailure('page_settle'))
  } catch (error) {
    // The payment may still have gone through; the caller reads the session from the fake either way.
    console.warn(
      JSON.stringify({ type: 'auth.lab_checkout.submit_error', reason: firstLine(error) }),
    )
  }
  return {
    kind: 'submitted',
    checkoutSession,
    landedOn: sanitizedOriginPath(page.url()),
    httpStatus: status(),
  }
}

/** Sign in as the persona and pay in the lab's fake Checkout, started by the app's own `path`. */
export async function payPersonaCheckout(
  storage: Store,
  personaAuth: Pick<PersonaAuthManager, 'authenticatePersona'>,
  input: z.output<typeof payPersonaCheckoutSchema>,
): Promise<PersonaCheckoutResult> {
  const project = storage.project(input.projectId)
  const routes = projectLabVendorRoutes(storage, project.id)
  if (routes.kind !== 'gate' || !routes.hosts.some(h => h.vendor === STRIPE)) {
    return {
      kind: 'refused',
      reason:
        "This project has no lab with Kovo's fake Stripe, and Kovo pays only in that fake's Checkout.",
    }
  }
  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')
  const config = persona.loginConfig ?? null
  const signInName = config?.email
  const origin = persona.originAllowlist[0]
  const signsInByForm =
    persona.authKind === 'login' &&
    config !== null &&
    canonicalPersonaLoginAdapter(config.adapter) === 'browser_session' &&
    !isBrowserSessionConfig(config)
  if (!signsInByForm || !signInName || !origin) {
    return {
      kind: 'refused',
      reason:
        `Persona ${persona.handle} has no email (or username) and password sign-in form, and Checkout runs in the browser that ` +
        'signs in through one.',
    }
  }
  // The sign-in and the checkout path both go there.
  const outsideLab = scanTargetRefusal([origin])
  if (outsideLab !== null) return { kind: 'refused', reason: outsideLab }
  const email = personaSignsInWith(config) === 'email' ? signInName : null
  const startUrl = new URL(input.path, origin)
  if (startUrl.origin !== origin) {
    return {
      kind: 'refused',
      reason: `The checkout path leaves the persona's origin ${origin}.`,
    }
  }
  const scrub = (message: string): string => redact(message, personaSecrets(resolved))
  let outcome: LabCheckoutOutcome | null = null
  try {
    const afterSignIn: AfterSignIn = {
      kind: 'use_page',
      run: async page => {
        outcome = await payLabCheckout(page, { startUrl: startUrl.href, routes, email })
      },
    }
    const asked = [storage, project.id, persona.id, undefined, undefined] as const
    const signedIn = await personaAuth.authenticatePersona(...asked, { afterSignIn })
    // Whatever kept the account out, nothing was paid: the reason says which it was.
    if (isErr(signedIn)) return { kind: 'sign_in_failed', reason: scrub(signedIn.error.message) }
  } catch (error) {
    if (error instanceof KillSwitchTrippedError) throw error
    if (error instanceof PersonaAuthError)
      return { kind: 'sign_in_failed', reason: scrub(error.message) }
    throw personaSignInFailureError(error, scrub)
  }
  const done = outcome as LabCheckoutOutcome | null
  if (done === null) throw new Error('The browser sign-in ended without opening the checkout path.')
  return done.kind === 'no_checkout' ? { ...done, reason: scrub(done.reason) } : done
}
