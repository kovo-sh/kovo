/**
 * How a browser sign-in finds its inputs and waits for its next step: structural selectors only, never visible text.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** Between two looks at what no locator can wait for. */
export const POLL_MS = 50

/**
 * Visible one-time-code input by its HTML autofill token, or by `otp` / `totp` as a word of its field name (at either
 * end, after a separator, or capitalized as in `smsOtpCode`), so `footprint` is none (never by label copy). Playwright's
 * `:visible` is part of the selector: every check, wait and fill skips a code input the page keeps hidden.
 */
export const OTP_INPUT = `input:is(${[
  '[autocomplete="one-time-code"]',
  '[name^="otp" i], [name$="otp" i], [name*="totp" i]',
  '[name*="_otp" i], [name*="-otp" i], [name*=".otp" i], [name*="[otp" i]',
  '[name*="Otp"], [name*="OTP"]',
].join(', ')}):visible`
/** OAuth authorization-request link (RFC 6749 §4.1.1 required parameters) or an explicit operator marker. */
export const SSO_HANDOFF_LINK = '[data-kovo-sso], a[href*="client_id="][href*="response_type="]'

/**
 * Runs in the page: whether it shows `element`. This is the one meaning of "shown" that a look into the page has, and it is
 * Playwright's own (`:visible`, `locator.isVisible`): not hidden by a style, and with a box that is not empty. So what such a
 * look takes for shown is what Kovo can also type into and press.
 */
function isShownElement(element: Element): boolean {
  const view = element.ownerDocument.defaultView
  const style = view?.getComputedStyle(element)
  if (style?.display === 'contents')
    // It has no box of its own: what it holds is what it shows.
    return [...element.childNodes].some(child => {
      if (child.nodeType === 1) return isShownElement(child as Element)
      if (child.nodeType !== 3) return false
      const range = element.ownerDocument.createRange()
      range.selectNode(child)
      const { width, height } = range.getBoundingClientRect()
      return width > 0 && height > 0
    })
  if (!element.checkVisibility() || style?.visibility !== 'visible') return false
  const { width, height } = element.getBoundingClientRect()
  return width > 0 && height > 0
}

/**
 * `look` for `locator.evaluateAll`, told what is shown. Playwright sends a function to the page as its text and nothing it
 * refers to, so the text of this one brings {@link isShownElement} along.
 */
export function seeing<T>(
  look: (elements: Element[], isShown: (element: Element) => boolean) => T,
): (elements: Element[]) => T {
  return Object.assign((elements: Element[]) => look(elements, isShownElement), {
    toString: () => `elements => (${look})(elements, ${isShownElement})`,
  })
}

/** What a step looks for on the page: a match of a selector, or what only the forms around its matches tell (`SignInForms`). */
export type Sought = string | { readonly shown: () => Promise<boolean> }

/** Whether the page shows what is looked for. */
export const isShown = async (page: AuthBrowserPage, sought: Sought): Promise<boolean> =>
  typeof sought === 'string'
    ? (await page.locator(sought).filter({ visible: true }).count()) > 0
    : await sought.shown()

/** What a page shows that shows either of the two. One that is just going elsewhere cannot be read, and shows nothing. */
export function eitherShown(page: AuthBrowserPage, one: Sought, other: Sought): Sought {
  const look = async () => (await isShown(page, one)) || (await isShown(page, other))
  return { shown: async () => (await look().catch(reportCustodyFailure('page_settle'))) ?? false }
}

/** Present in the DOM and, when the driver can tell, visible (a hidden autofill decoy is not the next step). */
export async function isRenderedInput(locator: AuthBrowserLocator): Promise<boolean> {
  if ((await locator.count()) === 0) return false
  return locator.isVisible ? await locator.isVisible() : true
}

/** Shown, and without a value. */
export async function isEmptied(field: AuthBrowserLocator): Promise<boolean> {
  if (!(await isRenderedInput(field))) return false
  return await field.evaluateAll(([input]) => (input as HTMLInputElement | undefined)?.value === '')
}

/** One state a sign-in step waits for: the page shows what is looked for, or shows none of it. */
export interface StepWait {
  readonly selector: Sought
  readonly state: 'visible' | 'hidden'
}

/**
 * Wait until the first of `waits` holds (Playwright `locator.waitFor`), within `timeoutMs`; null when none does.
 * Not reaching any of them is no error here: the step's own structural check right after names the failure.
 */
export async function firstReached(
  page: AuthBrowserPage,
  waits: readonly StepWait[],
  timeoutMs: number,
): Promise<StepWait | null> {
  const untilMs = Date.now() + timeoutMs
  let over = false
  const reach = async (wait: StepWait): Promise<StepWait> => {
    const { selector, state } = wait
    if (typeof selector === 'string') {
      const shown = page.locator(selector).filter({ visible: true }).first()
      await shown.waitFor({ state, timeout: timeoutMs })
      return wait
    }
    while ((await selector.shown()) !== (state === 'visible')) {
      if (over || Date.now() >= untilMs) throw new Error(`not ${state} in time`)
      await page.waitForTimeout(POLL_MS)
    }
    return wait
  }
  return await Promise.any(waits.map(reach))
    .catch((err: unknown) => {
      // `Promise.any` rejects with an `AggregateError` only when every wait failed: none was reached.
      if (err instanceof AggregateError) return null
      throw err
    })
    .finally(() => (over = true))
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
export type LoginFieldSelector =
  | { readonly kind: 'declared'; readonly name: string; readonly selector: string }
  | { readonly kind: 'affordance'; readonly selector: string }

export function loginFieldSelector(
  declared: string | undefined,
  affordance: string,
): LoginFieldSelector {
  return declared
    ? { kind: 'declared', name: declared, selector: declaredFieldSelector(declared) }
    : { kind: 'affordance', selector: affordance }
}
