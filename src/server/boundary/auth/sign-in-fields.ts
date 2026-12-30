/**
 * How a browser sign-in finds its inputs and waits for its next step: structural selectors only, never visible text.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'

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

/** Whether the page shows any match of `selector`. */
export const isShown = async (page: AuthBrowserPage, selector: string): Promise<boolean> =>
  (await page.locator(selector).filter({ visible: true }).count()) > 0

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

/**
 * The selector of the password field with which the page asks for one after Kovo typed it: the first that it shows empty. Null
 * without one, for a form that still holds what was typed only stands there as it was.
 */
export async function askingField(page: AuthBrowserPage, password: string): Promise<string | null> {
  const look = seeing((fields, isShown) =>
    fields.findIndex(field => isShown(field) && (field as HTMLInputElement).value === ''),
  )
  const at = await page.locator(password).evaluateAll(look)
  return at === -1 ? null : `${password} >> nth=${at}`
}

/**
 * Whether the page shows its sign-in form. A signed-in page may keep a hidden password input (a change-password dialog); a
 * sign-in form that hid its password input again still renders its identifier.
 */
export async function signInFormRendered(
  page: AuthBrowserPage,
  identifier: string,
  password: string,
): Promise<boolean> {
  if ((await page.locator(password).count()) === 0) return false
  return (await isShown(page, password)) || (await isShown(page, identifier))
}

/** One state a sign-in step waits for: the page shows a match of the selector, or shows none. */
export interface StepWait {
  readonly selector: string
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
  return await Promise.any(
    waits.map(async w => {
      const shown = page.locator(w.selector).filter({ visible: true }).first()
      await shown.waitFor({ state: w.state, timeout: timeoutMs })
      return w
    }),
  ).catch((err: unknown) => {
    // `Promise.any` rejects with an `AggregateError` only when every wait failed: none was reached.
    if (err instanceof AggregateError) return null
    throw err
  })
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
