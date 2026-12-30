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
 * Whether the page shows its sign-in form. A signed-in page may keep a hidden password input (a change-password dialog); a
 * sign-in form that hid its password input again still renders its identifier.
 */
export async function signInFormRendered(
  page: AuthBrowserPage,
  identifier: string,
  password: string,
): Promise<boolean> {
  const passwords = page.locator(password)
  if ((await passwords.count()) === 0) return false
  if ((await passwords.filter({ visible: true }).count()) > 0) return true
  return (await page.locator(identifier).filter({ visible: true }).count()) > 0
}

/** One state a sign-in step waits for: Playwright `locator.waitFor` on the selector's first match. */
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
      await page.locator(w.selector).first().waitFor({ state: w.state, timeout: timeoutMs })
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
