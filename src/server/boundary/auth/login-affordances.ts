/**
 * Structural, locale-agnostic login form affordances (`login-affordances.data.json`): identifier / password
 * inputs by `type` / `autocomplete` tokens and submit controls by HTML submit semantics (`type=submit`, a
 * `<form>` button with no `type`, which defaults to submit). No visible button text is ever matched, so a
 * `Connexion` / `Anmelden` / `ログイン` button is found exactly like a `Sign in` one.
 */
import { z } from 'zod'
import raw from './login-affordances.data.json' with { type: 'json' }

/** Text-matching selector engines tie a selector to one UI language; the catalog rejects them. */
const TEXT_ENGINE_RE = /:has-text\(|:text(?:-is|-matches)?\(|(?:^|,)\s*text=|internal:text/i
const SELECTOR = z
  .string()
  .min(1)
  .refine(
    value => !TEXT_ENGINE_RE.test(value),
    'login affordance selectors must be structural (no text engines)',
  )
const CATALOG = z.strictObject({
  schema: z.literal('kovo-login-affordances/v1'),
  identifierInputs: z.array(SELECTOR).min(1),
  passwordInputs: z.array(SELECTOR).min(1),
  submitControls: z.array(SELECTOR).min(1),
})

export interface LoginAffordanceSelectors {
  /** Comma-joined selector list (any match is an identifier input). */
  readonly identifier: string
  readonly password: string
  /** Ordered by submit explicitness: the first selector with a match wins (`firstPresentLocator`). */
  readonly submitControls: readonly string[]
}

/** Fail-closed parse of a login affordance catalog into Playwright/CSS selectors. */
function parseLoginAffordances(input: unknown): LoginAffordanceSelectors {
  const catalog = CATALOG.parse(input)
  return Object.freeze({
    identifier: catalog.identifierInputs.join(', '),
    password: catalog.passwordInputs.join(', '),
    submitControls: Object.freeze([...catalog.submitControls]),
  })
}

/**
 * First locator of the first selector (in catalog order) that matches, so an explicit `type=submit` control
 * wins over an untyped form button that merely precedes it in DOM order (e.g. a password-visibility toggle).
 */
export async function firstPresentLocator<L extends { count(): Promise<number> }>(
  page: { locator(selector: string): { first(): L } },
  selectors: readonly string[],
): Promise<L | null> {
  for (const selector of selectors) {
    const locator = page.locator(selector).first()
    if ((await locator.count()) > 0) return locator
  }
  return null
}

export const LOGIN_AFFORDANCES: LoginAffordanceSelectors = parseLoginAffordances(raw)
