/**
 * Structural, locale-agnostic login form affordances (`login-affordances.data.json`): identifier / password
 * inputs by `type` / `autocomplete` tokens and submit controls by HTML submit semantics (`type=submit`, a
 * `<form>` button with no `type`, which defaults to submit). A field no form owns is submitted by a control no form owns
 * either, so another form's button (a search box) is never pressed for it. No visible button text is ever matched, so a
 * `Connexion` / `Anmelden` / `ログイン` button is found exactly like a `Sign in` one.
 */
import { z } from 'zod'
import raw from './login-affordances.data.json' with { type: 'json' }
import { seeing } from './sign-in-fields.ts'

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
  formlessSubmitControls: z.array(SELECTOR).min(1),
})

export interface LoginAffordanceSelectors {
  /** Comma-joined selector list (any match is an identifier input). */
  readonly identifier: string
  readonly password: string
  /** Ordered by submit explicitness: the first selector with one actionable match wins (`chooseSubmitControl`). */
  readonly submitControls: readonly string[]
  /** The same for a field without a form owner: controls that belong to no form. */
  readonly formlessSubmitControls: readonly string[]
}

/** Fail-closed parse of a login affordance catalog into Playwright/CSS selectors. */
function parseLoginAffordances(input: unknown): LoginAffordanceSelectors {
  const catalog = CATALOG.parse(input)
  return Object.freeze({
    identifier: catalog.identifierInputs.join(', '),
    password: catalog.passwordInputs.join(', '),
    submitControls: Object.freeze([...catalog.submitControls]),
    formlessSubmitControls: Object.freeze([...catalog.formlessSubmitControls]),
  })
}

/** The Playwright locator surface a submit-control choice reads (`count`, `and`, `filter({ visible })`). */
export interface SubmitControlLocator<L> {
  count(): Promise<number>
  and(other: L): L
  filter(options: { visible: true }): L
}

/**
 * How the driver submits a step: click the one actionable submit control, or press Enter in the last filled field
 * (HTML implicit submission, which activates the form's default button even when that button is hidden).
 */
export type SubmitChoice<L> =
  | { readonly kind: 'click'; readonly control: L; readonly selector: string }
  | {
      readonly kind: 'press_enter'
      readonly reason: 'no_actionable_control' | 'ambiguous' | 'switched_off'
    }

/**
 * The submit control a person would click: per catalog selector (explicit `type=submit` before an untyped form
 * button), the matches that are visible (Playwright `filter({ visible: true })`), in the accessibility tree and
 * enabled (`getByRole('button', { disabled: false })` drops `aria-hidden` / `inert` / disabled controls). The first
 * selector with exactly one such control wins; two or more is ambiguous and none anywhere has no control to click, and
 * both submit by Enter in the filled field instead of guessing (a hidden `type=submit` decoy is never clicked).
 */
export async function chooseSubmitControl<L extends SubmitControlLocator<L>>(
  page: {
    locator(selector: string): L
    getByRole(role: 'button', options: { disabled: false }): L
  },
  selectors: readonly string[],
): Promise<SubmitChoice<L>> {
  const actionable = page.getByRole('button', { disabled: false })
  for (const selector of selectors) {
    const control = page.locator(selector).and(actionable).filter({ visible: true })
    const count = await control.count()
    if (count === 1) return { kind: 'click', control, selector }
    if (count > 1) return { kind: 'press_enter', reason: 'ambiguous' }
  }
  return { kind: 'press_enter', reason: 'no_actionable_control' }
}

export const LOGIN_AFFORDANCES: LoginAffordanceSelectors = parseLoginAffordances(raw)

/** The one submit button of the form of a field just filled. */
export interface FormButton {
  /** What it says, or its markup. */
  readonly words: string
  /** What a person would still have to fill in there: the name of a field, or null when Kovo sees none. */
  readonly lacks: { readonly kind: 'password' | 'field'; readonly name: string } | null
}

/**
 * The form of a field just filled, all of it seen at one moment. `gone`: the page no longer shows the field. `kept`: what was
 * typed is still in it. `wantsPassword`: it shows a password field that is empty. `off`: its button, when that is switched off.
 * `texts`: every line of text the page shows, with or without the form.
 */
export type FilledForm =
  | { readonly kind: 'gone'; readonly texts: readonly string[] }
  | {
      readonly kind: 'shown'
      readonly kept: boolean
      readonly wantsPassword: boolean
      readonly button: FormButton | null
      readonly off: FormButton | null
      readonly texts: readonly string[]
    }

/**
 * Runs in the page. The form's button is the one `submitControls` ranks first; with two of a rank none is the form's one. A
 * field without a form goes with the controls and fields that no form owns either. Only what the page shows counts: nobody
 * could fill in a hidden field to switch the button on.
 */
function describeForm([field]: Element[], shown: (element: Element) => boolean): FilledForm {
  const linesOf = (roots: readonly (Element | null)[]): string[] =>
    roots
      .flatMap(root => (root as HTMLElement | null)?.innerText?.split('\n') ?? [])
      .map(text => text.trim())
      .filter(text => text !== '')
  if (field === undefined || !shown(field))
    return { kind: 'gone', texts: linesOf([(field?.ownerDocument ?? document).body]) }
  const { form, value } = field as HTMLInputElement
  const page = field.getRootNode() as Document | ShadowRoot
  const controls = [
    ...page.querySelectorAll<HTMLInputElement>('button, input, select, textarea'),
  ].filter(control => control.form === form && shown(control))
  const submits = controls.filter(({ type }) => type === 'submit' || type === 'image')
  const explicit = submits.filter(control => control.hasAttribute('type'))
  const buttons = explicit.length > 0 ? explicit : submits
  const [button] = buttons
  const isOff = button?.matches(':disabled, [aria-disabled="true"], [aria-disabled="true"] *')
  const password = controls.find(other => other.type === 'password' && other.value === '')
  // `innerText` leaves out what stands in a shadow tree, so that of the field is read beside the page's.
  const roots = [field.ownerDocument.body, ...('host' in page ? page.children : [])]
  const seen = {
    kind: 'shown' as const,
    ...{ kept: value !== '', wantsPassword: password !== undefined },
    texts: linesOf(roots),
  }
  if (button === undefined || buttons.length > 1) return { ...seen, button: null, off: null }
  const said = [button.getAttribute('aria-label'), button.innerText, button.value, button.title]
  const words = said.find(text => text?.trim())?.replace(/\s+/g, ' ')
  const empty =
    password ?? controls.find(other => other.willValidate && other.validity.valueMissing)
  const name = empty?.name || empty?.id || empty?.type || ''
  const kind = password === undefined ? 'field' : 'password'
  const described: FormButton = {
    words: words?.trim() ?? `<${button.tagName.toLowerCase()}>`,
    lacks: empty === undefined ? null : { kind, name },
  }
  return { ...seen, button: described, off: isOff ? described : null }
}

/** For `evaluateAll` on the field just filled. */
export const describeFilledForm = seeing(describeForm)

/** The submit controls that go with the field just filled, by its form owner (`input.form`, a `form=` attribute included). */
export async function submitControlsOf(filled: {
  evaluateAll<T>(fn: (elements: Element[]) => T): Promise<T>
}): Promise<readonly string[]> {
  const formless = await filled.evaluateAll(fields =>
    fields.some(field => (field as HTMLInputElement).form === null),
  )
  return formless ? LOGIN_AFFORDANCES.formlessSubmitControls : LOGIN_AFFORDANCES.submitControls
}
