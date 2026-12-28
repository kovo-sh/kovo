/**
 * Another element of the page that lies over a control and takes its click (an announcement, a consent window). Kovo looks
 * where the click would land, presses Escape once when that cannot close the form itself, and names what stayed.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { PersonaAuthError } from './persona-auth-types.ts'

const POLL_MS = 50

/** What stayed over the control, as its markup and title say. */
export interface ClickCover {
  readonly element: string
  readonly escape: 'pressed' | 'not_pressed'
}

/** `opened`: something lay over it and Escape closed that, so the page may offer other controls now. */
export type ClickPath =
  | { readonly kind: 'clear' }
  | { readonly kind: 'opened' }
  | { readonly kind: 'covered'; readonly cover: ClickCover }

/** Runs in the page: what takes a click at the middle of the first element, or null when that is the element's own. */
function elementOver(elements: Element[]): string | null {
  const [target] = elements
  if (target === undefined) return null
  target.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' })
  const { x, y, width, height } = target.getBoundingClientRect()
  const [atX, atY] = [x + width / 2, y + height / 2]
  const doc = target.ownerDocument
  let hit = doc.elementFromPoint(atX, atY)
  while (hit?.shadowRoot) {
    const inner = hit.shadowRoot.elementFromPoint(atX, atY)
    if (inner === null || inner === hit) break
    hit = inner
  }
  if (hit === null) return null
  let within: Node | null = hit
  while (within !== null) {
    if (within === target) return null
    within = within.parentNode ?? (within instanceof ShadowRoot ? within.host : null)
  }
  if (hit.closest('label')?.control === target) return null
  // Behind a modal dialog the page is inert, and the click lands on the page itself.
  const modal = hit.contains(target) ? doc.querySelector('dialog:modal') : null
  const own = hit.closest(
    'dialog, [popover], [role="dialog"], [role="alertdialog"], [aria-modal="true"]',
  )
  const over = modal ?? (own === null || own.contains(target) ? hit : own)
  const names = over.id === '' ? ['class', 'role'] : ['id', 'role']
  const attributes = names.flatMap(name => {
    const value = over.getAttribute(name)
    return value ? [` ${name}="${value}"`] : []
  })
  const heading = over.querySelector('h1, h2, h3, h4, h5, h6, [role="heading"]')
  const title = over.getAttribute('aria-label') ?? heading?.textContent ?? ''
  const said = title.replace(/\s+/g, ' ').trim()
  const markup = `<${over.tagName.toLowerCase()}${attributes.join('')}>`
  return said === '' ? markup : `${markup} ("${said}")`
}

/** Runs in the page: whether Escape could close what holds the field. */
function insideDialog(elements: Element[]): boolean {
  const dialogs = 'dialog, [popover], [role="dialog"], [role="alertdialog"], [aria-modal="true"]'
  return elements.some(element => element.closest(dialogs) !== null)
}

/** What takes the click on `control` right now, or null. */
export const coverOf = (control: AuthBrowserLocator): Promise<string | null> =>
  control.evaluateAll(elementOver)

/**
 * Make sure a click on `control` can reach it: Escape is pressed once when something lies over it. `form`: the field of the
 * sign-in form that must stay open, `keep_open` when Escape would surely close that form, `none` when no form is open yet.
 */
export async function clearPath(
  page: AuthBrowserPage,
  control: AuthBrowserLocator,
  form: AuthBrowserLocator | 'keep_open' | 'none',
): Promise<ClickPath> {
  let element = await coverOf(control)
  if (element === null) return { kind: 'clear' }
  const closesForm =
    form === 'keep_open' || (form !== 'none' && (await form.evaluateAll(insideDialog)))
  if (closesForm || page.keyboard === undefined)
    return { kind: 'covered', cover: { element, escape: 'not_pressed' } }
  await page.keyboard.press('Escape')
  const deadlineMs = Date.now() + SIGN_IN_STEP_BUDGET.quietSettleMs
  while (element !== null && Date.now() < deadlineMs) {
    await page.waitForTimeout(POLL_MS)
    const still = await coverOf(control)
    if (still === null) return { kind: 'opened' }
    element = still
  }
  return { kind: 'covered', cover: { element, escape: 'pressed' } }
}

/** What lies over the page, what Kovo tried, and what helps. */
export function coverMessage({ element, escape }: ClickCover): string {
  const tried = escape === 'pressed' ? ' Kovo pressed Escape once, and it stayed.' : ''
  return (
    `Another element of the page takes the click: ${element} lies over the control.${tried} What helps: turn that window off for ` +
    'the lab (a setting of the app, or a seeded "already seen"), or use a sign-in address that does not show it.'
  )
}

/** The sign-in form could not be submitted because `cover` lies over it. */
export function coveredFormError(cover: ClickCover): PersonaAuthError {
  return new PersonaAuthError(
    'AUTH_FAILED',
    `Kovo could not submit the sign-in form, so the app refused nobody. ${coverMessage(cover)}`,
  )
}
