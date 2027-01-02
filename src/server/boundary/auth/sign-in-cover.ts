/**
 * Another element of the page that lies over a control and takes its click or its text (an announcement, a consent window).
 * Kovo looks where a click would land, presses Escape once when that cannot close the form itself, and names what stayed.
 * `actOn` is how the sign-in acts on a control, whatever the act is.
 */
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { SignInStepHandle } from './sign-in-step.ts'
import type { StopOf } from './sign-in-cause.ts'
import { seeing } from './sign-in-fields.ts'
import { onPage, typeOnPage, type PageJudge } from './sign-in-on-page.ts'

const POLL_MS = 50

/** What stayed over the control, as its markup and title say. */
export interface ClickCover {
  readonly element: string
  readonly escape: 'pressed' | 'not_pressed'
}

/**
 * What Escape could close: the field of the sign-in form that must stay open; `none` when no form is open yet; `keep_open`
 * when it would surely close that form; `escape_pressed` when Kovo pressed it already.
 */
type FormToKeep = AuthBrowserLocator | 'none' | 'keep_open' | 'escape_pressed'

/** `opened`: `closed` lay over it and Escape closed that, so the page may offer other controls now. */
export type ClickPath =
  | { readonly kind: 'clear' }
  | { readonly kind: 'opened'; readonly closed: string }
  | { readonly kind: 'covered'; readonly cover: ClickCover }

/** What takes a click meant for a control: its markup and title, and whether it is a part of the control's own form. */
interface Over {
  readonly element: string
  readonly inOwnForm: boolean
}

/**
 * Runs in the page: what takes a click at the middle of the first element. Null when that is the element's own, or when
 * nothing lies over it and it takes no click by itself (disabled or inert).
 */
function elementOver(elements: Element[], isShown: (element: Element) => boolean): Over | null {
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
  // Behind a modal window the page is inert: the click lands on the page itself, or on a layer without a name.
  const dialogs = 'dialog, [popover], [role="dialog"], [role="alertdialog"], [aria-modal="true"]'
  const inert = target.closest('[inert]') !== null
  const onPage = hit.contains(target)
  // A window may be an empty box around what it shows.
  const windows = [...doc.querySelectorAll(dialogs)].filter(
    element =>
      (inert || onPage) &&
      !element.contains(target) &&
      [element, ...element.querySelectorAll('*')].some(isShown),
  )
  const modal =
    windows.findLast(element => element.matches(':modal, [aria-modal="true"]')) ??
    (inert ? windows.at(-1) : undefined)
  if (modal === undefined && onPage && (inert || target.matches(':disabled'))) return null
  const own = hit.closest(dialogs)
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
  return {
    element: said === '' ? markup : `${markup} ("${said}")`,
    inOwnForm: (target as HTMLInputElement).form?.contains(over) ?? false,
  }
}

/** Runs in the page: whether Escape could close what holds the field. */
function insideDialog(elements: Element[]): boolean {
  const dialogs = 'dialog, [popover], [role="dialog"], [role="alertdialog"], [aria-modal="true"]'
  return elements.some(element => element.closest(dialogs) !== null)
}

/** What takes the click on `control` right now, or null. */
export const coverOf = async (control: AuthBrowserLocator): Promise<string | null> =>
  (await control.evaluateAll(seeing(elementOver)))?.element ?? null

/** Whether nobody can reach the form of `field` now: it is inert, or lies under something else, such as an open dialog. */
export async function liesUnder(field: AuthBrowserLocator): Promise<boolean> {
  if (await field.evaluateAll(fields => fields.some(one => one.closest('[inert]') !== null)))
    return true
  const over = await field.evaluateAll(seeing(elementOver))
  return over !== null && !over.inOwnForm
}

/** Make sure a click on `control` can reach it: Escape is pressed once when something lies over it and `form` allows it. */
export async function clearPath(
  page: AuthBrowserPage,
  control: AuthBrowserLocator,
  form: FormToKeep,
): Promise<ClickPath> {
  let element = await coverOf(control)
  if (element === null) return { kind: 'clear' }
  if (form === 'escape_pressed') return { kind: 'covered', cover: { element, escape: 'pressed' } }
  const closesForm =
    form === 'keep_open' || (form !== 'none' && (await form.evaluateAll(insideDialog)))
  if (closesForm || page.keyboard === undefined)
    return { kind: 'covered', cover: { element, escape: 'not_pressed' } }
  await page.keyboard.press('Escape')
  const deadlineMs = Date.now() + SIGN_IN_STEP_BUDGET.quietSettleMs
  const closed = element
  while (element !== null && Date.now() < deadlineMs) {
    await page.waitForTimeout(POLL_MS)
    const still = await coverOf(control)
    if (still === null) return { kind: 'opened', closed }
    element = still
  }
  return { kind: 'covered', cover: { element, escape: 'pressed' } }
}

const COVER_HELP =
  'What helps: turn that window off for the lab (a setting of the app, or a seeded "already seen"), or use a sign-in address ' +
  'that does not show it.'

/** What lies over the page, what Kovo tried, and what helps. */
export function coverMessage({ element, escape }: ClickCover): string {
  const tried = escape === 'pressed' ? ' Kovo pressed Escape once, and it stayed.' : ''
  return `Another element of the page takes the click: ${element} lies over the control.${tried} ${COVER_HELP}`
}

/** What lay over a page that Kovo opened, and may have taken the time for something else. */
export const closedCoverMessage = (element: string): string =>
  `Another element of the page lay over its controls: ${element}. Kovo closed it with Escape and went on. ${COVER_HELP}`

export type Covered = StopOf<'covered'>

/** What Kovo could not do to the sign-in form because `cover` lies over it. */
export const coveredForm = (could: 'open' | 'fill in' | 'submit', cover: ClickCover): Covered => ({
  kind: 'covered',
  message: `Kovo could not ${could} the sign-in form, so the app refused nobody. ${coverMessage(cover)}`,
})

/**
 * Do `act` on `control`. When it fails on a page that `takes` lets have it and something lies over the control, that is closed as
 * `clearPath` decides and `act` is done once more, or the stop names it. With nothing over the control the error stays as it is.
 */
export async function actOn(
  page: AuthBrowserPage,
  control: AuthBrowserLocator,
  on: {
    readonly could: 'open' | 'fill in' | 'submit'
    readonly form: FormToKeep
    /** A text of the page as Kovo may show it. */
    readonly shown: (text: string) => string
    readonly takes: PageJudge
  },
  act: () => Promise<void>,
): Promise<Result<void, Covered>> {
  try {
    return ok(await act())
  } catch (error) {
    // The page may be another one by now: on one that is refused nothing is pressed, and the refusal is what to say.
    on.takes(page.url())
    const path = await clearPath(page, control, on.form)
    if (path.kind === 'clear') throw error
    if (path.kind === 'opened') return await actOn(page, control, { ...on, form: 'keep_open' }, act)
    const element = on.shown(path.cover.element)
    return err(coveredForm(on.could, { ...path.cover, element }))
  }
}

/**
 * Press `control` in the step under way; until it can take a click, whatever the page sends is not the press's. What the page does
 * then is for the step to wait for.
 */
export async function pressControl(
  page: AuthBrowserPage,
  control: AuthBrowserLocator,
  on: {
    readonly could: 'open' | 'submit'
    readonly shown: (text: string) => string
    readonly takes: PageJudge
  },
  { press }: Pick<SignInStepHandle, 'press'>,
): Promise<Result<void, Covered>> {
  const reached = await actOn(page, control, { ...on, form: 'none' }, async () => {
    await control.hover?.({ timeout: 5_000 })
  })
  if (isErr(reached)) return reached
  await onPage(page, control, on.takes, async (element, leftMs) => {
    press()
    await element.click({ timeout: leftMs(), noWaitAfter: true })
  })
  return ok(undefined)
}

/**
 * Fill `field` with `value`, on a page that `takes` lets have it. A modal window over it keeps the focus and so takes the text,
 * and the browser reports no error: here that is one.
 */
export async function fillField(
  page: AuthBrowserPage,
  field: AuthBrowserLocator,
  value: string,
  takes: PageJudge,
): Promise<void> {
  const went = await typeOnPage(page, field, value, takes)
  if (went === 'stayed_empty' && (await coverOf(field)) !== null)
    throw new Error('The field stayed empty: a window over it kept the focus.')
}
