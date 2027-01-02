/**
 * The control of an app's page that opens its sign-in form, for an app whose form has no address of its own. It is found the
 * way a provider's control is (`provider-control.ts`): Kovo presses the page's visible controls one by one, each on the
 * sign-in page of a new, empty browser, and what a control says decides nothing. The right one is the one after which the
 * app shows a sign-in form. Buttons come first; the page's links are followed only when no button opened one.
 *
 * A press is no step of the sign-in: nothing is typed yet, so what the page sends is judged as nobody's
 * (`form-login-write-guard.ts`). The whole search ends within the time the page had to show a form by itself. A form it found
 * went away with its browser when the next control is tried, so the search goes on only while there is time to open it again.
 *
 * An account that signs in by mail is searched for in the same way on a page whose forms all ask for a password too: the form
 * that takes the address alone may be behind a tab. When no control opens one, the page is used as it is.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import {
  followControl,
  ownControls,
  pathOf,
  settled,
  type ProviderSearch,
  type SignInTab,
} from './provider-control.ts'
import {
  clearPath,
  closedCoverMessage,
  coverMessage,
  coverOf,
  type ClickCover,
} from './sign-in-cover.ts'
import { firstReached, isShown, type Sought, type StepWait } from './sign-in-fields.ts'
import { asksAddressAlone, mailFormOn } from './sign-in-mail-form.ts'

export interface FormSearch<Tab extends SignInTab> extends ProviderSearch<Tab> {
  readonly identifier: string
  readonly password: string
  /** Whether the account types a password; one that signs in by mail needs a field for its address. */
  readonly typesPassword: boolean
  /** What the page may show by itself that starts a sign-in. */
  readonly starts: readonly StepWait[]
  /** `none`: the page has no button that hands over to the lab's sign-in provider. */
  readonly handOff:
    | { readonly kind: 'none' }
    | { readonly kind: 'one_button'; readonly shown: (page: AuthBrowserPage) => Promise<boolean> }
  /** Kovo presses a control it does not know on a local lab only: elsewhere it may act on somebody's live site. */
  readonly pressesControls: boolean
  /** Resolves once the page has to be opened again (`sign-in-network-change.ts`): nobody waits for its form then. */
  readonly pageLost: Promise<void>
  /** What the sign-in says when it has no form. */
  readonly noForm: string
  /** What is left when Kovo cannot open the form (`signInByHand`). */
  readonly byHand: string
}

/** `pressed`: Kovo opened the form, so closing what holds it would take it away. */
interface ReachedForm<Tab> {
  readonly tab: Tab
  readonly by: 'itself' | 'pressed'
}

interface PageControl {
  /** The selector of exactly this control. */
  readonly control: string
  readonly name: string
}

/**
 * A form, and the first control found to open it. `account`: it asks for what the account signs in with, a password or the
 * address alone. `last_resort`: it counts when no form does.
 */
interface FoundForm {
  readonly fit: 'account' | 'last_resort'
  readonly by: PageControl
}

/** What the page shows before Kovo presses anything: no form at all, or, to an account without a password, only ones that ask for one. */
type ShownBefore = 'no_form' | 'password_forms'

const visible = (selector: Sought): StepWait => ({ selector, state: 'visible' })

/** Runs in the page: each control's accessible name (its markup when it has none) and where a link leads. */
function describeControls(elements: Element[]): { name: string; to: string | null }[] {
  return elements.map(element => {
    const { value = '' } = element as HTMLInputElement
    const said = [
      element.getAttribute('aria-label'),
      (element as HTMLElement).innerText,
      element.tagName === 'INPUT' ? value : '',
      element.getAttribute('title'),
      element.querySelector('img[alt]')?.getAttribute('alt'),
    ].find(text => text?.trim())
    const id = element.id === '' ? '' : ` id="${element.id}"`
    const href = element.getAttribute('href')
    return {
      name: said?.replace(/\s+/g, ' ').trim() ?? `<${element.tagName.toLowerCase()}${id}>`,
      to: href === null || href.startsWith('#') ? null : (element as HTMLAnchorElement).href,
    }
  })
}

/** Runs in the page: what a person sees of the form, so that two controls that open the same one count as one. */
function describeForm(fields: Element[]): string {
  const inputs = fields.map(field =>
    ['type', 'name', 'autocomplete', 'placeholder'].map(name => field.getAttribute(name)),
  )
  const holders = fields.map(
    field =>
      (field as HTMLInputElement).form ??
      field.closest<HTMLElement>('dialog, [role="dialog"], [aria-modal="true"]') ??
      field.ownerDocument.body,
  )
  return JSON.stringify([inputs, [...new Set(holders)].map(holder => holder.innerText)])
}

async function controlsOf(page: AuthBrowserPage, selector: string): Promise<PageControl[]> {
  const found = await page.locator(selector).evaluateAll(describeControls)
  const seen = new Set<string>()
  return found.flatMap(({ name, to }, i) => {
    // Links to one address are one way.
    if (to !== null && seen.has(to)) return []
    if (to !== null) seen.add(to)
    return [{ control: `${selector} >> nth=${i}`, name }]
  })
}

/**
 * The sign-in form the page shows, or null. One that asks for a new password (HTML autofill token) makes an account, and what the
 * page showed before the press is no form that the press opened.
 */
async function shownForm<Tab extends SignInTab>(
  { page, isApp }: Tab,
  { identifier, password, typesPassword }: FormSearch<Tab>,
  before: ShownBefore,
): Promise<{ readonly fit: FoundForm['fit']; readonly key: string } | null> {
  if (!isApp(URL.parse(page.url())?.origin ?? '')) return null
  const passwords = await page.locator(password).filter({ visible: true }).count()
  const created = page.locator('input[autocomplete~="new-password" i]').filter({ visible: true })
  const making = await created.count()
  const makes = making > 0 && making >= passwords
  // The form that makes an account may stand beside one that asks for the address first.
  if (makes && !(await asksAddressAlone(page, identifier))) return null
  const asksIdentifier = await isShown(page, identifier)
  if (typesPassword ? passwords === 0 && !asksIdentifier : !asksIdentifier) return null
  const fits = typesPassword
    ? passwords > 0 && !makes
    : !(await mailFormOn(page, identifier, password)).asksPassword
  if (!fits && before === 'password_forms') return null
  const fields = page.locator(`${identifier}, ${password}`).filter({ visible: true })
  return {
    fit: fits ? 'account' : 'last_resort',
    key: JSON.stringify([pathOf(page.url()), await fields.evaluateAll(describeForm)]),
  }
}

const quoted = (controls: readonly PageControl[]): string =>
  controls.map(({ name }) => JSON.stringify(name)).join(', ')

/** What the search came to when it opened no form to sign in at, in words. */
function searchFailure(
  { noForm, byHand }: Pick<FormSearch<SignInTab>, 'noForm' | 'byHand'>,
  seen: {
    readonly found: readonly FoundForm[]
    readonly pressed: readonly PageControl[]
    readonly cover: ClickCover | null
    /** What lay over a control until Escape closed it. */
    readonly closed: string | null
    readonly ended: SearchEnd
    /** The search has no time left. */
    readonly late: boolean
  },
): PersonaAuthError {
  const { found, pressed, cover, closed, ended, late } = seen
  const say = (what: string) => new PersonaAuthError('AUTH_FAILED', `${noForm} ${what}`)
  if (found.length > 1) {
    const names = quoted(found.map(({ by }) => by))
    return say(
      `${found.length} of its controls open different sign-in forms: ${names}. Kovo cannot tell which one is this ` +
        `account's, so it typed nothing. Give the address that shows the right form as the sign-in URL, or ${byHand}`,
    )
  }
  // What stayed took a click; what Escape closed only took time.
  const over =
    cover !== null ? coverMessage(cover) : closed !== null ? closedCoverMessage(closed) : null
  const covered = over === null ? '' : ` ${over}`
  if (found.length === 1) {
    const lost = late
      ? "Kovo's time was over before it could open that form again"
      : 'the form did not show again in a new browser'
    return say(
      `Its control ${quoted(found.map(({ by }) => by))} opens a sign-in form, but ${lost}, so it typed nothing.${covered} If ` +
        `the app has a page with the form, give its address as the sign-in URL. If not, ${byHand}`,
    )
  }
  if (pressed.length === 0) return new PersonaAuthError('AUTH_FAILED', `${noForm}${covered}`)
  const why = {
    all_tried: '',
    out_of_time: ' Its time was over before it had tried them all.',
    signed_in: ' It stopped there because the last one signed somebody in without a form.',
  }[ended]
  return say(
    `Kovo pressed ${pressed.length} of its controls (each in a new browser), and none opened a sign-in form: ` +
      `${quoted(pressed)}.${why}${covered} If the app has a page with the form, give its address as the sign-in URL. If not, ${byHand}`,
  )
}

type SearchEnd = 'all_tried' | 'out_of_time' | 'signed_in'

/** What was refused since the press on this page cost the sign-in nothing, once the page is left. */
interface PressedPage<Tab> {
  readonly tab: Tab
  readonly forgetRefusals: () => void
}

/** The page the search has open: as it opened, or a control was pressed on it. `form` is the key of the one it shows (`shownForm`). */
type SearchPage<Tab> =
  | { readonly phase: 'as_opened'; readonly tab: Tab }
  | ({ readonly phase: 'shows_no_form' } & PressedPage<Tab>)
  | ({ readonly phase: 'shows_form'; readonly form: string } & PressedPage<Tab>)

async function openForm<Tab extends SignInTab>(
  first: Tab,
  search: FormSearch<Tab>,
  before: ShownBefore,
  groups: readonly string[],
  deadlineMs: number,
): Promise<ReachedForm<Tab>> {
  const { loginUrl, timeoutMs, assertLive, openSignInPage, identifier, password } = search
  const forms = new Map<string, FoundForm>()
  const pressed: PageControl[] = []
  let cover: ClickCover | null = null
  let closed: string | null = null
  let ended: SearchEnd = 'all_tried'
  let open = { phase: 'as_opened', tab: first } as SearchPage<Tab>
  /** The longest that one press, and that opening the page in a new browser, took so far; null before it was done. */
  let pressMs = 0
  let openMs: number | null = null
  /** How long the first page took until its controls could be tried. */
  const settledMs = Date.now() - (deadlineMs - timeoutMs)
  const left = (): number => Math.max(1, deadlineMs - Date.now())

  const openAgain = async (): Promise<void> => {
    const startedMs = Date.now()
    if (open.phase !== 'as_opened') open.forgetRefusals()
    open = { phase: 'as_opened', tab: await openSignInPage() }
    await settled(open.tab, groups, left())
    openMs = Math.max(openMs ?? 0, Date.now() - startedMs)
  }
  /** Whether one more control can be tried from here, and a form already found be opened again after it. */
  const timeForNext = (): boolean => {
    // A form is not given up on a guess: a new browser is taken to be as slow as the first page was, until one was opened.
    const openingMs = openMs ?? (forms.size > 0 ? settledMs : 0)
    const nextMs = (open.phase === 'as_opened' ? 0 : openingMs) + pressMs
    const againMs = forms.size > 0 ? openingMs + pressMs : 0
    return Date.now() + nextMs + againMs <= deadlineMs
  }
  const covered = (element: string) =>
    ({ kind: 'covered', cover: { element, escape: 'not_pressed' } }) as const
  /** Press `control` on a page nothing was pressed on, and see which form that shows. */
  const press = async ({ control }: PageControl) => {
    const { tab } = open
    const path = await clearPath(tab.page, tab.page.locator(control), 'none')
    if (path.kind === 'covered') return path
    if (path.kind === 'opened') closed ??= path.closed
    let shows = false
    // Beside the forms of the page itself, only the look at all of them tells a new one.
    const opened: readonly StepWait[] =
      before === 'no_form'
        ? [visible(identifier), visible(password)]
        : [visible({ shown: async () => (await shownForm(tab, search, before)) !== null })]
    void firstReached(tab.page, opened, left()).then(reached => (shows = reached !== null))
    const limits = {
      clickMs: Math.min(5_000, left()),
      quietMs: SIGN_IN_STEP_BUDGET.quietSettleMs,
      timeoutMs: left(),
    }
    const went = await followControl(tab, control, search, limits, () => shows)
    const { forgetRefusals } = went
    open = { phase: 'shows_no_form', tab, forgetRefusals }
    if (!went.clicked && went.provider !== null) return { kind: 'led_on' } as const
    const form = await shownForm(tab, search, before)
    if (form !== null) {
      open = { phase: 'shows_form', form: form.key, tab, forgetRefusals }
      return { kind: 'form', form } as const
    }
    // A window that came after the look above took the click.
    const over = went.clicked ? null : await coverOf(tab.page.locator(control))
    if (over !== null) return covered(over)
    const signedIn = await went.signedSomebodyIn(async () => {
      await tab.page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs })
      await settled(tab, groups, left())
    })
    forgetRefusals()
    return { kind: signedIn ? 'signed_in' : 'nothing' } as const
  }

  search: for (const group of groups) {
    if (open.phase !== 'as_opened') await openAgain()
    for (const next of await controlsOf(open.tab.page, group)) {
      assertLive()
      let inTime = timeForNext()
      if (inTime && open.phase !== 'as_opened') {
        await openAgain()
        // Only now is it known what opening costs here. The form found before can still be opened on this page.
        inTime = timeForNext()
      }
      if (!inTime) {
        ended = 'out_of_time'
        // Nothing was pressed on this page, so what lies over it came by itself.
        const over =
          open.phase === 'as_opened' ? await coverOf(open.tab.page.locator(next.control)) : null
        if (over !== null) ({ cover } = covered(over))
        break search
      }
      const startedMs = Date.now()
      const outcome = await press(next)
      pressMs = Math.max(pressMs, Date.now() - startedMs)
      // The page went on to the sign-in provider by itself, as it does for every visitor who is not signed in.
      if (outcome.kind === 'led_on') return { tab: open.tab, by: 'itself' }
      if (outcome.kind === 'covered') {
        cover = outcome.cover
        continue
      }
      pressed.push(next)
      if (outcome.kind === 'form') {
        const { key, fit } = outcome.form
        if (!forms.has(key)) forms.set(key, { fit, by: next })
      }
      if (outcome.kind === 'signed_in') {
        ended = 'signed_in'
        break search
      }
    }
    if (forms.size > 0) break
    if (group !== groups.at(-1) || search.handOff.kind === 'none') continue
    // No control leads anywhere, but the page may go on to the sign-in provider by itself a little later.
    if (open.phase !== 'as_opened') await openAgain()
    await firstReached(open.tab.page, search.starts, left())
    for (const { selector } of search.starts)
      if (await isShown(open.tab.page, selector)) return { tab: open.tab, by: 'itself' }
  }
  if (forms.size === 0 && before === 'password_forms') {
    if (open.phase !== 'as_opened') await openAgain()
    return { tab: open.tab, by: 'itself' }
  }
  const own = [...forms].filter(([, { fit }]) => fit === 'account')
  // To an account with a password, an address field alone may be a newsletter's or the first step of a sign-in.
  const fitting = own.length > 0 ? own : [...forms]
  const [[key, form] = [null, null], ...others] = fitting
  const { byHand } = search
  const noForm =
    before === 'no_form'
      ? search.noForm
      : `Every form with an address field on ${loginUrl} asks for a password too.`
  const failed = () =>
    searchFailure(
      { noForm, byHand },
      {
        ...{ found: fitting.map(([, f]) => f), pressed, cover, closed, ended },
        late: Date.now() >= deadlineMs,
      },
    )
  if (form === null || others.length > 0) throw failed()
  const { by } = form
  console.info(
    JSON.stringify({
      ...{ type: 'auth.sign_in_form.opened', control: by.name, pressed: pressed.length, ended },
    }),
  )
  if (open.phase === 'shows_form' && open.form === key) return { tab: open.tab, by: 'pressed' }
  if (open.phase !== 'as_opened') await openAgain()
  const again = await press(by)
  if (again.kind === 'form') return { tab: open.tab, by: 'pressed' }
  if (again.kind === 'covered') cover = again.cover
  throw failed()
}

/**
 * Wait until the just-opened page shows what a sign-in starts with, and return the browser that shows it: the page itself,
 * or a new one in which Kovo pressed the control that opens the form. A page that shows no control at all keeps its whole
 * time, and comes back as it is when nothing appeared; so does one with a form for a password, when no control opens another.
 */
export async function reachSignInForm<Tab extends SignInTab>(
  first: Tab,
  search: FormSearch<Tab>,
): Promise<ReachedForm<Tab>> {
  const { loginUrl, timeoutMs, blocks, starts, handOff, pressesControls, pageLost } = search
  const deadlineMs = Date.now() + timeoutMs
  const { page, activity } = first
  const itself = { tab: first, by: 'itself' } as const
  const started = Promise.race([firstReached(page, starts, timeoutMs), pageLost])
  if (handOff.kind === 'one_button') {
    // That page renders none of the inputs waited for: once it has loaded, its button is enough to go on.
    const loaded = new AbortController()
    await Promise.race([started, activity.networkIdle(loaded.signal, timeoutMs)])
    loaded.abort()
    if (await handOff.shown(page)) return itself
  }
  if (!pressesControls) {
    await started
    return itself
  }
  const { buttons, links } = ownControls(loginUrl)
  const groups = [[...buttons, 'a:not([href])', 'a[href="#"]'], links].map(
    group => `:is(${group.join(', ')}) >> visible=true`,
  )
  const over = new AbortController()
  const idle = async (): Promise<void> => {
    const control = await firstReached(page, groups.map(visible), timeoutMs)
    if (control === null) return void (await started)
    await activity.quiet(over.signal, timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs)
  }
  await Promise.race([started, idle()])
  over.abort()
  const { identifier, password, typesPassword } = search
  const asksPasswordToo = async (): Promise<boolean> =>
    !typesPassword &&
    first.isApp(URL.parse(page.url())?.origin ?? '') &&
    (await isShown(page, identifier)) &&
    (await mailFormOn(page, identifier, password)).asksPassword
  const before: ShownBefore = (await asksPasswordToo()) ? 'password_forms' : 'no_form'
  if (before === 'password_forms') {
    // The form for a mail may still come by itself, and the script behind the page's controls too.
    const leftMs = Math.max(1, deadlineMs - Date.now())
    await activity.quiet(new AbortController().signal, leftMs, SIGN_IN_STEP_BUDGET.formSettleMs)
    if (!(await asksPasswordToo())) return itself
  } else for (const { selector } of starts) if (await isShown(page, selector)) return itself
  const shown = await Promise.all(groups.map(group => isShown(page, group)))
  if (!shown.includes(true)) return itself
  // The page lacks something Kovo refused it: its controls may do nothing, and that refusal is what to say.
  if (blocks.blockedRequests([]).some(({ needed }) => needed)) return itself
  return await openForm(first, search, before, groups, deadlineMs)
}
