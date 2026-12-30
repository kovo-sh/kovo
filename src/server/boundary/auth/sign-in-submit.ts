/**
 * The press that submits one step of the browser sign-in: which control takes it, what lay over that control, and a button that
 * the page keeps switched off, as one does whose library has not loaded yet.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import type { SignInStepHandle } from './form-login-write-guard.ts'
import {
  chooseSubmitControl,
  describeFilledForm,
  submitControlsOf,
  type OffButton,
  type SubmitChoice,
} from './login-affordances.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { pathOf } from './provider-control.ts'
import { actOn, clearPath, type ClickCover } from './sign-in-cover.ts'
import type { StepWait } from './sign-in-fields.ts'
import type { SignInPageActivity } from './sign-in-page-activity.ts'
import type { SignInStep } from './sign-in-seen.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

const POLL_MS = 50

const isShown = async (page: AuthBrowserPage, selector: string): Promise<boolean> =>
  (await page.locator(selector).filter({ visible: true }).count()) > 0

/** What kept the press of the step under way from its control. */
export interface SubmitCovering {
  /** What stayed over it after Kovo tried to close it. */
  cover: ClickCover | null
  /** The form's one button, which the page left switched off. */
  off: OffButton | null
  /** How much of the step's time that took. */
  spentMs: number
}

/** `went_on`: the page left the form, or showed what comes next, while its button was off. Nothing was pressed. */
type PreparedSubmit =
  | {
      readonly kind: 'press'
      readonly press: (submitting: SignInStepHandle) => Promise<void>
    }
  | { readonly kind: 'went_on' }

/** The page kept the one button of the form switched off, and sent nothing when Kovo pressed Enter instead. */
export class ButtonOffError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'ButtonOffError')
  }

  constructor({ words, lacks }: OffButton, page: string) {
    const why =
      lacks === null
        ? 'although Kovo filled in what the form asks for'
        : `and the form still wants its field ${JSON.stringify(lacks.name)}, which Kovo does not fill in`
    super(
      'AUTH_FAILED',
      `Kovo could not submit the sign-in form on ${page}, so the app refused nobody: its button ${JSON.stringify(words)} ` +
        `stayed switched off, ${why}. What helps: open that page in your own browser and see what switches the button on (a ` +
        'script that has to load, a box to tick, another field). If the sign-in cannot do without it, sign in by hand and add ' +
        'the account with `--storage-state <file>`.',
    )
  }
}

/**
 * The one actionable submit control to click; with none (or several) Enter in the field just filled. A button that is off is
 * waited for as long as the step lasts, unless the form shows something else that it may be waiting for.
 * `within`: the selector of the one form whose control counts; a control's own selector must not ask for a form in it.
 */
export async function prepareSubmit(
  p: AuthBrowserPage,
  filled: AuthBrowserLocator,
  submit: {
    readonly within: string
    readonly step: SignInStep
    readonly persona: string
    readonly timeoutMs: number
    /** What makes the press needless once the page shows it, or null. */
    readonly instead: string | null
    /** Types the step's values once more, for a page that emptied its form while Kovo waited; null where that may send them twice. */
    readonly typeAgain: (() => Promise<void>) | null
    /** Kovo opened the form with a press: Escape would close it again. */
    readonly formPressedOpen: boolean
    readonly covering: SubmitCovering
    /** A text of the page as Kovo may show it. */
    readonly shown: (text: string) => string
  },
): Promise<PreparedSubmit> {
  const { within, step, persona, timeoutMs, instead, typeAgain } = submit
  const { formPressedOpen, covering, shown } = submit
  const startedMs = Date.now()
  let form = await filled.evaluateAll(describeFilledForm)
  while (form.kind === 'shown' && form.off?.lacks === null && Date.now() - startedMs < timeoutMs) {
    await p.waitForTimeout(POLL_MS)
    if (instead !== null && (await isShown(p, instead))) return { kind: 'went_on' }
    form = await filled.evaluateAll(describeFilledForm)
    if (form.kind === 'gone') return { kind: 'went_on' }
    if (form.kept || typeAgain === null) continue
    await typeAgain()
    form = await filled.evaluateAll(describeFilledForm)
  }
  // The page may have shown its password field and switched the button on since `instead` was looked for.
  if (instead !== null && form.kind === 'shown' && form.wantsPassword) return { kind: 'went_on' }
  const off = form.kind === 'shown' ? form.off : null
  // A form that shows an empty password is not the one of an account that types it: that is said where it is known.
  covering.off =
    off === null || off.lacks?.kind === 'password' ? null : { ...off, words: shown(off.words) }
  covering.spentMs = Date.now() - startedMs
  const untilMs = Date.now() + 5_000
  const controls = (await submitControlsOf(filled)).map(control =>
    within === ''
      ? control
      : within + control.slice(control.startsWith('form ') ? 'form '.length : 0),
  )
  const choose = async (): Promise<SubmitChoice<AuthBrowserLocator>> =>
    off === null
      ? await chooseSubmitControl(p, controls)
      : // Another button that is on would be another form's.
        { kind: 'press_enter', reason: 'switched_off' }
  let choice = await choose()
  const target = choice.kind === 'click' ? choice.control : filled
  const path = await clearPath(p, target, formPressedOpen ? 'keep_open' : filled)
  covering.cover =
    path.kind === 'covered' ? { ...path.cover, element: shown(path.cover.element) } : null
  if (path.kind === 'covered') covering.spentMs = Date.now() - startedMs
  // A window that hides the page behind it from assistive technology hid the form's button too.
  if (path.kind === 'opened') choice = await choose()
  const press = async (submitting: SignInStepHandle): Promise<void> => {
    console.info(
      JSON.stringify({
        type: 'auth.sign_in_submit',
        persona,
        step,
        ...(choice.kind === 'click'
          ? { via: 'click', selector: choice.selector }
          : { via: 'enter', reason: choice.reason }),
      }),
    )
    // Until the control takes a click, whatever the page submits is its own doing and not the press.
    if (choice.kind === 'click') {
      const { control } = choice
      const timeout = Math.max(1, untilMs - Date.now())
      const form = covering.cover?.escape === 'pressed' ? 'escape_pressed' : 'keep_open'
      await actOn(p, control, { could: 'submit', form, shown }, async () => {
        await control.hover?.({ timeout })
      })
      covering.cover = null
    }
    submitting.press()
    await (choice.kind === 'click'
      ? choice.control.click({ timeout: 5_000 })
      : filled.press('Enter', { timeout: 5_000 }))
  }
  return { kind: 'press', press }
}

/**
 * Kovo pressed Enter in a form whose button is off, and the step showed nothing for it: that counts only when the page sent
 * something all the same, or shows by now what the step waited for.
 */
export async function assertTaken(
  page: AuthBrowserPage,
  off: OffButton,
  next: readonly StepWait[],
  activity: Pick<SignInPageActivity, 'quiet' | 'sentAnything'>,
  step: { readonly over: AbortSignal; readonly timeoutMs: number },
): Promise<void> {
  await activity.quiet(step.over, step.timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs)
  if (activity.sentAnything()) return
  for (const { selector, state } of next)
    if (state === 'visible' && (await isShown(page, selector))) return
  throw new ButtonOffError(off, pathOf(page.url()) ?? 'a page without a web address')
}
