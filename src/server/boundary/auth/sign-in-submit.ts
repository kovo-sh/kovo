/**
 * The press that submits one step of the browser sign-in: which control takes it, what lay over that control, and a form that is
 * not ready yet, because its library has not loaded. Such a page keeps its button switched off, and Kovo waits for it, or it
 * lets a press do nothing, and Kovo presses once more.
 */
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import type { SignInStepHandle } from './sign-in-step.ts'
import {
  chooseSubmitControl,
  describeFilledForm,
  submitControlsOf,
  type FilledForm,
  type FormButton,
  type SubmitChoice,
} from './login-affordances.ts'
import type { StopOf } from './sign-in-cause.ts'
import { pathOf } from './provider-control.ts'
import { onceAborted } from './provider-session.ts'
import { pressAddressAlone } from './sign-in-address-press.ts'
import { actOn, clearPath, coveredForm, type ClickCover, type Covered } from './sign-in-cover.ts'
import {
  firstReached,
  isShown,
  OTP_INPUT,
  POLL_MS,
  type Sought,
  type StepWait,
} from './sign-in-fields.ts'
import { onPage, type PageJudge } from './sign-in-on-page.ts'
import type { SignInPageActivity } from './sign-in-page-activity.ts'
import type { SignInStep } from './sign-in-seen.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** What kept the press of the step under way from its control. */
export interface SubmitCovering {
  /** What stayed over it after Kovo tried to close it. */
  cover: ClickCover | null
  /** The form as it was when Kovo pressed; null before that. */
  pressed: PressedForm | null
  /** How much of the step's time that took. */
  spentMs: number
}

type ShownForm = Extract<FilledForm, { kind: 'shown' }>

interface PressedForm {
  readonly filled: AuthBrowserLocator
  readonly url: string
  readonly texts: readonly string[]
  /** What still lay over its button or field. */
  readonly cover: ClickCover | null
  /** Its button was switched off. */
  readonly off: boolean
  readonly times: 'once' | 'twice'
  readonly byHand: string
  readonly typeAgain: (() => Promise<Result<void, Covered>>) | null
  /** Gets the same form ready for a press once more, within this time. */
  readonly prepare: (timeoutMs: number) => Promise<Result<PreparedSubmit, Covered>>
  readonly shown: (text: string) => string
}

/** `went_on`: the page left the form, or showed what comes next, before Kovo pressed anything. */
export type PreparedSubmit =
  | {
      readonly kind: 'press'
      /** The form's one button, which the page left switched off. */
      readonly off: FormButton | null
      readonly press: (submitting: SignInStepHandle) => Promise<Result<void, Covered>>
    }
  | { readonly kind: 'went_on' }

type NotSent =
  | { readonly kind: 'button_off' }
  | { readonly kind: 'form_not_sent'; readonly times: PressedForm['times'] }

/** The page sent nothing of the form although Kovo pressed: its button stayed switched off, or the press did nothing. */
export function formNotSent(
  why: NotSent,
  button: FormButton | null,
  page: string,
  byHand: string,
): StopOf<NotSent['kind']> {
  const lacks = button?.lacks ?? null
  const filled =
    lacks === null
      ? 'although Kovo filled in what the form asks for'
      : `and the form still wants its field ${JSON.stringify(lacks.name)}, which Kovo does not fill in`
  const words = button === null ? null : JSON.stringify(button.words)
  const pressed = words === null ? 'submitted it with Enter' : `pressed its button ${words}`
  const [what, waitsFor] =
    why.kind === 'button_off'
      ? [`its button ${words} stayed switched off`, 'switches the button on']
      : [
          `the page sent nothing when Kovo ${pressed}${why.times === 'twice' ? ', twice' : ''}`,
          'the form waits for',
        ]
  return {
    kind: why.kind,
    message:
      `Kovo could not submit the sign-in form on ${page}, so the app refused nobody: ${what}, ${filled}. What helps: open ` +
      `that page in your own browser and see what ${waitsFor} (a script that has to load, a box to tick, another field). ` +
      `If the sign-in cannot do without it, ${byHand}`,
  }
}

/**
 * The form left before Kovo pressed anything, and the page does not show yet what comes next: wait for that, or for the form to
 * come back, until `untilMs`. What the page shows meanwhile says nothing, for it may only be loading.
 */
async function formOrNextStep(
  page: AuthBrowserPage,
  filled: AuthBrowserLocator,
  look: () => Promise<FilledForm>,
  instead: Sought,
  untilMs: number,
): Promise<FilledForm> {
  const left = (): number => Math.max(1, untilMs - Date.now())
  const next = [instead, OTP_INPUT].map(selector => ({ selector, state: 'visible' as const }))
  const wentOn = firstReached(page, next, left()).then(() => 'went_on' as const)
  for (;;) {
    const back = filled.waitFor({ state: 'visible', timeout: left() }).then(
      () => 'back' as const,
      // It stayed away for the time that was left.
      () => 'went_on' as const,
    )
    const came = await Promise.race([wentOn, back])
    // A page that is just going elsewhere cannot be read.
    const form = await look().catch(reportCustodyFailure('page_settle'))
    if (form?.kind === 'shown') return form
    if (came === 'went_on' || Date.now() >= untilMs) return { kind: 'gone' }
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
    readonly instead: Sought | null
    /** Types the step's values once more, for a page that emptied its form while Kovo waited; null where that may send them twice. */
    readonly typeAgain: (() => Promise<Result<void, Covered>>) | null
    /** Kovo opened the form with a press: Escape would close it again. */
    readonly formPressedOpen: boolean
    readonly covering: SubmitCovering
    /** What is left when the form cannot be submitted (`signInByHand`). */
    readonly byHand: string
    /** A text of the page as Kovo may show it. */
    readonly shown: (text: string) => string
    /** Lets the page that is open by then have the press. */
    readonly takes: PageJudge
  },
): Promise<Result<PreparedSubmit, Covered>> {
  const { within, step, persona, timeoutMs, instead, typeAgain } = submit
  const { formPressedOpen, covering, byHand, shown, takes } = submit
  const startedMs = Date.now()
  const look = () => filled.evaluateAll(describeFilledForm)
  let form = await look()
  let texts = form.kind === 'shown' ? form.texts : []
  /** The form as it is now, with what was typed: one that left may come back, and one drawn anew is empty. */
  const settle = async (): Promise<Result<void, Covered>> => {
    if (form.kind === 'gone' && instead !== null)
      form = await formOrNextStep(p, filled, look, instead, startedMs + timeoutMs)
    if (form.kind === 'shown' && !form.kept && typeAgain !== null) {
      const typed = await typeAgain()
      if (isErr(typed)) return typed
      form = await look()
    }
    if (form.kind === 'shown') ({ texts } = form)
    return ok(undefined)
  }
  const settled = await settle()
  if (isErr(settled)) return settled
  while (form.kind === 'shown' && form.off?.lacks === null && Date.now() - startedMs < timeoutMs) {
    await p.waitForTimeout(POLL_MS)
    if (instead !== null && (await isShown(p, instead))) return ok({ kind: 'went_on' })
    form = await look()
    const again = await settle()
    if (isErr(again)) return again
    if (form.kind === 'gone') return ok({ kind: 'went_on' })
  }
  // The page may have shown its password field and switched the button on since `instead` was looked for.
  if (instead !== null && (form.kind === 'gone' || form.wantsPassword))
    return ok({ kind: 'went_on' })
  const off = form.kind === 'shown' ? form.off : null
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
  const press = async (submitting: SignInStepHandle): Promise<Result<void, Covered>> => {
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
      const reached = await actOn(p, control, { could: 'submit', form, shown, takes }, async () => {
        await control.hover?.({ timeout })
      })
      if (isErr(reached)) return reached
      covering.cover = null
    }
    // It may have come while Kovo went for the control: the step then goes on with it, and no form leaves with an empty one.
    if (instead !== null && (await isShown(p, instead))) return ok(undefined)
    covering.pressed = {
      ...{ filled, url: p.url(), texts, cover: covering.cover, off: off !== null },
      ...{ times: 'once', byHand, typeAgain, shown },
      prepare: async ms => await prepareSubmit(p, filled, { ...submit, timeoutMs: ms }),
    }
    const [target, by] = choice.kind === 'click' ? [choice.control, 'click'] : [filled, 'enter']
    const act = async (): Promise<void> =>
      await onPage(p, target, takes, async (element, leftMs) => {
        submitting.press()
        // What the page does then is waited for as the answer to the press (`answerToPress`).
        const options = { timeout: leftMs(), noWaitAfter: true }
        await (by === 'click' ? element.click(options) : element.press('Enter', options))
      })
    if (instead === null) return ok(await act())
    // The password field came after the look above: nothing was pressed, and the step goes on with that field.
    if ((await pressAddressAlone(filled, act)) === 'held_back') covering.pressed = null
    return ok(undefined)
  }
  return ok({ kind: 'press', off, press })
}

/** The form as it is now; null when the page left it, or cannot be read. */
async function stillThere(page: AuthBrowserPage, pressed: PressedForm) {
  const form = await pressed.filled
    .evaluateAll(describeFilledForm)
    .catch(reportCustodyFailure('page_settle'))
  return form?.kind === 'shown' && page.url() === pressed.url ? form : null
}

const saysMore = (form: ShownForm, { texts }: PressedForm): boolean =>
  form.texts.some(text => !texts.includes(text))

/** How the press of a step may stop the sign-in. */
type PressStop = Covered | StopOf<NotSent['kind']>

interface Pressing {
  readonly submitting: SignInStepHandle
  readonly activity: Pick<SignInPageActivity, 'quiet' | 'caughtUp' | 'sentAnything' | 'sentStep'>
}

/**
 * A press that nothing followed is no answer of the app: the script that hears it may not be there yet. Press once more when
 * the page is more ready than it was, or as late as the step's time leaves room for an answer. "Nothing" is that the page
 * sent nothing that may be the step's, went nowhere and shows no text it did not show before, so nothing is ever sent twice.
 * `answered`: aborted once the page showed what the step waits for, or the step is over.
 */
async function pressAgainOnceReady(
  page: AuthBrowserPage,
  covering: SubmitCovering,
  first: PressedForm,
  { submitting, activity }: Pressing,
  { answered, untilMs }: { readonly answered: AbortSignal; readonly untilMs: number },
): Promise<Result<PressedForm, Covered>> {
  const left = (): number => untilMs - Date.now()
  const nothing = (): boolean => !answered.aborted && !activity.sentStep() && left() > 0
  const waitMs = left() - SIGN_IN_STEP_BUDGET.formSettleMs
  if (waitMs <= 0 || first.cover !== null) return ok(first)
  await activity.caughtUp(answered, waitMs)
  // What it asked for since the press may be what it needs to send the form.
  if (nothing()) await activity.quiet(answered, left())
  if (!nothing()) return ok(first)
  const form = await stillThere(page, first)
  if (form === null || saysMore(form, first) || (!form.kept && first.typeAgain === null))
    return ok(first)
  if (!form.kept && first.typeAgain !== null) {
    const typed = await first.typeAgain()
    if (isErr(typed)) return typed
  }
  const prepared = await first.prepare(Math.max(1, left()))
  if (isErr(prepared)) return prepared
  const again = prepared.value
  if (again.kind === 'press' && again.off === null && nothing()) {
    const went = await again.press(submitting)
    if (isErr(went)) return went
  }
  const { pressed } = covering
  Object.assign(covering, { spentMs: 0, pressed: null })
  return ok(pressed === null ? first : { ...pressed, times: 'twice' })
}

/**
 * The step showed nothing it waited for. When the page sent nothing either and only stands there as it was, that is no answer
 * to the account, and the stop says so.
 */
async function checkTaken(
  page: AuthBrowserPage,
  pressed: PressedForm,
  next: readonly StepWait[],
  { submitting, activity }: Pressing,
  timeoutMs: number,
): Promise<Result<void, PressStop>> {
  const taken = ok(undefined)
  // A press late in the step may still wait for its answer.
  const late = pressed.off || pressed.times === 'twice'
  if (!late && (activity.sentStep() || next.length === 0)) return taken
  await activity.quiet(submitting.over, timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs)
  if (activity.sentStep()) return taken
  for (const { selector, state } of next)
    if (state === 'visible' && (await isShown(page, selector))) return taken
  const form = await stillThere(page, pressed)
  if (form === null) return taken
  const { button } = form
  const stayedOff = pressed.off && form.off !== null
  // A step that waits for nothing on the page says itself that nothing was sent, unless a button that is off explains it.
  if (!stayedOff && (next.length === 0 || saysMore(form, pressed))) return taken
  // A form that shows an empty password is not the one of an account that types it: that is said where it is known.
  if (button?.lacks?.kind === 'password') return taken
  if (pressed.cover !== null) return err(coveredForm('submit', pressed.cover))
  return err(
    formNotSent(
      stayedOff ? { kind: 'button_off' } : { kind: 'form_not_sent', times: pressed.times },
      button === null ? null : { ...button, words: pressed.shown(button.words) },
      pathOf(page.url()) ?? 'a page without a web address',
      pressed.byHand,
    ),
  )
}

/**
 * What the page showed first of `next` after the step's press, or null; a form that was not ready for the press gets another
 * one. A stop when nothing left the page and that is known to be no answer of the app.
 */
export async function answerToPress(
  page: AuthBrowserPage,
  covering: SubmitCovering,
  next: readonly StepWait[],
  pressing: Pressing,
  timeoutMs: number,
): Promise<Result<StepWait | null, PressStop>> {
  const { submitting, activity } = pressing
  const { over, stopped } = submitting
  // What the window or the button took counts as the step's, and as no later one's.
  const { spentMs, pressed } = covering
  Object.assign(covering, { spentMs: 0, pressed: null })
  const stepMs = Math.max(1, timeoutMs - spentMs)
  const untilMs = Date.now() + stepMs
  // A page that stands at a write Kovo refused shows nothing next.
  const showing = Promise.race([firstReached(page, next, stepMs), onceAborted(stopped)])
  const shown = new AbortController()
  if (next.length > 0) void showing.then(() => shown.abort())
  const answered = AbortSignal.any([over, stopped, shown.signal])
  if (covering.cover !== null) {
    // Enter in a covered field may still submit it; a page that then sends nothing kept the key to its window.
    await activity.quiet(answered, timeoutMs, SIGN_IN_STEP_BUDGET.formSettleMs)
    if (!answered.aborted && !activity.sentAnything())
      return err(coveredForm('submit', covering.cover))
  }
  let last: PressedForm | null = null
  if (pressed !== null) {
    const during = { answered, untilMs }
    const pressedLast = await pressAgainOnceReady(page, covering, pressed, pressing, during)
    if (isErr(pressedLast)) return pressedLast
    last = pressedLast.value
  }
  const reached = await showing
  if (last !== null && reached === null && !stopped.aborted) {
    const taken = await checkTaken(page, last, next, pressing, timeoutMs)
    if (isErr(taken)) return taken
  }
  return ok(reached)
}
