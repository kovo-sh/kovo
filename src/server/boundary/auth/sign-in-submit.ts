/** The press that submits one step of the browser sign-in: which control takes it, and what lay over that control. */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import type { SignInStepHandle } from './form-login-write-guard.ts'
import { chooseSubmitControl, submitControlsOf } from './login-affordances.ts'
import { clearPath, coveredFormError, coverOf, type ClickCover } from './sign-in-cover.ts'
import type { SignInStep } from './sign-in-seen.ts'

/** What stayed over the control of the step under way after Kovo tried to close it, and how long that took. */
export interface SubmitCovering {
  cover: ClickCover | null
  spentMs: number
}

/**
 * The one actionable submit control to click; with none (or several) Enter in the field just filled.
 * `within`: the selector of the one form whose control counts; a control's own selector must not ask for a form in it.
 */
export async function prepareSubmit(
  p: AuthBrowserPage,
  filled: AuthBrowserLocator,
  submit: {
    readonly within: string
    readonly step: SignInStep
    readonly persona: string
    /** Kovo opened the form with a press: Escape would close it again. */
    readonly formPressedOpen: boolean
    readonly covering: SubmitCovering
    /** A text of the page as Kovo may show it. */
    readonly shown: (text: string) => string
  },
): Promise<(submitting: SignInStepHandle) => Promise<void>> {
  const { within, step, persona, formPressedOpen, covering, shown } = submit
  const startedMs = Date.now()
  const untilMs = startedMs + 5_000
  const controls = (await submitControlsOf(filled)).map(control =>
    within === ''
      ? control
      : within + control.slice(control.startsWith('form ') ? 'form '.length : 0),
  )
  let choice = await chooseSubmitControl(p, controls)
  const target = choice.kind === 'click' ? choice.control : filled
  const path = await clearPath(p, target, formPressedOpen ? 'keep_open' : filled)
  covering.cover =
    path.kind === 'covered' ? { ...path.cover, element: shown(path.cover.element) } : null
  covering.spentMs = Date.now() - startedMs
  // A window that hides the page behind it from assistive technology hid the form's button too.
  if (path.kind === 'opened') choice = await chooseSubmitControl(p, controls)
  return async submitting => {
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
      await control.hover?.({ timeout }).catch(async (error: unknown) => {
        const element = await coverOf(control)
        if (element === null) throw error
        throw coveredFormError({
          element: shown(element),
          escape: covering.cover?.escape ?? 'not_pressed',
        })
      })
      covering.cover = null
    }
    submitting.press()
    await (choice.kind === 'click'
      ? choice.control.click({ timeout: 5_000 })
      : filled.press('Enter', { timeout: 5_000 }))
  }
}
