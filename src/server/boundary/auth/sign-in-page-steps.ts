/**
 * What a sign-in does on the pages it meets (`layer: boundary`): how Kovo types into a field of the account, and that it looks
 * again from the start which page is open when the app has sent the browser on.
 */
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import type { SignInStepHandle } from './sign-in-step.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { NamedStop } from './sign-in-cause.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { actOn, fillField, pressControl, type Covered } from './sign-in-cover.ts'
import { isRenderedInput, isShown, type LoginFieldSelector } from './sign-in-fields.ts'
import type { SignInForms } from './sign-in-mail-form.ts'
import { onPage, type PageJudge } from './sign-in-on-page.ts'
import type { SignInProof } from './sign-in-proof.ts'
import type { PreparedSubmit } from './sign-in-submit.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

interface AccountTyping {
  readonly page: () => AuthBrowserPage
  /** Throws once the sign-in was stopped. */
  readonly assertLive: () => void
  readonly takes: PageJudge
  /** Called right before `value` is typed on a page that may have it, once for each value. */
  readonly onTyping: (value: string, how: 'at_once' | 'key_by_key') => void
  /** Kovo opened the form with a press: Escape would close it again. */
  readonly formPressedOpen: () => boolean
  /** A text of the page as Kovo may show it. */
  readonly shown: (text: string) => string
}

/** Types what belongs to the account into a field of the page that is open by then, if that page may have it. */
export function accountTyping(typing: AccountTyping) {
  const { assertLive, takes, onTyping, shown } = typing
  const typeInto = async (
    field: AuthBrowserLocator,
    act: (page: AuthBrowserPage) => Promise<void>,
  ): Promise<Result<void, Covered>> => {
    assertLive()
    const page = typing.page()
    const form = typing.formPressedOpen() ? 'keep_open' : field
    return await actOn(page, field, { could: 'fill in', form, shown, takes }, () => act(page))
  }
  const noting = (value: string, how: 'at_once' | 'key_by_key'): PageJudge => {
    let isNoted = false
    return url => {
      takes(url)
      if (!isNoted) onTyping(value, how)
      isNoted = true
    }
  }
  return {
    fill: (field: AuthBrowserLocator, value: string): Promise<Result<void, Covered>> => {
      const takesNow = noting(value, 'at_once')
      return typeInto(field, page => fillField(page, field, value, takesNow))
    },
    /** Key by key, as a person types it: a code split over one-character boxes moves the focus on after each digit. */
    typeCode: (field: AuthBrowserLocator, code: string): Promise<Result<void, Covered>> => {
      const takesNow = noting(code, 'key_by_key')
      return typeInto(field, async page => {
        await fillField(page, field, '', takes)
        await onPage(page, field, takesNow, (input, leftMs) =>
          input.type(code, { timeout: leftMs() }),
        )
      })
    },
  }
}

/**
 * Signs in on the page that is open, and again from the start on the next one when the browser went on before the sign-in there
 * was done. `at`: which page is open, or null for one of the app or of a registered provider. `mayGoOn`: whether a page that came
 * by itself may be signed in on now. Returns how the last page stopped the sign-in; what stopped it on one that went on is over.
 */
export async function signInPageByPage(steps: {
  readonly at: () => string | null
  readonly signInHere: () => Promise<Result<void, NamedStop>>
  readonly isDone: () => boolean
  readonly mayGoOn: () => Promise<boolean>
}): Promise<Result<void, NamedStop>> {
  for (;;) {
    const from = steps.at()
    const wentOn = async (): Promise<boolean> => (await steps.mayGoOn()) && steps.at() !== from
    let ended: Result<void, NamedStop>
    try {
      ended = await steps.signInHere()
      if (!isErr(ended) && (steps.isDone() || !(await wentOn()))) return ended
    } catch (error) {
      if (!(await wentOn())) throw error
      continue
    }
    if (isErr(ended) && !(await wentOn())) return ended
  }
}

/** A declared field that the page does not render fails closed: never a fallback guess or an empty credential. */
export async function assertDeclaredField(
  page: AuthBrowserPage,
  field: LoginFieldSelector,
  label: 'emailField' | 'passwordField',
): Promise<void> {
  if (field.kind !== 'declared') return
  if (await isShown(page, field.selector)) return
  throw new PersonaAuthError(
    'AUTH_FAILED',
    `Declared login ${label} "${field.name}" was not found on ${page.url()}; refusing to submit credentials.`,
  )
}

/** Presses the control that hands over to the sign-in provider, unless the page went on to the lab's by itself meanwhile. */
export async function pressHandOff(
  page: AuthBrowserPage,
  control: AuthBrowserLocator,
  { shown, ledOn }: { shown: (text: string) => string; ledOn: () => boolean },
  submitting: SignInStepHandle,
): Promise<Result<void, Covered>> {
  const takes: PageJudge = () => {
    if (ledOn()) throw new Error('The page led on to the sign-in page by itself.')
  }
  try {
    const pressed = await pressControl(page, control, { could: 'open', shown, takes }, submitting)
    return ledOn() ? ok(undefined) : pressed
  } catch (error) {
    if (!ledOn()) throw error
    return ok(undefined)
  }
}

/** Types a one-time code and sends it. A code field may submit itself on its last digit, so typing is part of this submit. */
export async function typeAndSendCode(
  { activity }: Pick<SignInBrowser, 'activity'>,
  codeInput: AuthBrowserLocator,
  submitting: SignInStepHandle,
  code: {
    readonly type: () => Promise<Result<void, Covered>>
    readonly prepare: () => Promise<Result<PreparedSubmit, Covered>>
    readonly timeoutMs: number
  },
): Promise<Result<void, Covered>> {
  const typed = await code.type()
  if (isErr(typed)) return typed
  // It may read, or wait a moment, before it posts the code: press nothing until it is silent.
  const left = new AbortController()
  const gone = codeInput.waitFor({ state: 'hidden', timeout: code.timeoutMs })
  gone.then(
    () => left.abort(),
    // It stayed: the page falling silent, or the step's end, says when to go on.
    reportCustodyFailure('page_settle'),
  )
  await activity.quiet(AbortSignal.any([submitting.over, left.signal]), code.timeoutMs)
  if (activity.submitted() || !(await isRenderedInput(codeInput))) return ok(undefined)
  const prepared = await code.prepare()
  if (isErr(prepared)) return prepared
  const submit = prepared.value
  // Asked again right before the press: a click now would send the code twice, or hit a button of the next page.
  if (submit.kind === 'went_on' || activity.submitted()) return ok(undefined)
  return await submit.press(submitting)
}

/** What a sign-in says of a page without the form that its account needs. */
export const noFormOn = (loginUrl: string, signsInBy: 'password' | 'mail'): string =>
  signsInBy === 'password'
    ? `Could not locate an email/username or password input on ${loginUrl}.`
    : `Could not locate an email input on ${loginUrl} to ask for the account's mail.`

/** A page without passwords is its sign-in page again when it is the same address and still asks for the email. */
async function asksAddressAgain(
  page: AuthBrowserPage,
  { origin, pathname }: URL,
  { selector }: LoginFieldSelector,
): Promise<boolean> {
  const at = new URL(page.url())
  return at.origin === origin && at.pathname === pathname && (await isShown(page, selector))
}

/**
 * Structural completion check (vendor-agnostic): a browser that still shows the sign-in form on the login origin, or on an
 * origin where Kovo typed the account's data (a provider's page), did not complete the login: the credentials were rejected, or
 * an interactive challenge (CAPTCHA, anti-bot) blocked it. A password form on any other origin says nothing of the sign-in.
 */
export async function asksToSignInAgain(
  page: AuthBrowserPage,
  proof: SignInProof,
  at: {
    readonly loginUrl: URL
    readonly typedAt: ReadonlySet<string>
    readonly emailField: LoginFieldSelector
    readonly forms: Pick<SignInForms, 'rendered'>
  },
): Promise<boolean> {
  const { loginUrl, typedAt, emailField, forms } = at
  if (proof.kind === 'mailed' && (await asksAddressAgain(page, loginUrl, emailField))) return true
  const { origin } = new URL(page.url())
  return (origin === loginUrl.origin || typedAt.has(origin)) && (await forms.rendered())
}
