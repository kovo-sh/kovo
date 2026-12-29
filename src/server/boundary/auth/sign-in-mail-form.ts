/**
 * The form of a sign-in page that asks the app for a mail (`signInVia: 'mail-link' | 'mail-code'`). A page may show a form for
 * an address and a password beside one that takes the address alone, in either order: the second is the one, and its own
 * button is pressed. Structure decides, never what a form or a button says.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export interface MailForm {
  readonly field: AuthBrowserLocator
  /** Selects the form that owns the field, for a control inside it; '' when the page shows no password beside it. */
  readonly within: string
  /** Every field for an address belongs to a form that asks for a password too: sending that one asks for no mail. */
  readonly asksPassword: boolean
}

/** Runs in the page: the first shown field whose form has the least to do with a password, and the number of that form. */
function leastPassword(
  fields: Element[],
): { readonly at: number; readonly form: number; readonly asksPassword: boolean } | null {
  const shown = (element: Element): boolean => element.checkVisibility({ visibilityProperty: true })
  /** What a field without a form stands with: as far up as the first control that could send it. */
  const around = (field: Element): Element => {
    let holder = field.parentElement ?? field
    while (
      holder.parentElement !== null &&
      holder.querySelector('button, input[type="submit"]') === null
    )
      holder = holder.parentElement
    return holder
  }
  let best: { at: number; form: number; asks: number } | null = null
  for (const [at, field] of fields.entries()) {
    if (!shown(field)) continue
    const { form } = field as HTMLInputElement
    const passwords =
      form === null
        ? [...around(field).querySelectorAll('input[type="password"]')]
        : [...form.elements].filter(element => (element as HTMLInputElement).type === 'password')
    const asks = passwords.some(shown) ? 2 : passwords.length > 0 ? 1 : 0
    if (best !== null && best.asks <= asks) continue
    const forms = [...field.ownerDocument.querySelectorAll('form')]
    best = { at, form: form === null ? -1 : forms.indexOf(form), asks }
  }
  return best === null ? null : { at: best.at, form: best.form, asksPassword: best.asks === 2 }
}

/** The field to type the address into, on a page that shows one by `identifier`. */
export async function mailFormOn(
  page: AuthBrowserPage,
  identifier: string,
  password: string,
): Promise<MailForm> {
  const fields = page.locator(identifier)
  const only: MailForm = { field: fields.first(), within: '', asksPassword: false }
  if ((await page.locator(password).count()) === 0) return only
  const best = await fields.evaluateAll(leastPassword)
  if (best === null) return only
  return {
    field: page.locator(`${identifier} >> nth=${best.at}`),
    within: best.form === -1 ? '' : `form >> nth=${best.form} >> `,
    asksPassword: best.asksPassword,
  }
}

/** Why no mail could come: the app was never asked for one, so its mail log has nothing to say. */
export class MailNotRequestedError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'MailNotRequestedError')
  }

  constructor(message: string) {
    super('AUTH_FAILED', message)
  }
}

/**
 * What to say when no mail came for `account` (its name): null when the page did send its address in a form that asks for a
 * mail, so that the app has the answer.
 */
export function mailNotRequested(asked: {
  readonly account: string
  readonly loginUrl: string
  readonly form: MailForm
  /** The page went elsewhere or sent the address after the press. */
  readonly sent: boolean
}): MailNotRequestedError | null {
  const { account, loginUrl, form, sent } = asked
  if (form.asksPassword)
    return new MailNotRequestedError(
      `Every form with an address field on ${loginUrl} asks for a password too, so Kovo found none that only asks for a mail, ` +
        `and no message to ${account} came. The app may show that form on a page of its own, or after a press.`,
    )
  return sent
    ? null
    : new MailNotRequestedError(
        `Kovo filled in the form for a mail on ${loginUrl} and submitted it, but saw the page send nothing with the address of ` +
          `${account}, so the app was not asked for a message. The form may want something that Kovo does not fill in, or its ` +
          'script may have failed.',
      )
}
