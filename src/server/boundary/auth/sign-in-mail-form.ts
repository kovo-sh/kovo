/**
 * Which form of a sign-in page is the account's. A page may show a form for an address and a password beside one that takes the
 * address alone, in either order: an account that signs in by mail (`signInVia: 'mail-link' | 'mail-code'`) gets the second,
 * one with a password the first, and that form's own button is pressed. Structure decides, never what a form or a button says.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { seeing } from './sign-in-fields.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export interface MailForm {
  readonly field: AuthBrowserLocator
  /** Selects the form that owns the field, for a control inside it; '' when the page shows no password beside it. */
  readonly within: string
  /** Every field for an address belongs to a form that asks for a password too: sending that one asks for no mail. */
  readonly asksPassword: boolean
}

interface PasswordForm {
  readonly identifier: AuthBrowserLocator
  readonly password: AuthBrowserLocator
  /** Selects the form of the field, for a control inside it; '' when no other form of the page asks for an address. */
  readonly identifierWithin: string
  readonly passwordWithin: string
}

interface FormField {
  /** Its place among the fields that were asked about. */
  readonly at: number
  readonly shown: boolean
  /** The number of the form that owns it; -1 for none. */
  readonly form: number
  /** The password field it stands with. */
  readonly password: 'shown' | 'hidden' | 'none'
}

/** Runs in the page: whose form each field belongs to, and whether that asks for a password. */
function describeFields(fields: Element[], shown: (element: Element) => boolean): FormField[] {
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
  return fields.map((field, at) => {
    const { form } = field as HTMLInputElement
    const passwords =
      form === null
        ? [...around(field).querySelectorAll('input[type="password"]')]
        : [...form.elements].filter(element => (element as HTMLInputElement).type === 'password')
    const forms = [...field.ownerDocument.querySelectorAll('form')]
    return {
      ...{ at, shown: shown(field), form: form === null ? -1 : forms.indexOf(form) },
      password: passwords.some(shown) ? 'shown' : passwords.length > 0 ? 'hidden' : 'none',
    }
  })
}

/** The first shown field that stands with the password field named first in `order`. */
const firstBy = (
  fields: readonly FormField[],
  order: readonly FormField['password'][],
): FormField | undefined =>
  order
    .map(password => fields.find(field => field.shown && field.password === password))
    .find(field => field !== undefined)

const formSelector = (form: number): string => (form === -1 ? '' : `form >> nth=${form} >> `)

/** The field to type the address into, on a page that shows one by `identifier`. */
export async function mailFormOn(
  page: AuthBrowserPage,
  identifier: string,
  password: string,
): Promise<MailForm> {
  const fields = page.locator(identifier)
  const only: MailForm = { field: fields.first(), within: '', asksPassword: false }
  if ((await page.locator(password).count()) === 0) return only
  const best = firstBy(await fields.evaluateAll(seeing(describeFields)), [
    'none',
    'hidden',
    'shown',
  ])
  if (best === undefined) return only
  return {
    field: page.locator(`${identifier} >> nth=${best.at}`),
    within: formSelector(best.form),
    asksPassword: best.password === 'shown',
  }
}

/**
 * The fields of an account with a password. The address goes beside the password, or into the form that holds one it does not
 * show yet; a page whose forms hold none tells nothing apart, so its first field is the one. On a page that shows no field for
 * an address, the password is the first one it shows.
 */
export async function passwordFormOn(
  page: AuthBrowserPage,
  identifier: string,
  password: string,
): Promise<PasswordForm> {
  const fields = page.locator(identifier)
  const secrets = page.locator(password)
  const first = { identifier: fields.first(), password: secrets.first() }
  const [only, one] = [await fields.count(), await secrets.count()].map(count => count <= 1)
  if (only && one && (await page.locator('form').count()) <= 1)
    return { ...first, identifierWithin: '', passwordWithin: '' }
  const asked = await fields.evaluateAll(seeing(describeFields))
  const held = await secrets.evaluateAll(seeing(describeFields))
  const field = firstBy(asked, ['shown', 'hidden', 'none'])
  const beside =
    field?.password === 'shown'
      ? held.find(secret => secret.shown && secret.form === field.form)
      : field === undefined
        ? held.find(secret => secret.shown)
        : undefined
  const secret = beside ?? held[0]
  const withinOf = (of: FormField | undefined): string =>
    of !== undefined && asked.some(other => other.shown && other.form !== of.form)
      ? formSelector(of.form)
      : ''
  return {
    identifier:
      field === undefined ? first.identifier : page.locator(`${identifier} >> nth=${field.at}`),
    password:
      beside === undefined ? first.password : page.locator(`${password} >> nth=${beside.at}`),
    ...{ identifierWithin: withinOf(field), passwordWithin: withinOf(secret) },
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
