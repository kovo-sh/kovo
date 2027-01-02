/**
 * Which form of a sign-in page is the account's. A page may show a form for an address and a password beside one that takes the
 * address alone, in either order: an account that signs in by mail (`signInVia: 'mail-link' | 'mail-code'`) gets the second,
 * one with a password the first, and that form's own button is pressed. Structure decides, never what a form or a button says.
 *
 * A page may also show the password field of a form that has nothing to do with the sign-in, such as one that makes an account.
 * {@link SignInForms} is the one place that tells whose a password field is. Of two that look alike, the one on top counts, and
 * then the one that Kovo can fill in completely: a form that makes an account often asks for something Kovo does not have. Where
 * that does not decide either, the names of the fields that the account was added with do, and a refusal names both forms.
 */
import type { AuthBrowserLocator, AuthBrowserPage } from './auth-browser-driver.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { describeFilledForm, LOGIN_AFFORDANCES } from './login-affordances.ts'
import { liesUnder } from './sign-in-cover.ts'
import { OTP_INPUT, seeing, type Sought } from './sign-in-fields.ts'
import type { FormChoice, SeenForm } from './sign-in-seen.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

export interface MailForm {
  readonly field: AuthBrowserLocator
  /** Selects the form that owns the field, for a control inside it; '' when the page shows no password beside it. */
  readonly within: string
  /** Every field for an address belongs to a form that asks for a password too: sending that one asks for no mail. */
  readonly asksPassword: boolean
}

/** The form of an account with a password, on the page that asks for its address. */
interface AddressForm {
  readonly identifier: AuthBrowserLocator
  /** The password field this form shows beside the address; null when the page asks for the address first. */
  readonly password: AuthBrowserLocator | null
  /** It shows a password field, whatever its name. */
  readonly asksPassword: boolean
  /** Selects the form, for a control inside it; '' when no other form of the page asks for an address or a password. */
  readonly within: string
}

/** The form to type the password into. */
interface PasswordForm {
  readonly password: AuthBrowserLocator
  /** The field for the address that goes with it, or null. */
  readonly identifier: AuthBrowserLocator | null
  /** As for {@link AddressForm}. */
  readonly within: string
  /** The other forms of the page that could be the sign-in as well; null when it shows none. */
  readonly choice: FormChoice | null
}

/** The form Kovo last typed the password into; null before that. */
export interface Typing {
  into: PasswordForm | null
}

interface FormField {
  /** Its place among the fields that were asked about. */
  readonly at: number
  readonly name: string
  readonly shown: boolean
  /** The number of the form that owns it; -1 for none. */
  readonly form: number
  /** The password field it stands with. */
  readonly password: 'shown' | 'hidden' | 'none'
  readonly empty: boolean
  /** Its form makes an account or sets a new password: it shows several password fields, or one for a new password (HTML autofill). */
  readonly setsPassword: boolean
  /** What its form is made of: this names the form again after the page has changed. */
  readonly key: string
  /** Its place among all the fields of the page. */
  readonly place: number
  /** The places of the fields of its form that a person would have to fill in: shown, empty and for a text or a choice. */
  readonly open: readonly number[]
  /** Those of `open` that the form cannot be sent without: when it marks any of its fields as required, only the marked ones. */
  readonly needed: readonly number[]
}

/** Runs in the page: whose form each field belongs to, whether that asks for a password, and what is still to be filled in there. */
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
    const { form, value, name } = field as HTMLInputElement
    const kinds = 'input, select, textarea'
    const controls = [
      ...(form === null ? around(field).querySelectorAll(kinds) : form.elements),
    ] as HTMLInputElement[]
    const inputs = controls.filter(element => element.tagName === 'INPUT')
    const passwords = inputs.filter(({ type }) => type === 'password')
    const seen = passwords.filter(shown)
    const forms = [...field.ownerDocument.querySelectorAll('form')]
    const all = [...(field.getRootNode() as Document | ShadowRoot).querySelectorAll(kinds)]
    // Only a field that takes a text or a date can be `:read-write`: no button, check box or radio button, and none that is off.
    const takes = 'input:read-write:not([type="password" i]), textarea:read-write, select'
    const open = controls.filter(
      one =>
        one.form === form && one.matches(`:is(${takes}):enabled`) && one.value === '' && shown(one),
    )
    const required = ':is(:required, [aria-required="true" i])'
    const marks = controls.some(one => one.form === form && one.matches(required))
    const needed = marks ? open.filter(one => one.matches(required)) : open
    const told = ['id', 'name', 'action'].map(name => form?.getAttribute(name)?.split('?')[0] ?? '')
    return {
      ...{ at, name, shown: shown(field), form: form === null ? -1 : forms.indexOf(form) },
      password: seen.length > 0 ? 'shown' : passwords.length > 0 ? 'hidden' : 'none',
      empty: value === '',
      setsPassword:
        seen.length > 1 || seen.some(one => one.matches('[autocomplete~="new-password" i]')),
      key: JSON.stringify([...told, ...inputs.map(({ type, name }) => [type, name])]),
      place: all.indexOf(field),
      open: open.map(one => all.indexOf(one)),
      needed: needed.map(one => all.indexOf(one)),
    }
  })
}

/** The shown fields, by the password field they stand with: those with the kind named first in `order` come first. */
const shownBy = (
  fields: readonly FormField[],
  order: readonly FormField['password'][],
): FormField[] =>
  order.flatMap(kind => fields.filter(({ shown, password }) => shown && password === kind))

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
  const [best] = shownBy(await fields.evaluateAll(seeing(describeFields)), [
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

/** The fields `selector` matches on the page as it is now. */
async function fieldsOn(page: AuthBrowserPage, selector: string): Promise<FormField[]> {
  const fields = page.locator(selector)
  return (await fields.count()) === 0 ? [] : await fields.evaluateAll(seeing(describeFields))
}

/** Whether the page shows a field for an address in a form without any password field. */
export const asksAddressAlone = async (
  page: AuthBrowserPage,
  identifier: string,
): Promise<boolean> =>
  (await fieldsOn(page, identifier)).some(({ shown, password }) => shown && password === 'none')

/** Fields without a form go together, but for those that stand with fields for a new password. */
const sameForm = (one: FormField, other: FormField): boolean =>
  one.form === other.form && one.setsPassword === other.setsPassword

/** Every field for an address and every password field that a page shows; `secrets`: the ones the account's may be. */
interface ShownFields {
  readonly addresses: readonly FormField[]
  readonly secrets: readonly FormField[]
  readonly passwords: readonly FormField[]
  readonly all: readonly FormField[]
  /** The fields for a one-time code, when the account has one. */
  readonly codes: readonly FormField[]
  /** The fields for a one-time code, whether or not the account has one. */
  readonly anyCodes: readonly FormField[]
}

/** The first of `others` in the form of `field`: of fields without a form, rather one that stands in the same box. */
const besideOf = (field: FormField, others: readonly FormField[]): FormField | undefined => {
  const beside = others.filter(other => sameForm(other, field))
  return beside.find(({ key }) => key === field.key) ?? beside[0]
}

/** Whether the form of `field` asks for something beside what Kovo fills in: one address, the password and a one-time code. */
const asksMore = (field: FormField, { addresses, secrets, codes }: ShownFields): boolean => {
  const filled = [besideOf(field, addresses), besideOf(field, secrets), ...codes]
  return field.open.some(place => !filled.some(one => one?.place === place))
}

/**
 * Whether Kovo cannot send the form of `field`, one with a password: it needs something else. A one-time code does not count, as
 * a sign-in may show that field to every account.
 */
const needsMore = (field: FormField, { addresses, secrets, anyCodes }: ShownFields): boolean => {
  const known = [besideOf(field, addresses), besideOf(field, secrets), ...anyCodes]
  return field.needed.some(place => !known.some(one => one?.place === place))
}

/** Selects the form of `field`, when the page shows one of `others` that does not belong to it. */
const withinOf = (field: FormField, others: readonly FormField[]): string =>
  others.some(other => other.form !== field.form) ? formSelector(field.form) : ''

/**
 * The forms of one password sign-in: which of them is the account's, and so whose password field says anything about it. On the
 * page where Kovo types the address, that is only one in the same form. The other forms that this page shows are known from then
 * on, and stay another's wherever the browser goes. On a later page a password field is the sign-in's when its form asks for one
 * password, and not for a new one.
 */
export class SignInForms {
  readonly #page: AuthBrowserPage
  readonly #identifier: string
  readonly #password: string
  readonly #code: string | null
  /** By their keys, the forms Kovo typed into, and the ones shown beside them. */
  readonly #typed = new Set<string>()
  readonly #beside = new Set<string>()
  /** One of those showed a password field. */
  #besidePassword = false
  /** The app marks its own sign-in form as one for a new password, so that this tells nothing about its forms. */
  #signsInWithNew = false
  /** What the page showed when Kovo chose a form with both fields: a window it closes after that may hold the other one. */
  #chosen: { readonly key: string; readonly choice: FormChoice | null } | null = null

  /** `identifier`, `password`, `code`: the selectors of the account's fields; no `code` for an account without a one-time code. */
  constructor(page: AuthBrowserPage, identifier: string, password: string, code: string | null) {
    this.#page = page
    this.#identifier = identifier
    this.#password = password
    this.#code = code
  }

  #isAnothers = ({ key }: FormField): boolean => this.#beside.has(key) && !this.#typed.has(key)

  /** Whether a field that the page shows still asks to sign in. */
  #asks = (field: FormField): boolean =>
    field.shown && !this.#isAnothers(field) && (!field.setsPassword || this.#signsInWithNew)

  async #shown(): Promise<ShownFields> {
    const [page, any] = [this.#page, LOGIN_AFFORDANCES.password]
    const seenBy = async (selector: string): Promise<FormField[]> =>
      (await fieldsOn(page, selector)).filter(({ shown }) => shown)
    const addresses = await seenBy(this.#identifier)
    const secrets = await seenBy(this.#password)
    const passwords = this.#password === any ? secrets : [...secrets, ...(await seenBy(any))]
    const codes = this.#code === null ? [] : await seenBy(this.#code)
    const anyCodes = this.#code === OTP_INPUT ? codes : await seenBy(OTP_INPUT)
    return { addresses, secrets, passwords, all: [...addresses, ...passwords], codes, anyCodes }
  }

  #typesInto(form: FormField, { all, passwords }: ShownFields) {
    this.#typed.add(form.key)
    this.#signsInWithNew ||= form.setsPassword
    for (const other of all) if (!sameForm(other, form)) this.#beside.add(other.key)
    this.#besidePassword ||= passwords.some(this.#isAnothers)
  }

  #at(selector: string, { at }: FormField): AuthBrowserLocator {
    const fields = this.#page.locator(selector)
    return at === 0 ? fields.first() : this.#page.locator(`${selector} >> nth=${at}`)
  }

  /** `fields`, matches of `selector`, with those last that nobody can reach. */
  async #reachableFirst(
    selector: string,
    fields: readonly FormField[],
  ): Promise<readonly FormField[]> {
    if (fields.length < 2) return fields
    const seen = await Promise.all(
      fields.map(async field => ({ field, under: await liesUnder(this.#at(selector, field)) })),
    )
    return [false, true].flatMap(last =>
      seen.filter(({ under }) => under === last).map(({ field }) => field),
    )
  }

  /**
   * The first of `fields`, matches of `selector`. When its form asks for something that Kovo does not have, it is the next one
   * whose form does not, but none that lies under something else while the first one does not.
   */
  async #firstComplete(
    selector: string,
    fields: readonly FormField[],
    seen: ShownFields,
  ): Promise<FormField | undefined> {
    const [first] = fields
    const complete = fields.filter(field => !asksMore(field, seen))
    if (first === undefined || complete.length === 0 || complete.includes(first)) return first
    if (await liesUnder(this.#at(selector, first))) return complete[0]
    for (const field of complete) if (!(await liesUnder(this.#at(selector, field)))) return field
    return first
  }

  /**
   * The forms of the page that could be the sign-in as well as `form`: with an address and a password, any other one that asks
   * for an address may be; where the password is asked for alone, any other one that asks for the account's password.
   */
  async #choiceOf(form: FormField, seen: ShownFields): Promise<FormChoice | null> {
    const { addresses, secrets, passwords } = seen
    const [fields, selector] = addresses.some(address => sameForm(address, form))
      ? [addresses, this.#identifier]
      : [secrets.filter(secret => !this.#isAnothers(secret)), this.#password]
    const others = fields.filter(
      (field, at) =>
        !field.setsPassword &&
        !sameForm(field, form) &&
        fields.findIndex(other => sameForm(other, field)) === at,
    )
    const own = fields.find(field => sameForm(field, form))
    if (own === undefined || others.length === 0) return null
    const describe = async (field: FormField): Promise<SeenForm> => {
      const filled = await this.#at(selector, field).evaluateAll(describeFilledForm)
      return {
        emailField: addresses.find(address => sameForm(address, field))?.name ?? null,
        passwordField: passwords.find(password => sameForm(password, field))?.name ?? null,
        button: filled.kind === 'shown' ? (filled.button?.words ?? null) : null,
      }
    }
    return { typedInto: await describe(own), others: await Promise.all(others.map(describe)) }
  }

  /**
   * The form to type the address into: one that shows the account's password field, or holds it out of sight, or shows none;
   * then one whose password field has another name, and last one for a new password. Of several that show both fields, the first
   * one that somebody could reach. A form that asks for more than Kovo has comes after one that does not; but one for an address
   * alone, which may be a mailing list's, comes first only when Kovo can send none with a password. Without a field for an
   * address, the password is the first one the page shows.
   */
  async addressForm(): Promise<AddressForm> {
    const seen = await this.#shown()
    const held = await fieldsOn(this.#page, this.#password)
    const forOne = seen.addresses.filter(({ setsPassword }) => !setsPassword)
    const own = forOne.filter(
      field => field.password !== 'shown' || held.some(secret => sameForm(secret, field)),
    )
    const both = await this.#reachableFirst(
      this.#identifier,
      own.filter(({ password }) => password === 'shown'),
    )
    const alone = shownBy(own, ['hidden', 'none'])
    const fields = both.some(field => !needsMore(field, seen)) ? both : [...both, ...alone]
    const form =
      (await this.#firstComplete(this.#identifier, fields, seen)) ?? forOne[0] ?? seen.addresses[0]
    const secret =
      form === undefined
        ? (seen.secrets.find(({ setsPassword }) => !setsPassword) ?? seen.secrets[0])
        : await this.#secretBeside(form, seen)
    if (form !== undefined) this.#typesInto(form, seen)
    if (form !== undefined && secret !== undefined)
      this.#chosen = { key: form.key, choice: await this.#choiceOf(form, seen) }
    return {
      identifier:
        form === undefined
          ? this.#page.locator(this.#identifier).first()
          : this.#at(this.#identifier, form),
      password: secret === undefined ? null : this.#at(this.#password, secret),
      asksPassword: seen.passwords.some(other => form === undefined || sameForm(other, form)),
      within: form === undefined ? '' : withinOf(form, seen.all),
    }
  }

  /** Fields without a form may stand in several boxes, one of them under a dialog: then the one within reach counts. */
  async #secretBeside(form: FormField, { secrets }: ShownFields): Promise<FormField | undefined> {
    const beside = secrets.filter(secret => sameForm(secret, form))
    return besideOf(form, await this.#reachableFirst(this.#password, beside))
  }

  /**
   * The form to type the password into, on the page as it is now; null when none asks for it. `again`: Kovo typed it before, so
   * only an empty field of a form for one password asks. One that asks for more than Kovo has comes after one that does not. At
   * first a form for a new password is the last resort: some apps mark the field of their sign-in that way.
   */
  async passwordForm(time: 'first' | 'again'): Promise<PasswordForm | null> {
    const seen = await this.#shown()
    const open = seen.secrets.filter(secret => !this.#isAnothers(secret))
    const forOne = await this.#reachableFirst(
      this.#password,
      open.filter(({ setsPassword }) => !setsPassword),
    )
    const fitting =
      time === 'again'
        ? forOne.filter(({ empty }) => empty)
        : [...forOne, ...open.filter(({ setsPassword }) => setsPassword)]
    const addresses = await this.#reachableFirst(this.#identifier, seen.addresses)
    const addressOf = (secret: FormField): FormField | undefined => besideOf(secret, addresses)
    const signsIn = fitting.filter(({ setsPassword }) => !setsPassword)
    const withAddress = signsIn.filter(secret => addressOf(secret) !== undefined)
    const form =
      fitting.find(({ key }) => this.#typed.has(key)) ??
      (await this.#firstComplete(this.#password, [...withAddress, ...signsIn], seen)) ??
      fitting[0]
    if (form === undefined) return null
    const address = addressOf(form) ?? addresses.find(({ key }) => this.#typed.has(key))
    const chosen = this.#chosen?.key === form.key ? this.#chosen : null
    const choice = chosen === null ? await this.#choiceOf(form, seen) : chosen.choice
    this.#typesInto(form, seen)
    return {
      password: this.#at(this.#password, form),
      identifier: address === undefined ? null : this.#at(this.#identifier, address),
      within: withinOf(form, seen.all),
      choice,
    }
  }

  /** The account's password field, for a step that waits until the page shows it (`first`), or no longer asks with it (`left`). */
  secret(until: 'first' | 'left'): Sought {
    if (!this.#besidePassword) return this.#password
    const counts =
      until === 'left' ? this.#asks : (one: FormField) => one.shown && !this.#isAnothers(one)
    const shown = async (): Promise<boolean> => {
      // A page that is just going elsewhere cannot be read, and shows nothing.
      const fields = await fieldsOn(this.#page, this.#password).catch(
        reportCustodyFailure('page_settle'),
      )
      return fields?.some(counts) ?? false
    }
    return { shown }
  }

  /**
   * Whether the page shows its sign-in form. A signed-in page may keep a hidden password input (a change-password dialog); a
   * sign-in form that hid its password input again still renders its identifier.
   */
  async rendered(): Promise<boolean> {
    const secrets = await fieldsOn(this.#page, this.#password)
    if (secrets.length === 0) return false
    return (
      secrets.some(this.#asks) || (await fieldsOn(this.#page, this.#identifier)).some(this.#asks)
    )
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
