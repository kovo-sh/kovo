/**
 * Opening the link an app mailed (`signInVia: 'mail-link'`), once, and the page behind it. Many apps sign in only when somebody
 * presses the button there, because mail scanners open every link. Kovo presses it, once, when it is all that the page asks:
 * one form without a field, with one button, on the app's own address. What the button says decides nothing.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInStepHandle, SignInStepIntent } from './form-login-write-guard.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { pathOf } from './provider-control.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { pressControl } from './sign-in-cover.ts'
import { seeing } from './sign-in-fields.ts'
import { broughtSession, type Held } from './sign-in-holdings.ts'
import { linkTokens } from './sign-in-mail.ts'
import { navigationStatus } from './sign-in-observation.ts'

export interface MailedLink {
  readonly url: string
  /** What the account is called: its address is hidden wherever Kovo shows a message. */
  readonly account: string
  readonly timeoutMs: number
  /** Runs one step of the sign-in (`form-login-write-guard.ts`) and waits for what it brings. */
  readonly step: (
    intent: SignInStepIntent,
    act: (submitting: SignInStepHandle) => Promise<void>,
  ) => Promise<void>
  /** Resolves once the page has loaded. */
  readonly settled: () => Promise<void>
  /** What the browser holds now that the app may know it by. */
  readonly held: () => Promise<Held>
  readonly onAnswered: (status: number | null) => void
  /** A text of the page as Kovo may show it. */
  readonly shown: (text: string) => string
  /** What is left when Kovo cannot sign in (`signInByHand`). */
  readonly byHand: string
}

/** A control that the page shows. */
interface PageControl {
  /** Its place among the matches of {@link CONTROLS}. */
  readonly at: number
  readonly kind: 'field' | 'button'
  /** The number of its form; null for none. */
  readonly form: number | null
  readonly words: string
  /** The origin its form is sent to; null when only a script knows. */
  readonly leadsTo: string | null
  /** The address and the hidden values its form sends. */
  readonly sends: readonly string[]
}

const CONTROLS = 'button, input, select, textarea'

/** Runs in the page. A field that nobody can change asks for nothing. */
function describeControls(
  elements: Element[],
  shown: (element: Element) => boolean,
): PageControl[] {
  const buttons =
    'button, input:is([type="submit" i], [type="image" i], [type="button" i], [type="reset" i])'
  const forms = [...new Set(elements.map(element => (element as HTMLInputElement).form))]
  return elements.flatMap((element, at) => {
    const control = element as HTMLInputElement
    const { form, type, name, id } = control
    const isButton = control.matches(buttons)
    if (!shown(element) || (!isButton && (control.matches(':disabled') || control.readOnly)))
      return []
    const said = [control.getAttribute('aria-label'), control.innerText, control.value]
    const words = isButton
      ? said.find(text => text?.trim())?.replace(/\s+/g, ' ')
      : name || id || type
    const sent = type === 'submit' || type === 'image'
    const action = sent
      ? (control.getAttribute('formaction') ?? form?.getAttribute('action') ?? null)
      : null
    const to =
      action !== null && URL.canParse(action, element.baseURI)
        ? new URL(action, element.baseURI)
        : null
    const hidden = [...(form?.elements ?? [])] as HTMLInputElement[]
    return {
      ...{ at, kind: isButton ? 'button' : 'field' },
      form: form === null ? null : forms.indexOf(form),
      words: words?.trim() ?? `<${element.tagName.toLowerCase()}>`,
      // A form that a script sends may name one as its address.
      leadsTo: to === null || to.protocol === 'javascript:' ? null : to.origin,
      sends: [
        ...(to === null ? [] : [to.href]),
        ...hidden.filter(other => other.type === 'hidden').map(({ value }) => value),
      ],
    }
  })
}

const controlsOn = (page: AuthBrowserPage): Promise<PageControl[]> =>
  page.locator(CONTROLS).evaluateAll(seeing(describeControls))

/** The one button of a page that asks for nothing else, or null. A button without a form counts on a page without forms. */
function onlyButton(
  controls: readonly PageControl[],
  isApp: (origin: string) => boolean,
): PageControl | null {
  const inForms = controls.filter(({ form }) => form !== null)
  if (new Set(inForms.map(({ form }) => form)).size > 1) return null
  if (controls.some(({ kind }) => kind === 'field')) return null
  const [button, ...others] = inForms.length > 0 ? inForms : controls
  if (button === undefined || others.length > 0) return null
  return button.leadsTo === null || isApp(button.leadsTo) ? button : null
}

/** What the page shows, form by form. */
function inWords(controls: readonly PageControl[], shown: (text: string) => string): string {
  const named = (what: PageControl['kind'], among: readonly PageControl[]): string[] => {
    const names = among
      .filter(({ kind }) => kind === what)
      .map(({ words }) => JSON.stringify(shown(words)))
    return names.length === 0
      ? []
      : [`the ${what}${names.length > 1 ? 's' : ''} ${names.join(', ')}`]
  }
  const forms = [...new Set(controls.map(({ form }) => form))].map(form => {
    const own = controls.filter(control => control.form === form)
    const holds = [...named('field', own), ...named('button', own)].join(' and ')
    const to = [...new Set(own.flatMap(({ leadsTo }) => leadsTo ?? []))].join(', ')
    return form === null
      ? `${holds} outside a form`
      : `a form with ${holds}${to === '' ? '' : ` (sent to ${to})`}`
  })
  return forms.join('; ')
}

const withoutHash = (raw: string): string => raw.split('#')[0] ?? raw

/** Where the document came from that answered a navigation, after every redirect. */
function documentUrl(response: unknown): string | null {
  const { url } = (response ?? {}) as { url?: unknown }
  const from: unknown = typeof url === 'function' ? url.call(response) : null
  return typeof from === 'string' ? withoutHash(from) : null
}

/**
 * Open the link, and press the one button of its page when that did not sign in by itself. Throws when the page asks for
 * something else, or still asks after the press with nothing new in the browser. That it returns is no session yet: the end of
 * the sign-in decides that.
 */
export async function openMailedLink(
  { page, observer, isApp }: Pick<SignInBrowser, 'page' | 'observer' | 'isApp'>,
  link: MailedLink,
): Promise<void> {
  const { url, account, shown } = link
  const before = await link.held()
  const tokens = linkTokens(url)
  /** The document behind the link; null when the app sent the browser on without it, or answered an error. */
  let linkPage: string | null = null
  await link.step({ kind: 'mailed_link', url }, async ({ press }) => {
    press()
    const answered = await page.goto(url, {
      ...{ waitUntil: 'domcontentloaded', timeout: link.timeoutMs },
    })
    const status = navigationStatus(answered)
    link.onAnswered(status)
    const from = documentUrl(answered)
    const isOwn = from === withoutHash(url) || tokens.some(token => from?.includes(token))
    linkPage = isOwn && status !== null && status < 400 ? from : null
  })
  // The app sent the browser on: the link did its part.
  if (linkPage === null) return
  await link.settled()

  const signedIn = async (): Promise<boolean> => {
    const { exchanges } = await observer.settleCustody()
    const opened = exchanges.findIndex(
      (one: CapturedExchange) => withoutHash(one.url) === withoutHash(url),
    )
    return broughtSession(before, await link.held(), exchanges.slice(Math.max(0, opened)))
  }
  /** What the page of the link shows; nothing once the browser is on another page. */
  const onItsPage = async (): Promise<PageControl[]> => {
    if (linkPage === null || pathOf(page.url()) !== pathOf(linkPage)) return []
    return isApp(new URL(page.url()).origin) ? await controlsOn(page) : []
  }
  const asks = await onItsPage()
  if (asks.length === 0) return
  // A form that still holds the token is waiting for it, whatever cookies came with its page.
  const holdsToken = asks.some(({ sends }) =>
    sends.some(value => tokens.some(token => value.includes(token))),
  )
  if (!holdsToken && (await signedIn())) return

  const opened = `Kovo opened the link of the newest message the app sent to ${account}`
  const button = onlyButton(asks, isApp)
  if (button === null)
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${opened}, but that alone did not sign the account in: ${sanitizedOriginPath(page.url()) ?? 'its page'} shows ` +
        `${inWords(asks, shown)}. Kovo presses a button there only when the page shows one form without a field, with one ` +
        'button that leads to the app, so it pressed nothing. If the app mails another link that signs in, name a part of it ' +
        `as the \`hint\` of this account in \`signIn.mail\` of .kovo/lab.json. If not, ${link.byHand}`,
    )
  console.info(JSON.stringify({ type: 'auth.mailed_link.button', control: shown(button.words) }))
  const control = page.locator(`${CONTROLS} >> nth=${button.at}`)
  await link.step({ kind: 'mailed_link_button', tokens }, submitting =>
    pressControl(page, control, { could: 'submit', shown }, submitting),
  )
  await link.settled()
  if ((await onItsPage()).length > 0 && !(await signedIn()))
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${opened} and pressed the one button of its page, ${JSON.stringify(shown(button.words))}, but the app did not sign the ` +
        'account in: its log says why.',
    )
}
