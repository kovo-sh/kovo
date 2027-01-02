/**
 * Kovo's sign-in browser on the lab's fake sign-in provider (`runtime/lab/lab-idp.ts`): the app sent the persona to
 * "Google", "Microsoft", "Auth0" or its OpenID Connect provider, and the lab gate answers for that host. Another service of
 * Kovo's may show the same page on its own hosts ({@link LAB_IDP_VENDORS}). The persona's password never goes there: the browser
 * submits the persona's email and {@link labIdpProof}, computed here for that one page. The page and where its form leads are
 * looked at before each is typed; what the page does after that, the judge of its requests stops (`lab-idp-proof-custody.ts`).
 *
 * No page of a stand-in is one to type anything else of an account on ({@link assertTakesAccount}).
 */
import type { SignInBrowser } from './sign-in-browser.ts'
import type {
  LabVendorHost,
  LabVendorRoutes,
  MailSignIn,
  PersonaLoginConfig,
} from '../../../domain.ts'
import {
  LAB_IDP_AUTH0_LABEL,
  LAB_IDP_FIELDS,
  LAB_IDP_ORIGINS,
  LAB_IDP_SIGN_IN_PATH,
  LAB_IDP_VENDORS,
  labIdpProof,
  type LabIdpPage,
} from '../../core/auth/lab-idp-challenge.ts'
import type { SignInResponder } from './sign-in-seen.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { firstReached, type StepWait } from './sign-in-fields.ts'
import { onPage, typeOnPage } from './sign-in-on-page.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'

/** The provider's sign-in form, as a Playwright selector. */
export const LAB_IDP_FORM = `form:has(input[name="${LAB_IDP_FIELDS.proof}"]):has(input[name="${LAB_IDP_FIELDS.account}"])`
/** The whole page, once it is there and shows no such form. */
const WITHOUT_FORM = `:root:not(:has(input[name="${LAB_IDP_FIELDS.proof}"]))`

/** The service of Kovo's that `routed` belongs to; undefined for every other vendor. */
const labIdpOf = (routed: LabVendorHost) => LAB_IDP_VENDORS.find(v => v.vendor === routed.vendor)

const isLabIdp = (routed: LabVendorHost): boolean => labIdpOf(routed) !== undefined

/** Whether the project's lab runs a fake sign-in provider. */
export function hasLabIdp(routes: LabVendorRoutes): boolean {
  return routes.kind === 'gate' && routes.hosts.some(isLabIdp)
}

/** The fake sign-in provider the lab routes the host of `url` to; undefined for none. */
function labIdpAt(routes: LabVendorRoutes, url: URL) {
  const match = matchLabVendorHost(routes, url)
  if (match.kind !== 'vendor') return undefined
  const routed = match.routes.hosts.find(h => h.host === match.host)
  return routed === undefined ? undefined : labIdpOf(routed)
}

/** Whether `raw` is on a host that the lab leads to a sign-in service of Kovo's own. */
export function isLabIdpAddress(routes: LabVendorRoutes, raw: string): boolean {
  const url = URL.parse(raw)
  return url !== null && labIdpAt(routes, url) !== undefined
}

/** A sign-in page, and the part of the lab file whose accounts its service knows. */
type ShownPage = LabIdpPage & { readonly block: (typeof LAB_IDP_VENDORS)[number]['block'] }

/** The provider's sign-in page that `raw` is, on a host the lab routes to it; else null. */
function labIdpPage(routes: LabVendorRoutes, raw: string): ShownPage | null {
  const url = URL.parse(raw)
  if (url === null || url.pathname !== LAB_IDP_SIGN_IN_PATH) return null
  const idp = labIdpAt(routes, url)
  const request = url.searchParams.get('request')
  if (idp === undefined || request === null) return null
  return { block: idp.block, origin: url.origin, request }
}

/** The sealed request of the provider's sign-in page, when `raw` is that page on one of its routed hosts; else null. */
export const labIdpRequest = (routes: LabVendorRoutes, raw: string): string | null =>
  labIdpPage(routes, raw)?.request ?? null

/** What the page of the provider looks like: `form` to answer it, `none` once it refused an answer or its link is no longer good. */
export function labIdpShown(
  open: () => Pick<SignInBrowser['page'], 'url' | 'locator'>,
  routes: LabVendorRoutes,
  what: 'form' | 'none',
): StepWait {
  const look = async (): Promise<boolean> => {
    const page = open()
    if (labIdpPage(routes, page.url()) === null) return false
    if (what === 'form')
      return (await page.locator(LAB_IDP_FORM).filter({ visible: true }).count()) > 0
    return await page
      .locator(WITHOUT_FORM)
      .evaluateAll(roots =>
        roots.some(({ ownerDocument }) => ownerDocument.readyState !== 'loading'),
      )
  }
  // A page that is just going elsewhere cannot be read, and shows nothing.
  const shown = async () => (await look().catch(reportCustodyFailure('page_settle'))) ?? false
  return { selector: { shown }, state: 'visible' }
}

/**
 * The providers an account may be sent to: every one of its lab, or only the one it names (`signInVia`), so a control that
 * leads to another one does not count. None is left when the lab does not run the named one.
 */
export function signInThrough(
  signIn: PersonaSignIn,
  via: Exclude<PersonaLoginConfig['signInVia'], MailSignIn>,
): PersonaSignIn {
  if (via === undefined || via === 'sso') return signIn
  const { vendorRoutes: routes } = signIn
  // Every Auth0 tenant has a host of its own, so its label says which one it is.
  const startsAt = via === 'auth0' ? null : new URL(LAB_IDP_ORIGINS[via]).hostname
  const own = (h: LabVendorHost): boolean =>
    isLabIdp(h) && (startsAt === null ? h.label === LAB_IDP_AUTH0_LABEL : h.host === startsAt)
  return {
    ...signIn,
    idpOrigins: [],
    vendorRoutes: routes.kind === 'gate' ? { ...routes, hosts: routes.hosts.filter(own) } : routes,
  }
}

/** The sign-in providers of a persona's lab, in words: the fake's own labels and the registered origins; empty for none. */
export function signInProviderNames(signIn: PersonaSignIn): string[] {
  const { vendorRoutes: routes, idpOrigins } = signIn
  const fakes = routes.kind === 'gate' ? routes.hosts.filter(isLabIdp) : []
  return [...new Set([...fakes.map(h => h.label), ...idpOrigins])]
}

/** The origin of `raw` when it is a sign-in provider of the persona's lab (the fake one or a registered one); else null. */
export function signInProviderOrigin(signIn: PersonaSignIn, raw: string): string | null {
  const url = URL.parse(raw)
  if (url === null) return null
  return signIn.idpOrigins.includes(url.origin) || labIdpAt(signIn.vendorRoutes, url) !== undefined
    ? url.origin
    : null
}

/**
 * Fails unless Kovo may type the address, the password or a code of the account on the page at `raw`. The account's own app, a
 * registered provider and the lab's Firebase may be sent them (`responderOf`); a host that the lab leads to a stand-in never is,
 * whatever its page asks for.
 */
export function assertTakesAccount(
  routes: LabVendorRoutes,
  raw: string,
  responderOf: (origin: string) => SignInResponder | null,
): void {
  // The address of a `blob:` page names the origin that made it.
  const origin = URL.parse(raw)?.origin ?? 'null'
  if (responderOf(origin) !== null) return
  const url = URL.parse(origin)
  throw new PersonaAuthError(
    'AUTH_FAILED',
    url !== null && matchLabVendorHost(routes, url).kind === 'vendor'
      ? `The sign-in page is on ${url.host}, which the lab leads to a stand-in for an outside service. No stand-in is sent ` +
          'the password of an account, its address or its code, so Kovo typed none there.'
      : 'The sign-in stands on a page that is not of the app or of its sign-in provider, so Kovo typed no password there, and ' +
          'no address or code of the account either.',
  )
}

/** For `evaluateAll` on the form: where a press of its button sends it. */
const formTargets = (forms: Element[]): string[] =>
  forms.map(form => {
    const button = form.querySelector('button[type="submit"]')
    const target = button?.getAttribute('formaction') || form.getAttribute('action')
    return target ? new URL(target, document.baseURI).href : document.URL
  })

const isSamePage = (a: LabIdpPage | null, b: LabIdpPage): boolean =>
  a !== null && a.origin === b.origin && a.request === b.request

/**
 * Sign the persona in on the page the browser stands on, and wait until its form is gone. The judge of its requests knows
 * the proof before it is typed. Only the page that got the proof says that there is no such account: from any other one the sign-in went on.
 */
export async function answerLabIdp(
  { page, writes }: Pick<SignInBrowser, 'page' | 'writes'>,
  routes: LabVendorRoutes,
  persona: { readonly email: string; readonly password: string },
  timeoutMs: number,
): Promise<void> {
  const form = page.locator(LAB_IDP_FORM).first()
  const inForm = (control: string) => page.locator(`${LAB_IDP_FORM} ${control}`).first()
  const field = (name: string) => inForm(`input[name="${name}"]`)
  const asked = labIdpPage(routes, page.url())
  /** Fails unless the page at `raw` is still the one that asked. */
  const stillAsked = (raw: string): ShownPage => {
    if (asked !== null && isSamePage(labIdpPage(routes, raw), asked)) return asked
    throw new PersonaAuthError(
      'AUTH_FAILED',
      "The lab's sign-in page went away before Kovo had answered it, so no proof of the account was given.",
    )
  }
  /** Fails unless the browser still stands on the page and its form leads to the page's own service. */
  const assertUnchanged = async (): Promise<ShownPage> => {
    const asked = stillAsked(page.url())
    const [target = asked.origin] = await form.evaluateAll(formTargets)
    const to = URL.parse(target)?.origin
    if (to !== asked.origin)
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `The form of the sign-in page on ${asked.origin} leads to ${to ?? 'no web address'}. A proof of the account goes only ` +
          'to the service that shows the page, so none was given.',
      )
    return asked
  }
  const none = labIdpShown(() => page, routes, 'none')
  const first = await firstReached(
    page,
    [{ selector: LAB_IDP_FORM, state: 'visible' }, none],
    timeoutMs,
  )
  if (first === none)
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `The lab's sign-in page refused the answer: the page on ${asked?.origin} has no form any more, because an answer to it was ` +
        'wrong or its link is no longer good. Kovo typed nothing there.',
    )
  await assertUnchanged()
  await typeOnPage(page, field(LAB_IDP_FIELDS.account), persona.email, stillAsked, timeoutMs)
  const at = await assertUnchanged()
  const proof = labIdpProof(persona.password, at, persona.email)
  writes.proof.hold({ proof, origin: at.origin })
  await typeOnPage(page, field(LAB_IDP_FIELDS.proof), proof, stillAsked, timeoutMs)
  const press = inForm('button[type="submit"]')
  await onPage(
    page,
    press,
    stillAsked,
    (button, leftMs) => button.click({ timeout: leftMs(), noWaitAfter: true }),
    timeoutMs,
  )
  await form.waitFor({ state: 'hidden', timeout: timeoutMs })
  if (isSamePage(labIdpPage(routes, page.url()), at))
    throw new PersonaAuthError(
      'INVALID_CREDENTIALS',
      `The lab's fake sign-in provider has no account ${persona.email} with this password. Add the account under ` +
        `\`${at.block}.accounts\` in .kovo/lab.json, boot the lab again, and register the persona with the same ` +
        'password.',
    )
}
