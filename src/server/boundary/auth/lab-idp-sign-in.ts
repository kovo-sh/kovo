/**
 * Kovo's sign-in browser on the lab's fake sign-in provider (`runtime/lab/lab-idp.ts`): the app sent the persona to
 * "Google", "Microsoft" or its OpenID Connect provider, and the lab gate answers for that host. Another service of Kovo's
 * may show the same page on its own hosts ({@link LAB_IDP_VENDORS}). The persona's password never goes there: the browser
 * submits the persona's email and {@link labIdpProof}, computed here for that one page.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type {
  LabVendorHost,
  LabVendorRoutes,
  MailSignIn,
  PersonaLoginConfig,
} from '../../../domain.ts'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_ORIGINS,
  LAB_IDP_SIGN_IN_PATH,
  LAB_IDP_VENDORS,
  labIdpProof,
} from '../../core/auth/lab-idp-challenge.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'

/** The provider's sign-in form, as a Playwright selector. */
export const LAB_IDP_FORM = `form:has(input[name="${LAB_IDP_FIELDS.proof}"]):has(input[name="${LAB_IDP_FIELDS.account}"])`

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

/** The provider whose sign-in page `raw` is, on a host the lab routes to it, and the page's sealed request; else null. */
function labIdpPage(routes: LabVendorRoutes, raw: string) {
  const url = URL.parse(raw)
  if (url === null || url.pathname !== LAB_IDP_SIGN_IN_PATH) return null
  const idp = labIdpAt(routes, url)
  const request = url.searchParams.get('request')
  return idp === undefined || request === null ? null : { block: idp.block, request }
}

/** The sealed request of the provider's sign-in page, when `raw` is that page on one of its routed hosts; else null. */
export const labIdpRequest = (routes: LabVendorRoutes, raw: string): string | null =>
  labIdpPage(routes, raw)?.request ?? null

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
  const { hostname } = new URL(LAB_IDP_ORIGINS[via])
  const own = (h: LabVendorHost): boolean => h.host === hostname && isLabIdp(h)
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

/** Sign the persona in on the page `request` came from, and wait until the provider sent the browser back to the app. */
export async function answerLabIdp(
  page: AuthBrowserPage,
  routes: LabVendorRoutes,
  request: string,
  persona: { readonly email: string; readonly password: string },
  timeoutMs: number,
): Promise<void> {
  const form = page.locator(LAB_IDP_FORM).first()
  const field = (name: string) => page.locator(`${LAB_IDP_FORM} input[name="${name}"]`).first()
  await field(LAB_IDP_FIELDS.account).fill(persona.email, { timeout: timeoutMs })
  await field(LAB_IDP_FIELDS.proof).fill(labIdpProof(persona.password, request, persona.email), {
    timeout: timeoutMs,
  })
  await page.locator(`${LAB_IDP_FORM} button[type="submit"]`).first().click({ timeout: timeoutMs })
  await form.waitFor({ state: 'hidden', timeout: timeoutMs })
  const refused = labIdpPage(routes, page.url())
  if (refused !== null)
    throw new PersonaAuthError(
      'INVALID_CREDENTIALS',
      `The lab's fake sign-in provider has no account ${persona.email} with this password. Add the account under ` +
        `\`${refused.block}.accounts\` in .kovo/lab.json, boot the lab again, and register the persona with the same ` +
        'password.',
    )
}
