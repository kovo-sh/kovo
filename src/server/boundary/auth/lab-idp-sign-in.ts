/**
 * Kovo's sign-in browser on the lab's fake sign-in provider (`runtime/lab/lab-idp.ts`): the app sent the persona to
 * "Google", "Microsoft", "Auth0" or its OpenID Connect provider, and the lab gate answers for that host. The persona's password
 * never goes there: the browser submits the persona's email and {@link labIdpProof}, computed here for that one page.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { LabVendorRoutes, MailSignIn, PersonaLoginConfig } from '../../../domain.ts'
import {
  LAB_IDP_AUTH0_LABEL,
  LAB_IDP_FIELDS,
  LAB_IDP_ORIGINS,
  LAB_IDP_SIGN_IN_PATH,
  LAB_IDP_VENDOR,
  labIdpProof,
} from '../../core/auth/lab-idp-challenge.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'

/** The provider's sign-in form, as a Playwright selector. */
export const LAB_IDP_FORM = `form:has(input[name="${LAB_IDP_FIELDS.proof}"]):has(input[name="${LAB_IDP_FIELDS.account}"])`

/** Whether the project's lab runs the fake sign-in provider. */
export function hasLabIdp(routes: LabVendorRoutes): boolean {
  return routes.kind === 'gate' && routes.hosts.some(h => h.vendor === LAB_IDP_VENDOR)
}

/** Whether `url` is on a host the lab routes to the fake sign-in provider. */
function onLabIdp(routes: LabVendorRoutes, url: URL): boolean {
  const match = matchLabVendorHost(routes, url)
  return (
    match.kind === 'vendor' &&
    match.routes.hosts.some(h => h.host === match.host && h.vendor === LAB_IDP_VENDOR)
  )
}

/** The sealed request of the provider's sign-in page, when `raw` is that page on one of its routed hosts; else null. */
export function labIdpRequest(routes: LabVendorRoutes, raw: string): string | null {
  const url = URL.parse(raw)
  if (url === null || url.pathname !== LAB_IDP_SIGN_IN_PATH) return null
  return onLabIdp(routes, url) ? url.searchParams.get('request') : null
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
  const startsAt = via === 'auth0' ? null : new URL(LAB_IDP_ORIGINS[via]).hostname
  const own = (h: { host: string; vendor: string; label: string }): boolean =>
    h.vendor === LAB_IDP_VENDOR &&
    (startsAt === null ? h.label === LAB_IDP_AUTH0_LABEL : h.host === startsAt)
  return {
    ...signIn,
    idpOrigins: [],
    vendorRoutes: routes.kind === 'gate' ? { ...routes, hosts: routes.hosts.filter(own) } : routes,
  }
}

/** The sign-in providers of a persona's lab, in words: the fake's own labels and the registered origins; empty for none. */
export function signInProviderNames(signIn: PersonaSignIn): string[] {
  const { vendorRoutes: routes, idpOrigins } = signIn
  const fakes = routes.kind === 'gate' ? routes.hosts.filter(h => h.vendor === LAB_IDP_VENDOR) : []
  return [...new Set([...fakes.map(h => h.label), ...idpOrigins])]
}

/** The origin of `raw` when it is a sign-in provider of the persona's lab (the fake one or a registered one); else null. */
export function signInProviderOrigin(signIn: PersonaSignIn, raw: string): string | null {
  const url = URL.parse(raw)
  if (url === null) return null
  return signIn.idpOrigins.includes(url.origin) || onLabIdp(signIn.vendorRoutes, url)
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
  if (labIdpRequest(routes, page.url()) !== null)
    throw new PersonaAuthError(
      'INVALID_CREDENTIALS',
      `The lab's fake sign-in provider has no account ${persona.email} with this password. Add the account under ` +
        '`signIn.accounts` in .kovo/lab.json, boot the lab again, and register the persona with the same password.',
    )
}
