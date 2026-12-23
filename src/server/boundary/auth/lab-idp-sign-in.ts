/**
 * Kovo's sign-in browser on the lab's fake sign-in provider (`runtime/lab/lab-idp.ts`): the app sent the persona to
 * "Google", "Microsoft" or its OpenID Connect provider, and the lab gate answers for that host. The persona's password
 * never goes there: the browser submits the persona's email and {@link labIdpProof}, computed here for that one page.
 */
import type { LabVendorRoutes } from '../../../domain.ts'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  LAB_IDP_VENDOR,
  labIdpProof,
} from '../../core/auth/lab-idp-challenge.ts'
import { matchLabVendorHost } from '../egress/lab-vendor-route.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { PlaywrightFormPage } from './persona-auth-types.ts'

/** The provider's sign-in form, as a Playwright selector. */
export const LAB_IDP_FORM = `form:has(input[name="${LAB_IDP_FIELDS.proof}"]):has(input[name="${LAB_IDP_FIELDS.account}"])`

/** Whether the project's lab runs the fake sign-in provider. */
export function hasLabIdp(routes: LabVendorRoutes): boolean {
  return routes.kind === 'gate' && routes.hosts.some(h => h.vendor === LAB_IDP_VENDOR)
}

/** The sealed request of the provider's sign-in page, when `raw` is that page on one of its routed hosts; else null. */
export function labIdpRequest(routes: LabVendorRoutes, raw: string): string | null {
  const url = URL.parse(raw)
  if (url === null || url.pathname !== LAB_IDP_SIGN_IN_PATH) return null
  const match = matchLabVendorHost(routes, url)
  if (match.kind !== 'vendor') return null
  const provider = match.routes.hosts.some(
    h => h.host === match.host && h.vendor === LAB_IDP_VENDOR,
  )
  return provider ? url.searchParams.get('request') : null
}

/** Sign the persona in on the page `request` came from, and wait until the provider sent the browser back to the app. */
export async function answerLabIdp(
  page: PlaywrightFormPage,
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
