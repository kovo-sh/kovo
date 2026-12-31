/**
 * How a lab test account proves itself to Kovo's fake sign-in provider without its password ever reaching a vendor
 * page. The provider's sign-in page carries a sealed, short-lived `request`; the account's owner answers with
 * `HMAC-SHA256(password, request, email)`. Kovo's sign-in browser (which holds the persona's password) computes the
 * answer host-side, so a page of an attacker persona can open the sign-in page but never sign in as someone else.
 */
import { createHmac } from 'node:crypto'
import { LAB_OIDC_ISSUER } from '../../../domain/lab-vendor-routes.ts'
import type { LabIdpKind } from '../../../domain/persona.ts'

/**
 * Kovo's own services that show this sign-in page; the page of any other vendor gets no proof. `vendor`: the id that
 * `kovo lab boot` registers the service's hosts under (`packages/cli/src/lab-idp.mjs`); `block`: the part of
 * `.kovo/lab.json` whose `accounts` it knows.
 */
export const LAB_IDP_VENDORS = Object.freeze([
  { vendor: 'mock-idp', block: 'signIn' },
  { vendor: 'workos', block: 'workos' },
] as const)
/** Where each provider's sign-in starts: the origin of its authorization endpoint. */
export const LAB_IDP_ORIGINS: Readonly<Record<LabIdpKind, string>> = Object.freeze({
  google: 'https://accounts.google.com',
  microsoft: 'https://login.microsoftonline.com',
  oidc: LAB_OIDC_ISSUER,
})
/** The provider's own sign-in page, on whichever faked host the app sent the browser to. */
export const LAB_IDP_SIGN_IN_PATH = '/kovo/sign-in'
/** Form field names of that page. */
export const LAB_IDP_FIELDS = Object.freeze({ account: 'account', proof: 'proof' })

/** The answer to one sign-in page. */
export function labIdpProof(password: string, request: string, email: string): string {
  return createHmac('sha256', password).update(`${request}\n${email}`).digest('base64url')
}
