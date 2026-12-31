/**
 * How a lab test account proves itself to Kovo's fake sign-in provider without its password ever reaching a vendor
 * page. The provider's sign-in page carries a sealed, short-lived `request`; the account's owner answers with
 * `HMAC-SHA256(password, request, email)`. Kovo's sign-in browser (which holds the persona's password) computes the
 * answer host-side, so a page of an attacker persona can open the sign-in page but never sign in as someone else.
 */
import { createHmac } from 'node:crypto'
import { LAB_OIDC_ISSUER } from '../../../domain/lab-vendor-routes.ts'
import type { LabIdpKind } from '../../../domain/persona.ts'

/** Vendor id `kovo lab boot` registers the provider's hosts under (`packages/cli/src/lab-idp.mjs`). */
export const LAB_IDP_VENDOR = 'mock-idp'
/** The label of Auth0's one host there (`AUTH0_LABEL` in `packages/cli/src/lab-idp-auth0.mjs`): every tenant has its own. */
export const LAB_IDP_AUTH0_LABEL = 'Auth0 sign-in'
/** Where each other provider's sign-in starts: the origin of its authorization endpoint. */
export const LAB_IDP_ORIGINS: Readonly<Record<Exclude<LabIdpKind, 'auth0'>, string>> =
  Object.freeze({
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
