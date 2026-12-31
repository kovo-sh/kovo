/**
 * How a lab test account proves itself to Kovo's fake sign-in provider without its password ever reaching a vendor
 * page. The provider's sign-in page carries a sealed `request`, good for one sign-in; the account's owner answers with
 * `HMAC-SHA256(password, origin, request, email)`, where `origin` is that of the page, so an answer is worth nothing at
 * another service. Kovo's sign-in browser (which holds the persona's password) computes the answer host-side, so a page
 * of an attacker persona can open the sign-in page but never sign in as someone else.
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

/** One sign-in page: the origin that shows it, and the sealed request in its address. */
export interface LabIdpPage {
  readonly origin: string
  readonly request: string
}

/** The answer to one sign-in page. */
export function labIdpProof(
  password: string,
  { origin, request }: LabIdpPage,
  email: string,
): string {
  const asked = `${origin}\n${request}\n${email}`
  return createHmac('sha256', password).update(asked).digest('base64url')
}
