/**
 * Host-only: a second mock-IdP sign-up of one persona that claims another account's address without proving it. Real
 * providers allow this, so an app that links a sign-in to a local account by `email` must check `email_verified`.
 *
 * The persona is bound to the new subject in place of its old one (still one subject per persona, and one persona per
 * subject), and its earlier ticket stops working. Whatever the ticket leads to is recorded in the provider's issuance
 * ledger as any other sign-in is: under this persona's `consent_ticket`, with `email_verified: false`.
 */
import { randomUUID } from 'node:crypto'
import type { MockOidcProvider } from './ext-mock-oidc.ts'

export function issueUnverifiedEmailConsent(
  idp: Pick<MockOidcProvider, 'upsertSubject' | 'releaseConsent' | 'issueConsentTicket'>,
  persona: string,
  email: string,
): { sub: string; email: string; consentTicket: string } {
  const sub = randomUUID()
  idp.upsertSubject(sub, { email, email_verified: false })
  idp.releaseConsent(persona, sub)
  return { sub, email, consentTicket: idp.issueConsentTicket(persona, sub) }
}
