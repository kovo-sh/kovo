/**
 * `ext_mock` `oidc` capture view for `seed-apply.ts`: registers each persona with a minted email as a mock-IdP subject,
 * mints its one-time consent ticket, and exposes the secret-free issuance ledger.
 *
 * Recipes log a persona in through the IdP with `login_hint=$ref(ext:<capture>)`, where the capture points at
 * `/subjects/<handle>/consentTicket`. The ticket is redeemable once and only for that persona's subject. Each `oidc`
 * step re-mints the tickets, so capture them from the latest step. `/issuances` exposes the consent provenance
 * (`consent_ticket` vs `legacy_hint` / `auto_consent`) of every code, token, and userinfo response issued so far.
 */
import type { IdpIssuanceLedger } from './ext-oidc-issuance-ledger.ts'
import type { LabExternalServicesHost } from './lab-external-host.ts'

export interface OidcSeedSubjectView {
  sub: string
  email: string
  consentTicket: string
}

export interface OidcSeedView {
  issuer: string
  subjects: Record<string, OidcSeedSubjectView>
  issuances: IdpIssuanceLedger
}

export function oidcSeedView(
  host: LabExternalServicesHost,
  personas: ReadonlyArray<{ readonly handle: string }>,
  mintedEmail: (handle: string) => string | undefined,
): OidcSeedView {
  const subjects: Record<string, OidcSeedSubjectView> = {}
  for (const { handle } of personas) {
    const email = mintedEmail(handle)
    if (email === undefined) continue
    host.oidc.upsertSubject(handle, { email, email_verified: true, preferred_username: handle })
    subjects[handle] = {
      sub: handle,
      email,
      consentTicket: host.oidc.issueConsentTicket(handle, handle),
    }
  }
  return { issuer: host.oidc.issuer, subjects, issuances: host.oidc.snapshotIssuanceLedger() }
}
