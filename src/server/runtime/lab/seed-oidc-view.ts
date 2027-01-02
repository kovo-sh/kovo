/**
 * `ext_mock` `oidc` capture view for `seed-apply.ts`: registers each persona with a minted email as a mock-IdP subject,
 * mints its one-time consent ticket, and exposes the secret-free issuance ledger. A persona's `idpRoles` and `idpGroups`
 * go into its ID token and userinfo under the recipe's `idpClaimNames`.
 *
 * Recipes log a persona in through the IdP with `login_hint=$ref(ext:<capture>)`, where the capture points at
 * `/subjects/<handle>/consentTicket`. The ticket is redeemable once and only for that persona's subject. Each `oidc`
 * step re-mints the tickets, so capture them from the latest step. `/issuances` exposes the consent provenance
 * (`consent_ticket` vs `legacy_hint` / `auto_consent`) of every code, token, and userinfo response issued so far,
 * read through the host-signed {@link idpIssuanceLedgerPlane} (a snapshot whose host `seq` stamps do not verify is
 * `SEED_RECIPE_DRIFT`, never a silently partial view).
 *
 * A capture of `/unverifiedEmail/<as>/<emailOf>/consentTicket` signs `as` up at the IdP a second time, with `emailOf`'s
 * address unproven ({@link withUnverifiedEmails}).
 */
import { DEFAULT_LAB_CLAIM_NAMES, roleGroupClaims } from '../../../domain/lab-idp-claims.ts'
import type { LabClaimNames } from '../../../domain/lab-idp-claims.ts'
import type { SeedRecipePersona } from '../../../domain/seed-recipe.ts'
import { idpIssuanceLedgerPlane, type IdpIssuanceLedger } from './ext-oidc-issuance-ledger.ts'
import { issueUnverifiedEmailConsent } from './ext-oidc-unverified-email.ts'
import type { LabExternalServicesHost } from './lab-external-host.ts'
import { jsonPointerTokens } from './seed-apply-drift.ts'

export interface OidcSeedSubjectView {
  sub: string
  email: string
  consentTicket: string
}

export interface OidcSeedView {
  issuer: string
  subjects: Record<string, OidcSeedSubjectView>
  /** `as` -> `emailOf` -> the sign-up of `as` with that unproven address; only what the step captures. */
  unverifiedEmail: Record<string, Record<string, OidcSeedSubjectView>>
  issuances: IdpIssuanceLedger
}

export function oidcSeedView(
  host: LabExternalServicesHost,
  recipe: {
    readonly personas: ReadonlyArray<Pick<SeedRecipePersona, 'handle' | 'idpRoles' | 'idpGroups'>>
    readonly idpClaimNames?: LabClaimNames | undefined
  },
  mintedEmail: (handle: string) => string | undefined,
): OidcSeedView {
  const subjects = new Map<string, OidcSeedSubjectView>()
  const names = recipe.idpClaimNames ?? DEFAULT_LAB_CLAIM_NAMES
  for (const { handle, idpRoles = [], idpGroups = [] } of recipe.personas) {
    const email = mintedEmail(handle)
    if (email === undefined) continue
    host.oidc.upsertSubject(handle, {
      ...roleGroupClaims({ roles: idpRoles, groups: idpGroups }, names),
      email,
      email_verified: true,
      preferred_username: handle,
    })
    // An earlier `unverifiedEmail` step may have left the persona bound to its second subject.
    host.oidc.releaseConsent(handle, handle)
    subjects.set(handle, {
      sub: handle,
      email,
      consentTicket: host.oidc.issueConsentTicket(handle, handle),
    })
  }
  const plane = idpIssuanceLedgerPlane(host.oidc)
  const read = plane.read(plane.signedSnapshot())
  if (read.kind === 'rejected')
    throw new Error(
      `SEED_RECIPE_DRIFT: the mock IdP issuance ledger failed its host read (${read.code}).`,
    )
  return {
    issuer: host.oidc.issuer,
    subjects: Object.fromEntries(subjects),
    unverifiedEmail: {},
    issuances: read.ledger,
  }
}

/**
 * Adds what the step's captures ask for under `/unverifiedEmail/<as>/<emailOf>`: persona `as` with a fresh subject that claims
 * `emailOf`'s address with `email_verified: false`. A persona has one live ticket, so `as` leaves `subjects` for this step (the
 * next plain `oidc` step brings it back), and a second address for the same persona is not issued: its capture drifts as
 * `CAPTURE_UNRESOLVED`, as one of an unknown persona or of its own address does.
 */
export function withUnverifiedEmails(
  host: LabExternalServicesHost,
  view: OidcSeedView,
  captures: readonly string[],
): OidcSeedView {
  const own = new Map(Object.entries(view.subjects))
  const asked = new Map<string, string>()
  for (const pointer of captures) {
    const [root, as, emailOf] = jsonPointerTokens(pointer)
    if (root !== 'unverifiedEmail' || as === undefined || emailOf === undefined) continue
    if (as !== emailOf && own.has(as) && own.has(emailOf) && !asked.has(as)) asked.set(as, emailOf)
  }
  const issued = [...asked].map(([as, emailOf]) => {
    const { email } = own.get(emailOf)!
    return [as, { [emailOf]: issueUnverifiedEmailConsent(host.oidc, as, email) }] as const
  })
  return {
    ...view,
    subjects: Object.fromEntries([...own].filter(([handle]) => !asked.has(handle))),
    unverifiedEmail: Object.fromEntries(issued),
  }
}
