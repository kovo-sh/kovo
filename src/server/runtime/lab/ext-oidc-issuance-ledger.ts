/**
 * c66 W0-C host-only, append-only issuance ledger for the lab mock OIDC IdP.
 *
 * Every authorization code, access token, id_token, and userinfo response the provider hands out is recorded as an
 * immutable {@link IdpIssuanceRecord} carrying only secret-free digests (claim values, artifact bytes, JWS signature)
 * plus the consent provenance that admitted it (`consent_ticket` host-minted one-time ticket, `legacy_hint` raw
 * `login_hint` subject, `auto_consent` host default subject, `unattributed` when the minting record was evicted).
 *
 * Issuance is driven by untrusted target traffic, so the persisted ledger is bounded by the lab capture budget: the
 * oldest records are evicted first and counted in `evicted`, while `seq` stays monotonic so consumers see the gap.
 */
import { createHash } from 'node:crypto'
import { z } from 'zod'

export const idpConsentKinds = [
  'consent_ticket',
  'legacy_hint',
  'auto_consent',
  'unattributed',
] as const
export type IdpConsentKind = (typeof idpConsentKinds)[number]

/** Consent provenance carried from `/authorize` through codes, refresh grants, and issued tokens. */
export const idpConsentSchema = z.strictObject({
  kind: z.enum(idpConsentKinds),
  /** Persona the host bound the redeemed consent ticket to; null for every other consent kind. */
  persona: z.string().min(1).nullable(),
})
export type IdpConsent = z.infer<typeof idpConsentSchema>

const issuanceRecordSchema = z.strictObject({
  seq: z.number().int().nonnegative(),
  issuer: z.string(),
  kind: z.enum(['code', 'access_token', 'id_token', 'userinfo']),
  sub: z.string(),
  clientId: z.string(),
  /** `[claim name, sha256(JSON value)]`, sorted by name; never the value itself. */
  claims: z.array(z.tuple([z.string(), z.string()])),
  emailVerified: z.union([z.boolean(), z.enum(['absent', 'non_boolean'])]),
  redirectUri: z.string().nullable(),
  /** PKCE presence on the code exchange; null when the artifact did not come from a code (refresh, userinfo). */
  hasPkce: z.boolean().nullable(),
  consent: z.enum(idpConsentKinds),
  consentPersona: z.string().nullable(),
  artifactSha256: z.string(),
  /** sha256 of the JWS signature segment for signed tokens; null for codes and userinfo bodies. */
  signatureSha256: z.string().nullable(),
})
export type IdpIssuanceRecord = z.infer<typeof issuanceRecordSchema>

export const issuanceLedgerSchema = z.strictObject({
  nextSeq: z.number().int().nonnegative(),
  evicted: z.number().int().nonnegative(),
  records: z.array(issuanceRecordSchema),
})
/** Host-only ledger view: records in `seq` order; `evicted` counts records dropped by the capture budget. */
export type IdpIssuanceLedger = z.infer<typeof issuanceLedgerSchema>

export const EMPTY_ISSUANCE_LEDGER: IdpIssuanceLedger = { nextSeq: 0, evicted: 0, records: [] }

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex')
}

/** Secret-free claim digests (`[name, sha256(JSON value)]`) sorted by claim name. */
export function digestClaims(claims: Record<string, unknown>): Array<[string, string]> {
  return Object.entries(claims)
    .map(([key, value]): [string, string] => [key, sha256Hex(JSON.stringify(value))])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

export function emailVerifiedOf(
  claims: Record<string, unknown>,
): IdpIssuanceRecord['emailVerified'] {
  if (!Object.hasOwn(claims, 'email_verified')) return 'absent'
  const value = claims['email_verified']
  return typeof value === 'boolean' ? value : 'non_boolean'
}

/**
 * Appends one record (assigning the next `seq`) and evicts the oldest records while the serialized ledger exceeds
 * `budgetBytes`; returns the new ledger (the input is never mutated, so earlier snapshots stay immutable).
 */
export function appendIssuance(
  ledger: IdpIssuanceLedger,
  record: Omit<IdpIssuanceRecord, 'seq'>,
  budgetBytes: number,
): IdpIssuanceLedger {
  const appended = { ...record, seq: ledger.nextSeq }
  const records = [...ledger.records, appended]
  const bytesOf = (r: IdpIssuanceRecord): number => Buffer.byteLength(JSON.stringify(r))
  let total = records.reduce((sum, r) => sum + bytesOf(r), 0)
  let evicted = ledger.evicted
  while (total > budgetBytes && records.length > 0) {
    const dropped = records.shift()
    if (dropped !== undefined) total -= bytesOf(dropped)
    evicted += 1
  }
  return { nextSeq: ledger.nextSeq + 1, evicted, records }
}
