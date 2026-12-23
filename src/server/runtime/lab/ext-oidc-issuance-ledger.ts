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
 *
 * OPUS56 E1a: readers outside the provider see the ledger only through an {@link IdpIssuanceLedgerPlane}: a
 * snapshot sealed (HMAC-SHA256) under a per-plane host key that never leaves the plane, read back fail closed
 * (signature, strict schema, contiguous host `seq` stamps); evictions make the read `truncated`, never `complete`.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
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

/** A ledger snapshot sealed under its plane's host key: HMAC-SHA256 (hex) over the schema-canonical JSON. */
export interface SignedIdpIssuanceLedger {
  readonly ledger: IdpIssuanceLedger
  readonly hmacSha256: string
}

export type IdpIssuanceLedgerRejectCode = 'malformed_ledger' | 'signature_mismatch' | 'host_seq_gap'

/** Fail-closed read of a signed snapshot: `truncated` once any record was evicted (absence is then unprovable). */
export type IdpIssuanceLedgerRead =
  | {
      readonly kind: 'admitted'
      readonly status: 'complete' | 'truncated'
      readonly ledger: IdpIssuanceLedger
    }
  | { readonly kind: 'rejected'; readonly code: IdpIssuanceLedgerRejectCode }

/** Read-only, host-signed view of a provider's issuance ledger (the `oidc` member of the lab ext capture port). */
export interface IdpIssuanceLedgerPlane {
  /** The ledger as of now, sealed under the plane's host key. */
  signedSnapshot(): SignedIdpIssuanceLedger
  /** Verify a snapshot this plane sealed: HMAC, strict schema, contiguous host `seq` stamps. */
  read(signed: SignedIdpIssuanceLedger): IdpIssuanceLedgerRead
}

// kovo-cap: physical:IDP_LEDGER_KEY_BYTES — a 256-bit HMAC-SHA256 host signing key.
const IDP_LEDGER_KEY_BYTES = 32

const ledgerHmac = (ledger: IdpIssuanceLedger, key: Buffer): Buffer =>
  createHmac('sha256', key).update(JSON.stringify(ledger)).digest()

/** Host `seq` stamps are contiguous: record `i` is `evicted + i` and `nextSeq` follows the last one. */
const contiguousSeq = ({ nextSeq, evicted, records }: IdpIssuanceLedger): boolean =>
  nextSeq === evicted + records.length && records.every((r, i) => r.seq === evicted + i)

/** The plane over a provider's raw ledger; its fresh signing key is process-held and never exported or persisted. */
export function idpIssuanceLedgerPlane(source: {
  snapshotIssuanceLedger(): IdpIssuanceLedger
}): IdpIssuanceLedgerPlane {
  const key = randomBytes(IDP_LEDGER_KEY_BYTES)
  return {
    signedSnapshot: () => {
      const ledger = issuanceLedgerSchema.parse(source.snapshotIssuanceLedger())
      return Object.freeze({ ledger, hmacSha256: ledgerHmac(ledger, key).toString('hex') })
    },
    read: signed => {
      const parsed = issuanceLedgerSchema.safeParse(signed.ledger)
      if (!parsed.success) return { kind: 'rejected', code: 'malformed_ledger' }
      const expected = ledgerHmac(parsed.data, key)
      const actual = Buffer.from(
        typeof signed.hmacSha256 === 'string' ? signed.hmacSha256 : '',
        'hex',
      )
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
        return { kind: 'rejected', code: 'signature_mismatch' }
      if (!contiguousSeq(parsed.data)) return { kind: 'rejected', code: 'host_seq_gap' }
      const status = parsed.data.evicted === 0 ? 'complete' : 'truncated'
      return { kind: 'admitted', status, ledger: parsed.data }
    },
  }
}

/** A settlement's capture of the run's IdP issuance ledger: no lab ext host bound, or the signed snapshot + its read. */
export type IdpIssuanceCapture =
  | { readonly kind: 'unbound'; readonly reason: string }
  | {
      readonly kind: 'captured'
      readonly signed: SignedIdpIssuanceLedger
      readonly read: IdpIssuanceLedgerRead
    }

/** Capture + verify the signed ledger from a run's plane captures (structurally the prove host's plane port). */
export function captureIdpIssuanceLedger(
  captures:
    | { readonly kind: 'bound'; readonly port: { readonly oidc: IdpIssuanceLedgerPlane } }
    | { readonly kind: 'unavailable'; readonly reason: string },
): IdpIssuanceCapture {
  if (captures.kind === 'unavailable') return { kind: 'unbound', reason: captures.reason }
  const signed = captures.port.oidc.signedSnapshot()
  return { kind: 'captured', signed, read: captures.port.oidc.read(signed) }
}

/** Counter suffix of a capture: `unbound`, `admitted.<complete|truncated>`, or `rejected.<code>`. */
export function idpIssuanceCaptureLabel(capture: IdpIssuanceCapture): string {
  if (capture.kind === 'unbound') return 'unbound'
  const { read } = capture
  return read.kind === 'admitted' ? `admitted.${read.status}` : `rejected.${read.code}`
}
