/**
 * The ONE persisted `ObservedCustodyManifest` schema, shared by the session snapshot codec
 * (`session-snapshot-codec.ts`) and the legacy session reader (`vault-credential-files.ts`).
 *
 * A new field has to be optional: an update finds files without it, and the way back to an older version, which refuses a field that it
 * does not know, leaves it out (`storage/files-for-older-kovo.ts`).
 */
import { z } from 'zod'

const CUSTODY_ORIGIN = z
  .string()
  .refine(value => URL.canParse(value) && new URL(value).origin === value)
const CUSTODY_TUPLE = z.strictObject({
  origin: CUSTODY_ORIGIN,
  method: z.string().regex(/^[A-Z]+$/),
  path: z.string().startsWith('/'),
})
/** `issuedHeaders` of a session file written before `headerCustody`, read for its redaction needles only. */
export const ISSUED_HEADERS = z.record(CUSTODY_ORIGIN, z.record(z.string(), z.string()))
/** `MintedPersonaSession.headerCustody`: which session headers a browser sign-in qualified as credentials. */
export const SIGN_IN_HEADER_CUSTODY = z.strictObject({
  /** Qualified header names per origin; their values live in the bundle's attachments. */
  minted: z.record(CUSTODY_ORIGIN, z.array(z.string().min(1)).readonly()).readonly(),
  /** Required headers per origin that are no credential (a tenant selector): never vault-owned, but primary needles. */
  companions: z.record(CUSTODY_ORIGIN, z.record(z.string(), z.string()).readonly()).readonly(),
  /** Every other issued value (replaced, left out or unproven): always primary redaction needles. */
  retired: z.array(z.string().min(1)).readonly(),
})
export type SignInHeaderCustody = z.output<typeof SIGN_IN_HEADER_CUSTODY>
export const CUSTODY_MANIFEST = z.strictObject({
  v: z.literal(1),
  capturedAt: z.number().int().nonnegative(),
  refreshTuples: z.array(CUSTODY_TUPLE),
  expRefresh: z
    .strictObject({
      issuedAtMs: z.number().int().nonnegative(),
      expiresAtMs: z.number().int().positive(),
      refreshAtMs: z.number().int().nonnegative(),
    })
    .optional(),
  // Manifests persisted before session-lifecycle capture recorded none: an absent list is an empty observation.
  loginEntryRoutes: z.array(CUSTODY_TUPLE).default([]),
  sessionEndRoutes: z.array(CUSTODY_TUPLE).default([]),
  redirectTargets: z.array(CUSTODY_TUPLE).optional(),
  guestEntryRoutes: z
    .array(CUSTODY_TUPLE.extend({ cookieDomains: z.array(z.string().min(1)) }))
    .optional(),
  credentialUses: z
    .array(
      CUSTODY_TUPLE.partial({ method: true }).extend({
        place: z.enum(['cookie', 'token', 'both']),
      }),
    )
    // An entry persisted before uses named their method cannot say which requests it is about: it is no observation.
    .transform(uses =>
      uses.flatMap(({ method, ...use }) => (method === undefined ? [] : [{ ...use, method }])),
    )
    .optional(),
  sessionCookieNames: z.array(z.string().min(1)).optional(),
  truncated: z.boolean(),
})
