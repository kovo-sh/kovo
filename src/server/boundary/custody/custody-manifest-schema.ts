/**
 * The ONE persisted `ObservedCustodyManifest` schema, shared by the captured browser bundle reader
 * (`vault-browser-session.ts`) and the minted login session reader (`vault-credential-files.ts`).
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
/** `MintedPersonaSession.issuedHeaders`: origin -> header name -> value. */
export const ISSUED_HEADERS = z.record(CUSTODY_ORIGIN, z.record(z.string(), z.string()))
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
  truncated: z.boolean(),
})
