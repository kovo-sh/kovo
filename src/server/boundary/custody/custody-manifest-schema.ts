/**
 * The ONE persisted `ObservedCustodyManifest` schema, shared by the captured browser bundle reader
 * (`vault-browser-session.ts`) and the minted login session reader (`vault-credential-files.ts`).
 */
import { z } from 'zod'

const CUSTODY_ORIGIN = z
  .string()
  .refine(value => URL.canParse(value) && new URL(value).origin === value)
export const CUSTODY_MANIFEST = z.strictObject({
  v: z.literal(1),
  capturedAt: z.number().int().nonnegative(),
  refreshTuples: z.array(
    z.strictObject({
      origin: CUSTODY_ORIGIN,
      method: z.string().regex(/^[A-Z]+$/),
      path: z.string().startsWith('/'),
    }),
  ),
  expRefresh: z
    .strictObject({
      issuedAtMs: z.number().int().nonnegative(),
      expiresAtMs: z.number().int().positive(),
      refreshAtMs: z.number().int().nonnegative(),
    })
    .optional(),
  truncated: z.boolean(),
})
