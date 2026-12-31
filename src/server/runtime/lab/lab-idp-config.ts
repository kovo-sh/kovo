/**
 * What `kovo lab boot` tells the lab's `kovo-ext` service to serve (`packages/cli/src/lab-idp.mjs` writes it from the
 * lab file's `signIn`): the app's OAuth client per provider, the test accounts, and the role and group claim names.
 */
import { z } from 'zod'
import { labClaimNamesSchema } from '../../../domain/lab-idp-claims.ts'

const client = z.strictObject({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  redirectUris: z.array(z.url()).min(1),
})

const accountSchema = z.strictObject({
  email: z.email(),
  /** Made-up lab password; the account proves it with {@link labIdpProof}, never by typing it. */
  password: z.string().min(1),
  name: z.string().min(1),
  roles: z.array(z.string().min(1)),
  groups: z.array(z.string().min(1)),
  /** Google Workspace domain (`hd` claim); null for a personal account. */
  hd: z.string().min(1).nullable(),
})
export type LabIdpAccount = z.infer<typeof accountSchema>

const providerSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('google'), client }),
  z.strictObject({ kind: z.literal('microsoft'), client, tenantId: z.uuid() }),
  z.strictObject({
    kind: z.literal('oidc'),
    client,
    /**
     * `signIn.oidc.audience` and `.scopes`, absent when the lab file sets neither: a lab booted before they existed reads
     * this config back from the shared state file, and refuses a key it does not know.
     */
    audience: z.array(z.string().min(1)).optional(),
    scopes: z.array(z.string().min(1)).optional(),
  }),
])
export type LabIdpProviderConfig = z.infer<typeof providerSchema>
/** A provider answering on a vendor's real hosts; the plain `oidc` one answers on the lab's own issuer. */
export type LabIdpVendorConfig = Exclude<LabIdpProviderConfig, { kind: 'oidc' }>

export const labIdpConfigSchema = z.strictObject({
  providers: z.array(providerSchema).min(1),
  accounts: z.array(accountSchema).min(1),
  claimNames: labClaimNamesSchema,
})
export type LabIdpConfig = z.infer<typeof labIdpConfigSchema>
