/**
 * What `kovo lab boot` tells the lab's `kovo-ext` service to serve (`packages/cli/src/lab-idp.mjs` writes it from the
 * lab file's `signIn`): the app's OAuth clients per provider, the test accounts, and the role and group claim names.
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

/** `signIn.auth0`: one tenant with its clients and APIs, and what only Auth0 knows of the accounts. */
const auth0Schema = z.strictObject({
  kind: z.literal('auth0'),
  /** The host the app calls: the tenant's, or its own custom one. */
  domain: z.hostname(),
  /** `clientSecret: null`: a public client, which proves itself by its code challenge alone. */
  clients: z
    .array(
      client.extend({
        clientSecret: z.string().min(1).nullable(),
        /** Empty for a server that signs nobody in. */
        redirectUris: z.array(z.url()),
        /** Its rights at the tenant's Management API; absent when it has none, as in every older state. */
        management: z.array(z.string().min(1)).min(1).optional(),
        /** Where a browser may go after signing out; absent when the lab file lists nothing, as in every older state. */
        logoutUris: z.array(z.url()).optional(),
        /** Its "Application Login URI", where the link of an invitation leads; absent when the lab file names none. */
        loginUri: z.url().optional(),
        /** Whose pages may read the tenant's answers (Auth0's "Allowed Web Origins"); absent in every older state, and then none. */
        webOrigins: z
          .array(z.url().refine(origin => new URL(origin).origin === origin))
          .optional(),
        /** Whether its accounts sign in to an organization: if the request names one, always, or never. */
        organizationUsage: z.enum(['allow', 'require', 'deny']).default('allow'),
      }),
    )
    .min(1),
  apis: z.array(
    z.strictObject({
      audience: z.string().min(1),
      permissions: z.array(z.string().min(1)),
      /** Role-based access control: an account gets only the rights it has. */
      rbac: z.boolean(),
    }),
  ),
  /** The API of a request that names none; null when the tenant has no such setting. */
  defaultAudience: z.string().min(1).nullable(),
  /** The claim the tenant's own code puts roles or groups in; null when it adds none, as Auth0 itself never does. */
  claimNames: z.strictObject({
    roles: z.string().min(1).nullable(),
    groups: z.string().min(1).nullable(),
  }),
  /**
   * The tenant's organizations; `id` is what `org_id` says. Like the other settings of organizations, absent when the lab file turns
   * none on, as in every state saved before they existed.
   */
  organizations: z
    .array(z.strictObject({ id: z.string().min(1), name: z.string().min(1) }))
    .default([]),
  /** Whether tokens hold `org_name` beside `org_id`. */
  organizationNames: z.boolean().default(false),
  /** Every role of the accounts with the id the Management API gives it; empty when no client has `management`. */
  roles: z.array(z.strictObject({ id: z.string().min(1), name: z.string().min(1) })).default([]),
  /** One entry per account of the lab, by its email. `id`: the user id, null to make one up from the email. */
  accounts: z.array(
    z.strictObject({
      email: z.email(),
      id: z.string().min(1).nullable(),
      permissions: z.array(z.string().min(1)),
      emailVerified: z.boolean(),
      /** The ids of the organizations it is a member of. */
      organizations: z.array(z.string().min(1)).default([]),
    }),
  ),
})
export type LabIdpAuth0Config = z.infer<typeof auth0Schema>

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
  auth0Schema,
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
