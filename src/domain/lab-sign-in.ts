/**
 * A lab app's sign-in identity provider: the outside origin where the app's own sign-in widget signs a user in (for a
 * lab running Clerk in test mode, the Clerk Frontend API of its development app). `kovo lab boot` registers it from
 * the lab's vendor state, and the server derives the origin from the vendor key itself (never a hand-typed origin).
 * A persona's sign-in browser may navigate and submit there; it is never a scan target and never receives any other
 * credential.
 */
import { z } from 'zod'
import { id } from './primitives.ts'

/** Who owns the development app: `kovo` created it with no account (`lab-clerk.mjs`); `user`: the user's own keys. */
export const labSignInDevApps = ['kovo', 'user'] as const
export type LabSignInDevApp = (typeof labSignInDevApps)[number]

export interface LabSignInProvider {
  readonly vendor: 'clerk'
  /** `https://<frontend-api-host>`, derived by the server from the publishable key. */
  readonly origin: string
  readonly devApp: LabSignInDevApp
  /**
   * `https://<host>` of each host the vendor's service file declares its sign-in widget loads subresources from
   * (`vendor.assetHosts`): the sign-in browser may load scripts, styles and images there, never navigate, submit or
   * keep a credential.
   */
  readonly assetOrigins: readonly string[]
}

/** `registerLabSignInProvider`: the vendor's public publishable key; the server derives and admits the origin. */
export const registerLabSignInProviderSchema = z.object({
  requestId: id,
  projectId: id,
  vendor: z.literal('clerk'),
  publishableKey: z.string().trim().min(1).max(512),
  devApp: z.enum(labSignInDevApps),
  /** The vendor service file's `vendor.assetHosts` (bare DNS host names; the server validates each). */
  assetHosts: z.array(z.string().trim().min(1).max(253)),
})
