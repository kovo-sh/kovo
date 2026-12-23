/**
 * Role and group claims of a lab test account on Kovo's fake sign-in provider (`mock-idp`): the claim names the app
 * reads them from (`roles`, `groups`, or a custom claim such as `https://app.test/groups`) and the claims themselves.
 * One definition for both places accounts come from: a seed recipe's personas (`seed-oidc-view.ts`) and a lab file's
 * `signIn.accounts` (`lab-idp-config.ts`).
 */
import { z } from 'zod'

/** Claims the provider sets itself: a role or group claim under one of these names would replace who signed in. */
const PROVIDER_CLAIMS: ReadonlySet<string> = new Set([
  'iss',
  'sub',
  'aud',
  'exp',
  'iat',
  'nbf',
  'auth_time',
  'nonce',
  'name',
  'email',
  'email_verified',
  'preferred_username',
  'hd',
  'oid',
  'tid',
  'ver',
])

const claimName = z
  .string()
  .min(1)
  .refine(name => !PROVIDER_CLAIMS.has(name), {
    message: 'The sign-in provider sets this claim itself; name another one.',
  })

/** The claim an app reads roles from, and the one it reads groups from. */
export const labClaimNamesSchema = z
  .strictObject({ roles: claimName, groups: claimName })
  .refine(names => names.roles !== names.groups, {
    message: 'Roles and groups need two different claim names.',
  })
export type LabClaimNames = z.infer<typeof labClaimNamesSchema>

export const DEFAULT_LAB_CLAIM_NAMES: LabClaimNames = Object.freeze({
  roles: 'roles',
  groups: 'groups',
})

/** The account's role and group claims; a provider omits a claim that would be empty, so this does too. */
export function roleGroupClaims(
  account: { readonly roles: readonly string[]; readonly groups: readonly string[] },
  names: LabClaimNames,
): Record<string, string[]> {
  return {
    ...(account.roles.length === 0 ? {} : { [names.roles]: [...account.roles] }),
    ...(account.groups.length === 0 ? {} : { [names.groups]: [...account.groups] }),
  }
}
