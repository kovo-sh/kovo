/**
 * The SDK call shape the bash tool's opening host-builtin list inlines, so a worker acts on `user.loginAs` without
 * first spending a turn on `kovo.d.ts`. The sign-in signature is sliced from the `KovoUser`
 * declaration in `SDK_SURFACE_SPEC` (the one source `renderKovoSdkDts` renders), so the form cannot drift.
 */
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

/** The `KovoUser.loginAs(...)` signature line of the rendered support declarations (throws when it is absent). */
function userLoginAsSignature(): string {
  const line = SDK_SURFACE_SPEC.supportDeclarations
    .split('\n')
    .map(l => l.trim())
    .find(l => l.startsWith('loginAs('))
  if (line === undefined) throw new Error('SDK_SURFACE_SPEC declares no KovoUser.loginAs signature')
  return line
}

/** `user.loginAs` with its spec-derived signature and what a script does with the new user. */
export const KOVO_LOGIN_AS_FORM =
  `  user.${userLoginAsSignature()}: adds a principal through a host-custody sign-in ` +
  '(anon.loginAs(owner): a fresh <id>#g<n> vault login; anon.loginAs({ label, steps }): script-built OAuth / OIDC / ' +
  'SSO steps, user.secret(slot) for vault values); a failed sign-in rejects with err.code (err.message lists the ' +
  "masked hops). Use the new user's fetch / newPage / id like any kovo.users entry."
