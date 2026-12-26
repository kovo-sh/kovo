/**
 * The cited `credential_custody` standing of a persisted `authn` boundary (`CredentialStanding<string>`,
 * `kernel/causal/credential-custody.ts`). The structural gate of `kis-causal-capsule.ts`: shape only, the kernel
 * re-derives and judges the claimed standing itself on every replay.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'
import { closedTagOf, CREDENTIAL_STANDINGS } from './kis-closed-tags.ts'

/** C104a W1: a forgery cites no arm; a revoked grant (its credential or its access) cites two. */
export function isCredentialStanding(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(CREDENTIAL_STANDINGS, v.kind)
  switch (tag) {
    case 'never_issued':
      return true
    case 'revoked_grant':
    case 'revoked_access_grant':
      return isStr(v.revoke) && isStr(v.deniedAfter)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'CredentialStanding')
  }
}
