/**
 * 2B-Pre-4k2: the `temporal_revocation` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept
 * under its file budget): the closed `revocationScope` (JUDGE-TEMPORAL-REVOCATION-KINDS) and the cited
 * `read_replay_post_revoke` effect, every arm a string id. A capsule naming any other shape is refused whole.
 */
import type { TemporalRevocationCausalRequest } from '../../kernel/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { closedTagOf, REVOCATIONS } from './kis-closed-tags.ts'

type Scope = TemporalRevocationCausalRequest['revocationScope']

/** A closed revocation scope (the kernel's `RevocationScope<ArmId>`). */
export function isRevocationScope(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(REVOCATIONS, v.revocation)
  switch (tag) {
    case 'logout':
    case 'token_revoke':
      return v.kind === 'credential_revoke' && (v.loginRepeat === null || isStr(v.loginRepeat))
    case 'password_reset':
    case 'account_disable':
      return (
        v.kind === 'credential_revoke' && isStr(v.freshLoginGranted) && isStr(v.freshLoginRejection)
      )
    case 'grant_revoke':
    case 'share_revoke':
      return v.kind === 'grant_or_share_revoke' && isStr(v.preGrantControl) && isStr(v.grantEvent)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'RevocationScope')
  }
}

/** A cited `read_replay_post_revoke` effect (revoked grant G0's replay of its own pre-revoke read). */
export const isReadReplayEffect = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'read_replay_post_revoke' &&
  isStr(v.ownBefore) &&
  isStr(v.replay) &&
  isStrList(v.otherWrites)

/** Every arm id a scope cites (the capsule's controls beside the anonymous control). */
export const scopeArmIds = (s: Scope): readonly string[] =>
  'preGrantControl' in s
    ? [s.preGrantControl, s.grantEvent]
    : 'freshLoginRejection' in s
      ? [s.freshLoginGranted, s.freshLoginRejection]
      : s.loginRepeat === null
        ? []
        : [s.loginRepeat]
