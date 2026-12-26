/**
 * 2B-Pre-4k2: the `temporal_revocation` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept
 * under its file budget): the closed `revocationScope` (JUDGE-TEMPORAL-REVOCATION-KINDS) and the cited
 * `read_replay_post_revoke` effect, every arm a string id. A capsule naming any other shape is refused whole.
 */
import type { TemporalRevocationCausalRequest } from '../../kernel/index.ts'
import { closedKindGuard } from '../../core/closed-kind-guard.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'

type Scope = TemporalRevocationCausalRequest['revocationScope']

type ScopeArm = (v: Record<string, unknown>) => boolean
const sessionRevoke: ScopeArm = v =>
  v.kind === 'credential_revoke' && (v.loginRepeat === null || isStr(v.loginRepeat))
const accountRevoke: ScopeArm = v =>
  v.kind === 'credential_revoke' && isStr(v.freshLoginGranted) && isStr(v.freshLoginRejection)
const grantRevoke: ScopeArm = v =>
  v.kind === 'grant_or_share_revoke' && isStr(v.preGrantControl) && isStr(v.grantEvent)

/** A closed revocation scope (the kernel's `RevocationScope<ArmId>`). */
export const isRevocationScope = closedKindGuard<Scope['revocation']>('revocation', {
  logout: sessionRevoke,
  token_revoke: sessionRevoke,
  password_reset: accountRevoke,
  account_disable: accountRevoke,
  grant_revoke: grantRevoke,
  share_revoke: grantRevoke,
})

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
