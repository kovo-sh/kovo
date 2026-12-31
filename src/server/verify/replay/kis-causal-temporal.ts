/**
 * 2B-Pre-4k2: the `temporal_revocation` capsule fields beyond the shared effect gate (`kis-causal-capsule.ts`, kept
 * under its file budget): the closed `revocationScope` (JUDGE-TEMPORAL-REVOCATION-KINDS) and the cited
 * `read_replay_post_revoke` effect and `credentialAblation` and `restartBoundary`, every arm a string id. A capsule naming any other shape is refused whole.
 */
import type {
  TemporalCredentialAblation,
  TemporalRestartBoundary,
  TemporalRevocationCausalRequest,
} from '../../kernel/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { closedTagOf, COLD_RESTARTS, CREDENTIAL_ABLATIONS, REVOCATIONS } from './kis-closed-tags.ts'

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

/** The closed credential ablation (absent on a capsule recorded before it: the sealer reads `single_atom`). */
export function isCredentialAblation(v: unknown): boolean {
  if (v === undefined) return true
  if (!isRec(v)) return false
  const tag = closedTagOf(CREDENTIAL_ABLATIONS, v.kind)
  switch (tag) {
    case 'single_atom':
      return true
    case 'leave_one_out':
      return isStrList(v.ablations)
    case 'isolated_subset':
      return (
        isStr(v.servedBeforeSubset) &&
        isStr(v.deniedAfterSubset) &&
        isStr(v.replaySubset) &&
        isStrList(v.ablations)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'TemporalCredentialAblation')
  }
}

/** The cited cold-restart boundary (absent: the round had no restart, as on every capsule recorded before it). */
export function isRestartBoundary(v: unknown): boolean {
  if (v === undefined) return true
  if (!isRec(v) || !isRec(v.restart)) return false
  const { restart } = v
  const tag = closedTagOf(COLD_RESTARTS, restart.kind)
  switch (tag) {
    case 'host_cold_restart':
      return (
        isStr(restart.preBootEpoch) &&
        isStr(restart.postBootEpoch) &&
        typeof restart.sentOrder === 'number' &&
        typeof restart.doneOrder === 'number' &&
        isStr(v.postRevokeRefusal) &&
        isStr(v.unrevokedBefore) &&
        isStr(v.unrevokedAfter)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'ColdRestartAttestation')
  }
}

/** Every arm id a restart boundary cites (`undefined`: the round had no restart). */
export const restartArmIds = (
  b: TemporalRestartBoundary<string> | undefined,
): readonly string[] =>
  b === undefined ? [] : [b.postRevokeRefusal, b.unrevokedBefore, b.unrevokedAfter]

/** Every arm id an ablation cites. */
export function ablationArmIds(c: TemporalCredentialAblation<string>): readonly string[] {
  switch (c.kind) {
    case 'single_atom':
      return []
    case 'leave_one_out':
      return c.ablations
    case 'isolated_subset':
      return [c.servedBeforeSubset, c.deniedAfterSubset, ...c.ablations, c.replaySubset]
    default:
      return assertNever(c, 'TemporalCredentialAblation')
  }
}

/** Every arm id a scope cites (the capsule's controls beside the anonymous control). */
export const scopeArmIds = (s: Scope): readonly string[] =>
  'preGrantControl' in s
    ? [s.preGrantControl, s.grantEvent]
    : 'freshLoginRejection' in s
      ? [s.freshLoginGranted, s.freshLoginRejection]
      : s.loginRepeat === null
        ? []
        : [s.loginRepeat]
