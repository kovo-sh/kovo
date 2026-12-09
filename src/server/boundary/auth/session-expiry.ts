/** Compatibility exports for the broker and persona session manager. */
export {
  fingerprintLoginShell, PersonaSessionKeeper,
  poolRefreshToReauthOutcome, reauthErrorClass, reauthSucceeded,
} from './session-liveness.ts'
export type {
  KeeperGateDecision, KeeperRefreshTrigger, PersonaSessionKeeperStats, ReauthOutcome,
  SessionExpiryReason, SessionExpiryRequestContext, SessionExpiryResponseInput, SessionExpirySignal,
} from './session-liveness.ts'
