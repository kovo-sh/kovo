/** `RefreshTrigger` builders and the outcome check of tests that drive a `PersonaSessionPool` / `PersonaAuthManager` directly. */
import {
  credentialGeneration,
  type RefreshTrigger,
} from '../../src/server/boundary/auth/persona-auth-types.ts'
import type { ReauthOutcome } from '../../src/server/boundary/auth/session-liveness.ts'

/** An expiry of a request that carried pool generation `generation`. */
export const expiredAt = (generation: number): RefreshTrigger => ({
  kind: 'expiry',
  servedGeneration: credentialGeneration(generation),
})

/** The scheduled refresh tick. */
export const PERIODIC: RefreshTrigger = { kind: 'forced_remint', reason: 'periodic_cadence' }

/** The caller may retry with a fresh credential. */
export const reauthSucceeded = (outcome: ReauthOutcome): boolean =>
  outcome.kind === 'refreshed' || outcome.kind === 'already_fresh'
