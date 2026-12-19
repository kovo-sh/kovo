/**
 * Driver -> worker channel for the provider's real stop reason of a served turn (`layer: engine`).
 *
 * The live turn driver settles a provider stream into an `InvestigatorAction[]`; the coding-swarm seam port reads the
 * stop reason back off that same array (like `attachTurnUsage`) so a turn the provider cut at its output-token ceiling
 * (`length`) is never mistaken for a clean text-only finish: the worker appends a continuation notice instead.
 */
import type { StopReason } from '@earendil-works/pi-ai'
import { assertNever } from '../../shared/run-status.ts'

/** A served turn's stop reason: `length` = the provider truncated the output at its token ceiling. */
export type TurnStopReason = 'stop' | 'length' | 'tool_calls'

/** The stop reason of a served (never errored / aborted) provider result. */
export function turnStopReasonOf(reason: Exclude<StopReason, 'error' | 'aborted'>): TurnStopReason {
  switch (reason) {
    case 'length':
      return 'length'
    case 'toolUse':
      return 'tool_calls'
    case 'stop':
    case 'pending':
    case 'deferred':
      return 'stop'
    default:
      return assertNever(reason, 'TurnStopReason')
  }
}

const TURN_STOP_REASONS = new WeakMap<readonly object[], TurnStopReason>()

/** Attach the served turn's stop reason to its action list (returns the same array). */
export function attachTurnStopReason<T extends readonly object[]>(
  actions: T,
  reason: TurnStopReason,
): T {
  TURN_STOP_REASONS.set(actions, reason)
  return actions
}

/** Consumer side of `attachTurnStopReason`; `undefined` = a scripted driver that attached none. */
export function readTurnStopReason(actions: readonly object[]): TurnStopReason | undefined {
  return TURN_STOP_REASONS.get(actions)
}
