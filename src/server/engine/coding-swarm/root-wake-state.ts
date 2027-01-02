/**
 * Whether one event wakes a parked Root (a parked Root makes no model call, so a wake is one paid turn). Pure: the caller
 * reads the events the Root has not read.
 *
 *   - a settled worker (`end_task` or any other exit) and a newly silent one always wake it;
 *   - a new lead and a proof sealed for the policy review always wake it, however many slots are taken: with none free it
 *     can still stop or steer a worker, or settle the lead itself;
 *   - a confirmation and a host alert always wake it; every other board event is read before its next turn.
 */
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoardEvent } from './swarm-board.ts'
import { isRootConversationId } from './types.ts'

export type RootWakeEvent =
  /** A sub-worker exited and its report was not read yet. */
  | { readonly kind: 'worker_settled' }
  /** A running sub-worker fell silent. */
  | { readonly kind: 'worker_quiet' }
  /** A sub-worker's proof was sealed for the policy review, whatever it sealed. */
  | { readonly kind: 'policy_sealed_foothold' }
  | { readonly kind: 'board'; readonly event: SwarmBoardEvent }

export function shouldWakeRoot(e: RootWakeEvent): boolean {
  switch (e.kind) {
    case 'worker_settled':
    case 'worker_quiet':
    case 'policy_sealed_foothold':
      return true
    case 'board':
      return !isRootConversationId(e.event.workerId) && boardEventWakes(e.event)
    default:
      return assertNever(e, 'RootWakeEvent')
  }
}

function boardEventWakes(e: SwarmBoardEvent): boolean {
  switch (e.kind) {
    case 'confirmed':
      return true
    case 'lifecycle':
    // Woken by its `policy_sealed_foothold` already.
    case 'policy_sealed':
      return false
    case 'note':
      switch (e.audience) {
        case 'board':
        case 'all_workers':
        case 'lead':
          return true
        case 'fact':
        case 'attempt_group':
        case 'worker':
          return false
        default:
          return assertNever(e, 'SwarmNoteAudience')
      }
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}
