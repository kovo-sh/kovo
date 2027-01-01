/**
 * Whether one event wakes a parked Root (a parked Root makes no model call, so a wake is one paid turn). Pure: the caller
 * reads the live slots and the events the Root has not read.
 *
 *   - a settled worker (`end_task` or any other exit) and a newly silent one always wake it;
 *   - a new lead wakes it while a prover slot is free, however many provers already run: it can start one on the lead.
 *     With every slot taken the lead waits on the board, and the next prover to settle wakes the Root. So does the lead of
 *     an auditor a running prover was forked from: that warm prover takes sibling leads itself. No spawn is refused for it;
 *   - a confirmation and a host alert always wake it; every other board event is read before its next turn.
 */
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoardEvent } from './swarm-board.ts'
import { isRootConversationId } from './types.ts'

/** The prover slots of the run right now. */
export interface RootWakeSlots {
  readonly activeProvers: number
  readonly liveMaxProvers: number
  /** The auditors with at least one running prover forked from them. */
  readonly activeForkParents: ReadonlySet<string>
}

export type RootWakeEvent =
  /** A sub-worker exited and its report was not read yet. */
  | { readonly kind: 'worker_settled' }
  /** A running sub-worker fell silent. */
  | { readonly kind: 'worker_quiet' }
  | { readonly kind: 'board'; readonly event: SwarmBoardEvent }

export function shouldWakeRoot(e: RootWakeEvent, slots: RootWakeSlots): boolean {
  switch (e.kind) {
    case 'worker_settled':
    case 'worker_quiet':
      return true
    case 'board':
      return !isRootConversationId(e.event.workerId) && boardEventWakes(e.event, slots)
    default:
      return assertNever(e, 'RootWakeEvent')
  }
}

function boardEventWakes(e: SwarmBoardEvent, slots: RootWakeSlots): boolean {
  switch (e.kind) {
    case 'confirmed':
      return true
    case 'lifecycle':
      return false
    case 'note':
      switch (e.audience) {
        case 'board':
        case 'all_workers':
          return true
        case 'lead':
          return (
            slots.activeProvers < slots.liveMaxProvers && !slots.activeForkParents.has(e.workerId)
          )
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
