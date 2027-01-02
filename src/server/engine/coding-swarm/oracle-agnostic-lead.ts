/** How a lead that names no oracle settles: only by its own holder's confirmation. */
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute, type SwarmBoardEvent } from './swarm-board.ts'
import { sameInput } from './worker-prefix-fork.ts'

type ConfirmedEvent = Extract<SwarmBoardEvent, { readonly kind: 'confirmed' }>

/**
 * Whether `workerId`'s confirmation settles `row`, a lead naming no oracle: that worker holds its claim and proved it on
 * the lead's route (its origin and input too, where the lead names them). Without an oracle nothing says which flaw the
 * lead means but who claimed it, so a confirmation never settles another worker's, or an unclaimed one.
 */
export function settleClaimedOracleAgnosticLead(
  row: BoardLeadRow,
  workerId: string,
  confirmation: ConfirmedEvent,
): boolean {
  const { state, lead } = row
  if (lead.oracle !== null || lead.route === null) return false
  if (state.kind !== 'claimed' || state.workerId !== workerId) return false
  const { operationKey, origin, mutation } = confirmation
  if (confirmation.workerId !== workerId || operationKey === null) return false
  if (
    !operationMatchesLeadRoute({ origin: lead.origin, route: lead.route }, { origin, operationKey })
  )
    return false
  switch (lead.input.kind) {
    case 'named':
      return mutation.kind === 'input' && sameInput(lead.input.input, mutation.input)
    case 'unstated':
    case 'whole_operation':
      return true
    default:
      return assertNever(lead.input, 'LeadInput')
  }
}
