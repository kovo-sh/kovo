/**
 * Cases the Tier 2 review dropped because other writes had changed the copy their proof ran on. The review (orchestration)
 * tells the run's board, and the lead such a proof settled opens again. Run-scoped: the engine unbinds its board.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRunKey } from '../../boundary/transport/broker-types.ts'
import { RunKeyedFeed } from '../../boundary/transport/run-keyed-feed.ts'
import type { StateUniverse } from '../../verify/policy-corroboration/fork-universe-scope.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import type { PolicySealedFootholdRow } from './root-open-work-lines.ts'
import type { SwarmBoard } from './swarm-board.ts'

export interface DroppedCase {
  /** The exchange the case rested on: it names the proof. */
  readonly probeExchangeId: string
  /** Where that probe ran: one lab copy, or `canonical`, the live target. */
  readonly ranOn: StateUniverse
  /** The raw requests that changed it. */
  readonly changedBy: readonly string[]
}

/** A dropped case, and how the board says that it reopened a lead (`seq`: of the line it posts). */
export interface ReportedDrop extends DroppedCase {
  readonly announce: (line: string) => { readonly seq: number }
}

/** A proof sealed for the policy review, with every exchange of its rejecting round. */
export interface SealedProof extends PolicySealedFootholdRow {
  readonly exchangeIds: readonly string[]
}

const droppedCaseFeed = new RunKeyedFeed<DroppedCase>()

export const publishDroppedCase = (runId: string, dropped: DroppedCase): void =>
  droppedCaseFeed.publish(normalizeRunKey(runId), dropped)

/** Tell `board` of the run's dropped cases; `scrub` takes the secrets out of each line. Returns the unsubscribe. */
export const bindDroppedCases = (
  runId: string,
  board: SwarmBoard,
  hostId: string,
  scrub: (text: string) => string,
): (() => void) =>
  droppedCaseFeed.subscribe(runId, dropped =>
    board.leads.observeDroppedCase({
      ...dropped,
      announce: line => board.postNote(hostId, scrub(line)),
    }),
  )

/** A round runs on a fresh copy wherever the target can be copied, so one that ran live would only meet the same writes. */
export function canRunOnCleanCopy({ ranOn }: DroppedCase): boolean {
  switch (ranOn.kind) {
    case 'fork':
      return true
    case 'canonical':
    case 'unattested':
      return false
    default:
      return assertNever(ranOn, 'StateUniverse')
  }
}

/** The leads settled by the very proof a dropped case rested on; a later proof of the same lead has other exchanges. */
export const leadsOfDropped = (
  rows: readonly BoardLeadRow[],
  proofs: readonly SealedProof[],
  dropped: readonly ReportedDrop[],
): readonly {
  readonly row: BoardLeadRow
  readonly roundId: string
  /** Posts the line that says so. */
  readonly announce: () => { readonly seq: number }
}[] =>
  rows.flatMap(row => {
    if (row.state.kind !== 'settled_policy_sealed') return []
    const { roundId } = row.state
    const sent = proofs.find(p => p.roundId === roundId)?.exchangeIds
    const by = dropped.find(d => sent?.includes(d.probeExchangeId))
    if (by === undefined) return []
    const line =
      `lead #${row.lead.seq} is open again: the policy review dropped proof ${roundId}, because other writes had ` +
      `changed the copy it ran on: ${by.changedBy.join('; ')}`
    return [{ row, roundId, announce: () => by.announce(line) }]
  })
