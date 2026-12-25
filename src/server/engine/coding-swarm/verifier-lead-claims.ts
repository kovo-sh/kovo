/**
 * How a spawned Verifier (`prover`) meets the board: the lead it was spawned on is claimed for it through the same
 * compare-and-swap `kovo-board claim` uses, and its brief names the verbs that pull the next open lead. The claim is
 * the one record of who works a lead: it reopens on the worker's `stopped` lifecycle event. An Explorer (`finder`)
 * settles no lead, so it never holds one. A refused claim never holds the spawn (pass@k siblings share one lead).
 */
import type { LeadClaimResult } from './board-lead-lifecycle.ts'
import type { SpawnFocus } from './root-spawn-focus.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { readLedgerRows } from './source-leads.ts'
import type { SwarmBoard } from './swarm-board.ts'

/** The spawn's claim (`null`: no lead was named, or the worker is an Explorer). */
type SpawnLeadClaim = LeadClaimResult | null

/** Claim the spawn's lead for `workerId`; before a run plane is bound no round has written a wire row. */
export function claimSpawnLead(
  board: SwarmBoard,
  workerId: string,
  { mode, lead }: SpawnFocus,
  plane: RunSharedPlane | null,
  counter: (name: string) => void,
): SpawnLeadClaim {
  if (lead === null || mode === 'finder') return null
  return board.leads.claim(lead.seq, workerId, {
    readWire: cursor =>
      plane === null
        ? { rows: [], cursor }
        : readLedgerRows(plane.hostDir, cursor, () => counter('board.route_ledger_row_unparsable')),
  })
}

const PULL_NEXT_LEAD =
  '`kovo-board leads --open` lists every open lead of the run; take one with `kovo-board claim <lead#>`, settle it, ' +
  'then take the next until none is open. Claims you still hold when you stop reopen.'

/** The line closing a Verifier's brief (none for an Explorer). */
export function verifierBoardLines({ mode }: SpawnFocus, claim: SpawnLeadClaim): string[] {
  switch (mode) {
    case 'finder':
      return []
    case 'prover': {
      if (claim === null) return [`[board] ${PULL_NEXT_LEAD}`]
      const held =
        claim.kind === 'claimed'
          ? `You hold the claim on lead #${claim.row.lead.seq}.`
          : `You hold no claim: ${claim.reason}.`
      return [`[board] ${held} ${PULL_NEXT_LEAD}`]
    }
    default:
      return assertNever(mode, 'WorkerMode')
  }
}

/** ` lead_claim_refused="..."` suffix of the spawn result (empty when the worker holds its lead or named none). */
export const spawnClaimFact = (claim: SpawnLeadClaim): string =>
  claim?.kind === 'refused' ? ` lead_claim_refused="${claim.reason}"` : ''
