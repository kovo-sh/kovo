/**
 * Board lead claims (extracted from `root-orchestration.ts`): who covers each `kovo-board lead` right now, folded over
 * the run's ONE board in append order from structural board facts only (lifecycle, confirmations; never a text or
 * keyword read). Read by the Root's footer / `finish-facts.json` (`RootOrchestrator`) and by every `wait_for_workers`
 * result (`SwarmWorkerPool.wait` via {@link openBoardLeadsSince}).
 *
 * Each lead carries the board seq of the latest event that changed its claim (`claimSeq`), so a lead that went
 * `open -> covering -> open` (a verify worker picked it up, then exited without settling it) between two waits is
 * re-emitted in the next `openLeads` delta instead of being suppressed as "unchanged since the previous cursor".
 */
import { assertNever } from './seam-contracts.ts'
import type { OpenBoardLead } from './root-finish-telemetry.ts'
import {
  isWholeTargetArea,
  leaseAreasOverlap,
  operationMatchesLeadRoute,
  type SwarmBoardEvent,
} from './swarm-board.ts'

/** A `kovo-board lead` note (the board's explicit `lead` audience). */
type BoardLead = Extract<SwarmBoardEvent, { readonly kind: 'note'; readonly audience: 'lead' }>

/**
 * Who covers one board lead right now (structural board facts only, never a text or keyword read):
 *   - `open`      — no `verify` worker covers its area and none attempted it (an `audit` worker never does);
 *   - `covering`  — a running `verify` worker's area overlaps it (the lead reaches it through its scoped delta);
 *   - `attempted` — an overlapping `verify` worker stopped after the lead with `proveCalls > 0` but boarded no
 *                   confirmation while covering it: proving is not settling, so the lead stays unclaimed;
 *   - `settled`   — a kernel confirmation boarded after the lead whose `operationKey` is the lead's exact route
 *                   (method-exact, `operationMatchesLeadRoute`) and whose oracle matches the lead's oracle when it
 *                   names one. A lead with no route is never settled by a confirmation: an unrelated confirmation in
 *                   the same area proves nothing about it (`coding_swarm.board.lead_settled_structural`).
 */
export type BoardLeadClaim =
  | { readonly kind: 'open' }
  | { readonly kind: 'covering'; readonly workerId: string }
  | { readonly kind: 'attempted'; readonly workerId: string; readonly proveCalls: number }
  | { readonly kind: 'settled'; readonly workerId: string; readonly receiptId: string }

/** One board lead, its current structural claim and the board seq of the event that last changed that claim. */
export interface BoardLeadState {
  readonly lead: BoardLead
  readonly claim: BoardLeadClaim
  /** Seq of the latest event that changed the claim (the lead's own seq while unchanged since it was posted). */
  readonly claimSeq: number
}

/** A lead nobody covers right now: `open` or `attempted` (`covering` is live, `settled` is closed for the run). */
function leadUnclaimed(claim: BoardLeadClaim): boolean {
  switch (claim.kind) {
    case 'open':
    case 'attempted':
      return true
    case 'covering':
    case 'settled':
      return false
    default:
      return assertNever(claim, 'BoardLeadClaim')
  }
}

const sameClaim = (a: BoardLeadClaim, b: BoardLeadClaim): boolean =>
  JSON.stringify(a) === JSON.stringify(b)

/**
 * Every board lead's claim, folded over the board in order: a lead stays `open` through `audit` spawns, is `covering`
 * while an overlapping `verify` worker runs, becomes `attempted` when such a worker stops having proved without a
 * board confirmation (another running overlapping `verify` worker keeps covering it), and `settled` only when a
 * `confirmed` row after the lead names the lead's exact operation. The lead's poster never covers it: the board
 * delivers a lead to OTHER overlapping workers, so the poster's own lease or proves are no evidence anyone picked it up.
 */
export function boardLeadClaims(events: readonly SwarmBoardEvent[]): BoardLeadState[] {
  type Attempt = Extract<BoardLeadClaim, { readonly kind: 'attempted' }>
  type Row = { lead: BoardLead; claim: BoardLeadClaim; claimSeq: number; attempt: Attempt | null }
  const runningVerify = new Map<string, string>()
  const leads: Row[] = []
  // A `whole-target` lead reaches every overlapping verify worker, but only a whole-target worker covers it: a
  // sub-area worker that never touched the lead's surface must not hide it from `openLeads` (W5-5).
  const reaches = (lead: BoardLead, workerId: string, area: string): boolean =>
    lead.workerId !== workerId &&
    (isWholeTargetArea(lead.targetArea)
      ? isWholeTargetArea(area)
      : leaseAreasOverlap(lead.targetArea, area))
  /** A running overlapping `verify` worker, else the latest attempt, else `open`. */
  const uncoveredClaimOf = (lead: BoardLead, attempt: Attempt | null): BoardLeadClaim => {
    for (const [workerId, held] of runningVerify)
      if (reaches(lead, workerId, held)) return { kind: 'covering', workerId }
    return attempt ?? { kind: 'open' }
  }
  const setClaim = (l: Row, claim: BoardLeadClaim, seq: number): void => {
    if (sameClaim(l.claim, claim)) return
    l.claim = claim
    l.claimSeq = seq
  }
  for (const e of events) {
    switch (e.kind) {
      case 'note':
        if (e.audience === 'lead')
          leads.push({ lead: e, claim: uncoveredClaimOf(e, null), claimSeq: e.seq, attempt: null })
        break
      case 'confirmed':
        for (const l of leads)
          if (l.claim.kind !== 'settled' && confirmationSettles(l.lead, e))
            setClaim(l, { kind: 'settled', workerId: e.workerId, receiptId: e.receiptId }, e.seq)
        break
      case 'lifecycle': {
        if (e.phase === 'spawned') {
          if (e.mode !== 'verify') break
          runningVerify.set(e.workerId, e.area)
          for (const l of leads)
            if (leadUnclaimed(l.claim) && reaches(l.lead, e.workerId, e.area))
              setClaim(l, { kind: 'covering', workerId: e.workerId }, e.seq)
          break
        }
        const area = runningVerify.get(e.workerId)
        if (area === undefined) break // an audit worker, or a stop with no `verify` spawn on the board
        runningVerify.delete(e.workerId)
        const { workerId, proveCalls } = e
        for (const l of leads) {
          if (l.claim.kind === 'settled' || !reaches(l.lead, workerId, area)) continue
          if (proveCalls > 0) l.attempt = { kind: 'attempted', workerId, proveCalls }
          if (l.claim.kind !== 'covering' || l.claim.workerId === workerId)
            setClaim(l, uncoveredClaimOf(l.lead, l.attempt), e.seq)
        }
        break
      }
      default:
        return assertNever(e, 'SwarmBoardEvent')
    }
  }
  return leads.map(({ lead, claim, claimSeq }) => ({ lead, claim, claimSeq }))
}

/** A confirmation settles a lead only on the lead's exact route (and oracle, when the lead names one). */
function confirmationSettles(
  lead: BoardLead,
  c: Extract<SwarmBoardEvent, { readonly kind: 'confirmed' }>,
): boolean {
  if (lead.route === null || c.operationKey === undefined) return false
  if (lead.oracle !== null && lead.oracle !== c.oracle) return false
  return operationMatchesLeadRoute(lead.route, c.operationKey)
}

/** `wait_for_workers` lead facts: every unclaimed lead's count, and only the leads opened or changed since `cursor`. */
export interface OpenBoardLeadsDelta {
  readonly openLeadCount: number
  /** Unclaimed leads posted or whose claim changed after board head `cursor` (re-opened ones included), board order. */
  readonly openLeads: readonly OpenBoardLead[]
}

/**
 * Every unclaimed lead now, and the delta whose claim changed after `cursor`: a lead unclaimed now is reported once
 * per claim change, never again, and a lead that left and re-entered the unclaimed set since `cursor`
 * (`open -> covering -> open`) is re-emitted even though its claim at `cursor` and now read the same.
 */
export function openBoardLeadsSince(
  events: readonly SwarmBoardEvent[],
  cursor: number,
): OpenBoardLeadsDelta {
  const now = boardLeadClaims(events).filter(l => leadUnclaimed(l.claim))
  const changed = now.filter(l => l.claimSeq > cursor)
  return { openLeadCount: now.length, openLeads: unclaimedBoardLeads(changed) }
}

/**
 * W5-5: the `openLeads` a `wait_for_workers` result carries. On an idle worker slot with unclaimed leads but no delta
 * since the previous wait, every unclaimed lead re-surfaces, so the Root sees the actionable list whenever a slot frees.
 */
export function idleSlotOpenLeads(
  delta: OpenBoardLeadsDelta,
  slotIdle: boolean,
  events: () => readonly SwarmBoardEvent[],
): readonly OpenBoardLead[] {
  if (!slotIdle || delta.openLeadCount === 0 || delta.openLeads.length > 0) return delta.openLeads
  return unclaimedBoardLeads(boardLeadClaims(events()))
}

/** The unclaimed leads' board rows (the note fields without its `kind` / `audience` tags), in board order. */
export function unclaimedBoardLeads(claims: readonly BoardLeadState[]): OpenBoardLead[] {
  return claims
    .filter(l => leadUnclaimed(l.claim))
    .map(({ lead: { kind: _note, audience: _lead, ...row } }): OpenBoardLead => row)
}
