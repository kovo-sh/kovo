/**
 * Batch piggyback, merge-batch side (ACCELERATE-WAVE2: b; drum lane TOC-SYSTEMS-V2: b). The claim fills a P0 batch's
 * spare slots with `high` tickets, and a drum batch's spare slots with `high`, `normal`, then `low` tickets
 * (merge-train-priority.mts `selectPriorityBatch`). merge-batch derives a batch's LEADS from what it already receives:
 * the `critical` tickets of `priorities` (branch -> lane), else the drum-lane leads of `drumLeads` (branches the claim
 * marked `drumLead`, merge-train-queue.mjs `dequeueReadyBatch`). In a batch with a lead, every other ticket is
 * piggybacked. Origin carries (`carry`) are never tickets.
 *
 * - `leadsFirst`: compose order. Lead members merge first, so a piggybacked ticket that conflicts with one is the one
 *   CONFLICT_DEFERRED; a lead is never deferred because of a piggybacked ticket.
 * - `splitPiggybacked`: a red group holding both lead and piggybacked members ejects the piggybacked ones —
 *   merge-batch re-gates the lead members alone at once (their own blame / split) and settles the piggybacked
 *   members solo in parallel, never in the same half as a lead. The batch first asks the triage model for the culprit
 *   (merge-batch-smart-triage.mts) and splits this way only when it names none (a typecheck / static-only red
 *   is blamed by line instead, merge-batch-static-attribution.mts); a critical batch splits at once while
 *   `main-red.lock` is present.
 */
import { entryPriority } from './merge-train-priority.mts'

interface BatchMember {
  readonly name: string
  readonly carry?: boolean
}

export type BranchPriorities = Readonly<Record<string, unknown>> | null | undefined

/** merge-batch options the leads derive from (the queue claim's per-ticket lanes and drum-lane leads). */
export interface BatchLeadOpts {
  readonly priorities: BranchPriorities
  /** Branch names leading a drum batch (absent on a batch the queue did not claim: no drum leads). */
  readonly drumLeads: unknown
}

const isCritical = (o: BatchLeadOpts, b: BatchMember): boolean =>
  b.carry !== true && entryPriority({ priority: o.priorities?.[b.name] }) === 'critical'

const isDrumLead = (o: BatchLeadOpts, b: BatchMember): boolean =>
  b.carry !== true && Array.isArray(o.drumLeads) && o.drumLeads.includes(b.name)

const isLead = (o: BatchLeadOpts, b: BatchMember): boolean => isCritical(o, b) || isDrumLead(o, b)

/** `members` with the lead tickets first (stable). */
export function leadsFirst<T extends BatchMember>(members: readonly T[], o: BatchLeadOpts): T[] {
  return [...members.filter(b => isLead(o, b)), ...members.filter(b => !isLead(o, b))]
}

export type PiggybackSplit<T> =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'eject'
      /** Which lane leads the batch (the eject line's labels). */
      readonly lane: 'critical' | 'drum'
      /** Lead members (with any origin carry, which rides first). */
      readonly lead: readonly T[]
      readonly piggybacked: readonly T[]
    }

/** Eject plan of a red `group`: `eject` only when it holds a lead ticket AND a piggybacked one. */
export function splitPiggybacked<T extends BatchMember>(
  group: readonly T[],
  o: BatchLeadOpts,
): PiggybackSplit<T> {
  const piggybacked = group.filter(b => b.carry !== true && !isLead(o, b))
  if (!piggybacked.length || !group.some(b => isLead(o, b))) return { kind: 'none' }
  const lane = group.some(b => isCritical(o, b)) ? 'critical' : 'drum'
  return { kind: 'eject', lane, lead: group.filter(b => !piggybacked.includes(b)), piggybacked }
}

/** `PIGGYBACK_EJECT critical=<a,b> high=<c,d>` / `PIGGYBACK_EJECT drum=<a> piggybacked=<c,d>` (one per ejection). */
export function formatPiggybackEjectLine<T extends BatchMember>(
  split: Extract<PiggybackSplit<T>, { kind: 'eject' }>,
): string {
  const names = (g: readonly T[]) =>
    g
      .filter(b => b.carry !== true)
      .map(b => b.name)
      .join(',')
  const riders = split.lane === 'critical' ? 'high' : 'piggybacked'
  return (
    `PIGGYBACK_EJECT ${split.lane}=${names(split.lead)} ${riders}=${names(split.piggybacked)} ` +
    `(${split.lane} re-gates alone; piggybacked settle solo)`
  )
}
