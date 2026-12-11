/**
 * The Root's realized per-prove runway: the run's spend and wall clock per kernel prove so far, read off raw host
 * telemetry (`spend / proves_run`, `elapsed / proves_run`). A `finish_scan` held for unattempted tier-0 obligations is
 * released when either
 *   - the remaining runway (operator budget and deadline) cannot fund ONE more prove at that realized cost, or
 *   - the runway spent since the last tier-0 progress (`idle`) already reaches the realized cost of attempting every
 *     unattempted tier-0 obligation (`owed = per-prove cost at that progress mark x tier0_unattempted`): holding never
 *     costs the run more than doing the work would have, so a Root that keeps declining cannot spin the hold into a
 *     loop.
 * No invented share, turn count or constant: only the operator's runway against the run's own measured burn. Before
 * the first prove there is no realized cost: the hold then lasts until the budget or the window is spent.
 */

import { classifyProveSettlement } from '../../core/coverage/prove-outcome-classifier.ts'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'

/** Spend, wall clock and kernel proves (any worker, any verdict) at one point of the run. */
export interface RunwayMark {
  readonly spendUsd: number
  readonly elapsedSec: number
  readonly provesRun: number
}

/** Raw runway facts at one `finish_scan` (`budgetUsd <= 0` / non-finite: unbounded; `secondsLeft === null`: none). */
export interface FinishRunwayFacts extends RunwayMark {
  readonly budgetUsd: number
  readonly secondsLeft: number | null
  readonly tier0Unattempted: number
  /** The mark of the last tier-0 progress (or of the reflection, before any). */
  readonly since: RunwayMark
}

/** Why a held `finish_scan` is applied after all (`null`: keep holding). */
export type FinishRelease = 'runway_below_prove_cost' | 'idle_covers_tier0_cost'

export type ProveRunway =
  | { readonly kind: 'unmeasured'; readonly release: null }
  | {
      readonly kind: 'measured'
      readonly usdPerProve: number
      readonly secPerProve: number
      readonly idle: RunwayCost
      readonly owed: RunwayCost
      readonly release: FinishRelease | null
    }

/** A spend + wall-clock amount. */
export interface RunwayCost {
  readonly spendUsd: number
  readonly elapsedSec: number
}

/** No prove yet: no realized cost to weigh the runway against, so the hold lasts until the runway is spent. */
const UNMEASURED: ProveRunway = { kind: 'unmeasured', release: null }

export function realizedProveRunway(f: FinishRunwayFacts): ProveRunway {
  if (!(f.provesRun > 0)) return UNMEASURED
  const usdPerProve = Math.max(0, f.spendUsd) / f.provesRun
  const secPerProve = Math.max(0, f.elapsedSec) / f.provesRun
  const bounded = f.budgetUsd > 0 && Number.isFinite(f.budgetUsd)
  const usdLeft = bounded ? Math.max(0, f.budgetUsd - f.spendUsd) : Number.POSITIVE_INFINITY
  const secLeft = f.secondsLeft ?? Number.POSITIVE_INFINITY
  const idle: RunwayCost = {
    spendUsd: Math.max(0, f.spendUsd - f.since.spendUsd),
    elapsedSec: Math.max(0, f.elapsedSec - f.since.elapsedSec),
  }
  // The owed cost is priced at the mark: idle holds never inflate the per-prove cost they are weighed against.
  const at = f.since.provesRun > 0 ? f.since : f
  const owed: RunwayCost = {
    spendUsd: (Math.max(0, at.spendUsd) / at.provesRun) * f.tier0Unattempted,
    elapsedSec: (Math.max(0, at.elapsedSec) / at.provesRun) * f.tier0Unattempted,
  }
  // A zero realized cost (an unpriced model, a frozen clock) never covers anything: only a positive cost releases.
  const covers = (spent: number, cost: number): boolean => cost > 0 && spent >= cost
  const release: FinishRelease | null =
    usdLeft < usdPerProve || secLeft < secPerProve
      ? 'runway_below_prove_cost'
      : covers(idle.spendUsd, owed.spendUsd) || covers(idle.elapsedSec, owed.elapsedSec)
        ? 'idle_covers_tier0_cost'
        : null
  return { kind: 'measured', usdPerProve, secPerProve, idle, owed, release }
}

const renderMark = (m: RunwayCost): string =>
  `$${m.spendUsd.toFixed(4)}/${Math.round(m.elapsedSec)}s`

/** `usd_per_prove=<usd> sec_per_prove=<sec> idle_since_tier0_progress=$<usd>/<sec>s tier0_unattempted_cost=...`. */
export function renderProveRunway(r: ProveRunway): string {
  if (r.kind === 'unmeasured') return 'usd_per_prove=unmeasured sec_per_prove=unmeasured'
  return (
    `usd_per_prove=${r.usdPerProve.toFixed(4)} sec_per_prove=${Math.round(r.secPerProve)} ` +
    `idle_since_tier0_progress=${renderMark(r.idle)} tier0_unattempted_cost=${renderMark(r.owed)}`
  )
}

// ---- unexploited-runway host facts on a `finish_scan` reply (raw tallies, never a gate) -----------------------------

/**
 * Run-scoped tally of prove keys (`oracle` + protocol `opId`, else the verdict's `pathTemplate`) whose LATEST kernel
 * verdict is a brokered-send transport failure: the typed `errorClass === 'http_error'` bucket, never a text read. Any
 * later non-transport verdict on the same key (confirmed or a settled rejection) resolves it. One `Set` of open keys,
 * bounded by the run's distinct prove keys and dropped with the run's agentic scope.
 */
export class ProveTransportErrorLedger {
  private readonly open = new Set<string>()

  /** Fold one non-dry-run prove verdict. */
  settle(input: ProofScriptInput, outcome: ProofScriptOutcome): void {
    const key = `${input.oracle} ${input.opId ?? outcome.pathTemplate ?? ''}`
    if (outcome.errorClass === 'http_error') this.open.add(key)
    else this.open.delete(key)
  }

  unresolved(): number {
    return this.open.size
  }
}

/** One machine reject code and the settled non-dry-run proves that ended on it. */
export interface RejectClassCount {
  readonly code: string
  readonly count: number
}

/**
 * Run-scoped tally of the machine reject code (`classifyProveSettlement` precedence: `reasonCode`, else `failedStage`,
 * else `errorClass`) of every non-confirmed, non-dry-run prove verdict. One `Map` keyed by the distinct host reject
 * codes, dropped with the run's agentic scope.
 */
export class ProveRejectTally {
  private readonly counts = new Map<string, number>()

  /** Fold one non-dry-run prove verdict (a confirmation, or a verdict with no machine code, tallies nothing). */
  settle(outcome: ProofScriptOutcome): void {
    if (outcome.confirmed) return
    const { reasonCode } = classifyProveSettlement(outcome)
    if (reasonCode !== null) this.counts.set(reasonCode, (this.counts.get(reasonCode) ?? 0) + 1)
  }

  /** Codes more than one prove ended on, most frequent first (ties in code order). */
  repeated(): RejectClassCount[] {
    return [...this.counts]
      .filter(([, count]) => count > 1)
      .map(([code, count]) => ({ code, count }))
      .sort((a, b) => b.count - a.count || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0))
  }
}

/** The run ledger's brokered explore / floor sends and how many the target answered HTTP 403. */
export interface ForbiddenShare {
  readonly forbidden: number
  readonly sends: number
}

/**
 * ` status_403=<n>/<sends> (<pct>%)` once any brokered send was answered 403 (else empty): the raw share a Root reads
 * to see a persona / surface is mostly denied and pivot to unclaimed leads or another persona (Harness Law #3).
 */
export function renderForbiddenShare(s: ForbiddenShare): string {
  if (!(s.forbidden > 0) || !(s.sends > 0)) return ''
  return ` status_403=${s.forbidden}/${s.sends} (${Math.round((100 * s.forbidden) / s.sends)}%)`
}

/** An open frontier obligation's ledger outcome + attempt count (structural subset of `RootFrontierLead`). */
interface AttemptedLead {
  readonly outcome: string
  readonly attempts: number
}

/** Raw unexploited-runway facts of one `finish_scan` reply. */
export interface FinishLedgerFacts {
  /** Board seqs of `kovo-board lead` hand-offs no worker was spawned on since they were posted (board order). */
  readonly unclaimed: readonly number[]
  /** The open tier-0 frontier (`open` / `transient_error`). */
  readonly tier0Open: readonly AttemptedLead[]
  /** {@link ProveRejectTally.repeated}. */
  readonly repeated: readonly RejectClassCount[]
}

// kovo-cap: render:lane=root_finish_facts — board lead seqs / reject codes inlined per list; the rest render as
// `(+N more)` and count `root.finish_facts.<list>_truncated` (every lead stays on the board, every code in the tally).
const FINISH_FACTS_LISTED = 5

function renderListed(
  label: string,
  items: readonly string[],
  counter: (name: string) => void,
): string {
  const omitted = items.length - Math.min(FINISH_FACTS_LISTED, items.length)
  if (omitted > 0) counter(`root.finish_facts.${label}_truncated`)
  return (
    items.slice(0, FINISH_FACTS_LISTED).join(',') + (omitted === 0 ? '' : ` (+${omitted} more)`)
  )
}

/**
 * `[host facts] runway_unexploited: board_leads_unclaimed=<n> [#<seq>,..] tier0_open_rejected_agent_side=<n>
 * repeated_reject_classes=<code>:<n>,..|none`. `tier0_open_rejected_agent_side` counts open (not `transient_error`)
 * tier-0 obligations with attempts: every verdict on them classified `open` (a script / contract / setup error the
 * worker can fix) — a kernel refutation would have settled them off the frontier.
 */
export function renderFinishLedgerFacts(
  f: FinishLedgerFacts,
  counter: (name: string) => void,
): string {
  const leads = f.unclaimed.map(seq => `#${seq}`)
  const agentSide = f.tier0Open.filter(l => l.outcome === 'open' && l.attempts > 0).length
  const codes = f.repeated.map(c => `${c.code}:${c.count}`)
  const listedLeads =
    leads.length === 0 ? '' : ` [${renderListed('board_leads_unclaimed', leads, counter)}]`
  const listedCodes =
    codes.length === 0 ? 'none' : renderListed('repeated_reject_classes', codes, counter)
  return (
    `[host facts] runway_unexploited: board_leads_unclaimed=${leads.length}${listedLeads} ` +
    `tier0_open_rejected_agent_side=${agentSide} repeated_reject_classes=${listedCodes}`
  )
}
