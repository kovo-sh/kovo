/**
 * Gate-lane hint (SPEEDUP-TRACKS d / Track D2). One FULL member makes its whole merge batch FULL (one plan per
 * base+tip), so a narrow branch batched beside a full-suite branch inherits the full suite's wall time and flakes.
 * The enqueue records the ticket's gate lane as a HINT: `full` when worker-gate.sh `--print-plan` (branch vs main,
 * the same tip-checkout run as the docs-lane classifier, merge-batch-docs-lane.mts `classifyDocsLane`) runs the fast
 * suite in full, else `scoped` (a `scoped` or `skip` fast suite). The gate still plans the real batch tip; the hint
 * only steers `composeClaim` (merge-train-priority.mts) toward lane-homogeneous claims.
 *
 * Same shape as the kernel / non-kernel fast lane: inside a claim's lead, scoped tickets go first; after
 * NON_KERNEL_SWEEP_LIMIT consecutive claims that passed over a ready FULL ticket, the FULL tickets lead
 * (`consecutiveFullSweeps` on the queue file). A ticket without a hint (enqueued before the hint, by a path that does
 * not classify, or unclassifiable) behaves as today: it rides either class and never forces a split.
 *
 * A ticket whose landing runs a live-Docker suite rides with the others: the suite runs in the landing step of its batch,
 * and when it gives no pass merge-batch takes such members out and lands the rest together (merge-batch-settle-red.mts).
 */

/** A ticket's gate lane hint: `full` = the full fast suite, `scoped` = a scoped (or skipped) fast suite. */
export type GateLaneHint = 'full' | 'scoped'

type GateHinted = { readonly gateLane?: unknown }

/** The hint of one `--print-plan` plan (`fastTestMode` of its JSON); null when the plan is absent or off-contract. */
export function gateLaneHintOfPlan(
  plan: { readonly fastTestMode: unknown } | null,
): GateLaneHint | null {
  const mode = plan?.fastTestMode
  if (mode === 'full') return 'full'
  return mode === 'scoped' || mode === 'skip' ? 'scoped' : null
}

/** A ticket's recorded hint (null when absent); an illegal value fails closed (a corrupt queue never guesses). */
export function ticketGateLane(e: GateHinted): GateLaneHint | null {
  const h = e.gateLane
  if (h === undefined || h === null) return null
  if (h === 'full' || h === 'scoped') return h
  throw new Error(`merge-train ticket has an illegal gateLane '${String(h)}'`)
}

/**
 * Claim order of a claim's `lead` under the gate-lane split: when it holds both FULL and scoped tickets, the scoped
 * ones (and unhinted ones) lead unless `fullStarved`, then the FULL ones (and unhinted ones) do. A lead holding at
 * most one hinted class is unchanged, so it never empties.
 */
export function gateLaneOrder<T extends GateHinted>(
  lead: readonly T[],
  fullStarved: boolean,
): readonly T[] {
  const hints = lead.map(ticketGateLane)
  if (!hints.includes('full') || !hints.includes('scoped')) return lead
  const passedOver: GateLaneHint = fullStarved ? 'scoped' : 'full'
  return lead.filter((_, i) => hints[i] !== passedOver)
}

/** Admits, ticket by ticket, the ones that may share a claim: the first admitted one with a gate lane sets the claim's. */
export function claimMates(): (e: GateHinted) => boolean {
  let lane: GateLaneHint | null = null
  return e => {
    const l = ticketGateLane(e)
    if (l !== null && lane !== null && l !== lane) return false
    lane ??= l
    return true
  }
}

/** The `tickets` one claim may hold together: one gate lane, the first hinted ticket's (the first ticket always stays). */
export function sameGateLane<T extends GateHinted>(tickets: readonly T[]): readonly T[] {
  return tickets.filter(claimMates())
}

/** Counter after claiming `claimed` (non-empty) from the lane's `picked`: 0 on a FULL claim, +1 when one waited. */
export function nextFullSweeps(
  prev: number,
  picked: readonly GateHinted[],
  claimed: readonly GateHinted[],
): number {
  const full = (e: GateHinted) => ticketGateLane(e) === 'full'
  if (claimed.some(full)) return 0
  return picked.some(full) ? prev + 1 : prev
}

/** `consecutiveFullSweeps` recorded on the queue file (0 when absent: queues written before the hint). */
export function queueFullSweeps(q: { readonly consecutiveFullSweeps?: unknown }): number {
  const n = q.consecutiveFullSweeps
  if (n === undefined) return 0
  if (Number.isSafeInteger(n) && (n as number) >= 0) return n as number
  throw new Error(`merge-train queue has an illegal consecutiveFullSweeps '${String(n)}'`)
}

/** Claim log suffix: ` gate_lane=<full|scoped|-> full_sweeps=<n>` (`-`: no claimed ticket carries a hint). */
export function gateLaneClaimTag(claimed: readonly GateHinted[], fullSweeps: number): string {
  const lane = claimed.map(ticketGateLane).find(h => h !== null) ?? '-'
  return ` gate_lane=${lane} full_sweeps=${fullSweeps}`
}
