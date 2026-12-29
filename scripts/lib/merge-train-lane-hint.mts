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
 * Docker side (DOCKER-BATCHES a): a ticket `needsDocker` when its own diff makes the landing run a live-Docker suite
 * (merge-train-git-facts.mts `branchLaneFacts`). One such member puts its whole batch behind that suite, and a red or
 * hung one gates every member again: four batches in one morning, half of one batch's members with no Docker suite of
 * their own (2026-12-29). So a claim holds one side only, its lead ticket's (`sameLaneAndDocker`); a ticket without the
 * fact rides either.
 * No sweep counter guards the side left behind. Unlike the kernel and FULL classes, neither side is ever preferred: the
 * lead is the oldest ticket of its lane and class, so a waiting ticket is passed over only by the older ones, and the
 * lane rotation and the age boost carry it up from a lower lane as they do any ticket.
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

type DockerHinted = { readonly needsDocker?: unknown }

/** A ticket's recorded Docker side (null when unknown); an illegal value fails closed like `ticketGateLane`. */
export function ticketNeedsDocker(e: DockerHinted): boolean | null {
  const n = e.needsDocker
  if (n === undefined || n === null) return null
  if (typeof n === 'boolean') return n
  throw new Error(`merge-train ticket has an illegal needsDocker '${String(n)}'`)
}

/**
 * Admits, ticket by ticket, the ones that may share a claim: the first admitted ticket with a gate lane sets the claim's
 * lane, the first with a Docker side its side, and a later one of the other lane or side is refused.
 */
export function claimMates(): (e: GateHinted & DockerHinted) => boolean {
  let lane: GateLaneHint | null = null
  let docker: boolean | null = null
  return e => {
    const [l, d] = [ticketGateLane(e), ticketNeedsDocker(e)]
    if (
      (l !== null && lane !== null && l !== lane) ||
      (d !== null && docker !== null && d !== docker)
    )
      return false
    lane ??= l
    docker ??= d
    return true
  }
}

/** The `tickets` one claim may hold together: one gate lane and one Docker side, the first ticket's (it always stays). */
export function sameLaneAndDocker<T extends GateHinted & DockerHinted>(
  tickets: readonly T[],
): readonly T[] {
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

/** Claim log suffix: ` gate_lane=<full|scoped|-> full_sweeps=<n> docker=<yes|no|->` (`-`: no claimed ticket carries it). */
export function gateLaneClaimTag(
  claimed: readonly (GateHinted & DockerHinted)[],
  fullSweeps: number,
): string {
  const lane = claimed.map(ticketGateLane).find(h => h !== null) ?? '-'
  const docker = claimed.map(ticketNeedsDocker).find(n => n !== null)
  const side = docker === undefined ? '-' : docker ? 'yes' : 'no'
  return ` gate_lane=${lane} full_sweeps=${fullSweeps} docker=${side}`
}
