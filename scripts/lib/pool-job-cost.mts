/**
 * pool-job-cost: the cores and memory one pick states for its own job (`pick --cores <n> --ram-gb <n>`), in place of the
 * job kind's profile (pool-profiles). The pick is judged by them and its lease books them; everything else about the kind
 * (class, `cpuFloor`, capabilities, lease time) stays. A caller that states a cost runs many such jobs at once, so
 * pool-scheduler `selectNode` also places it on the node with the fewest of them (`evenly`).
 *
 * Zero dependencies.
 */

export interface JobCost {
  readonly cores: number
  readonly ramGb: number
}

/** `cost` as arguments of `pool-scheduler.mjs pick`. */
export const costArgs = (cost: JobCost): string[] => [
  '--cores',
  String(cost.cores),
  '--ram-gb',
  String(cost.ramGb),
]

/** The cost a `pick` was given; undefined: none, the kind's profile holds. Throws on half a cost or a bad number. */
export function receivedJobCost(
  cores: string | undefined,
  ramGb: string | undefined,
): JobCost | undefined {
  if (cores === undefined && ramGb === undefined) return undefined
  if (cores === undefined || ramGb === undefined)
    throw new Error('--cores and --ram-gb go together')
  const cost = { cores: Number(cores), ramGb: Number(ramGb) }
  for (const n of Object.values(cost))
    if (!Number.isFinite(n) || n <= 0)
      throw new Error(`--cores / --ram-gb must be positive numbers (got "${cores}", "${ramGb}")`)
  return cost
}
