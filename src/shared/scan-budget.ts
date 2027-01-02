/** What a scan needs at the least to do its work with the model it would run on. An estimate, never a limit. */
export interface LeastBudget {
  readonly model: string
  readonly usd: number
}

/** Rounded up, so that a budget of the amount shown is never itself too small. */
const aboutUsd = (usd: number): string => `about $${(Math.ceil(usd * 100) / 100).toFixed(2)}`

/** Says that `budgetUsd` is too small for a scan, and what it needs. `null`: it is enough, or the model has no price. */
export function budgetTooSmall(budgetUsd: number, least: LeastBudget | null): string | null {
  if (least === null || budgetUsd >= least.usd) return null
  return (
    `This budget of $${budgetUsd.toFixed(2)} is too small for ${least.model}: ` +
    `a scan needs ${aboutUsd(least.usd)} to do its work.`
  )
}

/** {@link budgetTooSmall}, said before a scan has spent anything. */
export function budgetWarning(budgetUsd: number, least: LeastBudget | null): string | null {
  const tooSmall = budgetTooSmall(budgetUsd, least)
  return tooSmall === null
    ? null
    : `${tooSmall} It will probably end without a result. It starts all the same if you want it.`
}
