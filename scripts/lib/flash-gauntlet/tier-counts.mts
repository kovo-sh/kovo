/**
 * Per-cell Tier 1 / 2 / 3 counts of the flash gauntlet (`scripts/flash-gauntlet.mts`), read from the `tierCounts` a scan
 * writes to its `summary.json`. Tier 2 Live Verified gates like Tier 1 Proved (`gate.mts`); Tier 3 Source-Evidenced is
 * advisory: it is shown next to them and never changes recall, the clean-twin FP count or the gate.
 */
import { z } from 'zod'
import type { CellTierCounts, GauntletCell } from './types.mts'

const COUNT = z.number().int().nonnegative()
const TIER_COUNTS = z.object({
  tier1Proved: COUNT,
  tier2LiveVerified: COUNT,
  tier3SourceEvidenced: COUNT,
})

/** `null` when the summary names no complete tier counts (an older `--kovo-cli`): unknown, never a fake 0. */
export function parseTierCounts(raw: unknown): CellTierCounts | null {
  const parsed = TIER_COUNTS.safeParse(raw)
  return parsed.success ? parsed.data : null
}

/** One `report.md` tier cell: `-` when no scan produced a verdict, `?` for a count the scan did not report. */
export function tierText(c: GauntletCell | undefined): string {
  if (c === undefined || c.topology === null || c.outcome.kind === 'inconclusive') return '-'
  const { confirmed, tierCounts } = c.outcome.value
  if (tierCounts === null) return `T1 ${confirmed} · T2 ? · T3 ?`
  const { tier1Proved, tier2LiveVerified, tier3SourceEvidenced } = tierCounts
  return `T1 ${tier1Proved} · T2 ${tier2LiveVerified} · T3 ${tier3SourceEvidenced}`
}
