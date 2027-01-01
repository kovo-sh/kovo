/**
 * How two Proof-GT replays of the same cases differ: the one rule for a lost real finding, used by
 * `scripts/proof-gt-replay.mts --baseline` and by the pre-enqueue guard (pre-enqueue-proof-gt-replay.mts), which
 * compares main's `--json` report with the merged tree's. Dependency-free: the guard never loads the kernel's types.
 */
/** The ONE replay-report schema: `proof-gt-replay --baseline`, the post-land hook, and the falsifiers all pin it. */
export const PROOF_GT_REPORT_SCHEMA = 'proof_gt_replay_report_v2'

export interface ReplayedCase {
  readonly caseId: string
  readonly isDecoy: boolean
  readonly confirmed: boolean
}

export interface CaseDelta {
  readonly newlyUnlocked: readonly string[]
  /** Real findings confirmed before and not now. */
  readonly regressed: readonly string[]
  readonly newFpDecoys: readonly string[]
}

/** `rows` against an earlier replay's `confirmed` by case id (a case it does not list was not confirmed). */
export function caseDelta(
  before: ReadonlyMap<string, boolean>,
  rows: readonly ReplayedCase[],
): CaseDelta {
  const was = (r: ReplayedCase): boolean => before.get(r.caseId) === true
  const ids = (keep: (r: ReplayedCase) => boolean): string[] => rows.filter(keep).map(r => r.caseId)
  return {
    newlyUnlocked: ids(r => !r.isDecoy && r.confirmed && !was(r)),
    regressed: ids(r => !r.isDecoy && !r.confirmed && was(r)),
    newFpDecoys: ids(r => r.isDecoy && r.confirmed && !was(r)),
  }
}

/** The cases of a `--json` report over exactly the bundle `bundleSha256`; throws on any other document. */
export function replayedCases(text: string, bundleSha256: string): readonly ReplayedCase[] {
  const d = JSON.parse(text) as { schema?: unknown; bundleSha256?: unknown; cases?: unknown } | null
  if (d?.schema !== PROOF_GT_REPORT_SCHEMA || !Array.isArray(d.cases))
    throw new Error(`not a ${PROOF_GT_REPORT_SCHEMA} report`)
  if (d.bundleSha256 !== bundleSha256)
    throw new Error(`replayed bundle ${String(d.bundleSha256)}, not the pinned ${bundleSha256}`)
  return (d.cases as (Partial<Record<keyof ReplayedCase, unknown>> | null)[]).map(c => {
    const { caseId, isDecoy, confirmed } = c ?? {}
    if (
      typeof caseId !== 'string' ||
      typeof isDecoy !== 'boolean' ||
      typeof confirmed !== 'boolean'
    )
      throw new Error('malformed case row')
    return { caseId, isDecoy, confirmed }
  })
}
