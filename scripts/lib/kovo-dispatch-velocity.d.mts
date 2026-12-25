/** Type surface for `kovo-dispatch-velocity.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
/** One structured Opus-review finding (`normalizeOpusFinding`). */
export interface OpusFinding {
  readonly severity: string
  readonly ruleId: string
}
export declare const OPUS_REVIEW_REASON: 'opus-review'
export declare const MAX_OPUS_REVIEW_REPAIRS: number
export declare function p0Findings(list: readonly OpusFinding[]): OpusFinding[]
export declare function opusFindingsOf(row: object | null | undefined): readonly OpusFinding[]
export declare function buildOpusReviewRepairPrompt(
  branch: string,
  findings: readonly OpusFinding[],
  opts?: { readonly stream?: string; readonly rebaseNote?: string },
): string
