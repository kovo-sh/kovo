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
export declare const SEAM_CONTRACT_PREAMBLE: string
export declare function rescueWipSubject(stream: string, exitCode: number): string
export declare function branchStartTip(
  repoRoot: string,
  branch: string | null,
  git?: (cwd: string, args: string[]) => { code: number; stdout: string },
): string | null
/** The brief with the seam checklist appended, or why it was left as is. */
export interface SeamPreambleResult {
  readonly prompt: string
  readonly applied: boolean
  readonly reason: string | null
}
export declare function withSeamContractPreamble(
  prompt: string,
  opts: { readonly mode: string; readonly disabled?: boolean; readonly maxBytes?: number },
): SeamPreambleResult
