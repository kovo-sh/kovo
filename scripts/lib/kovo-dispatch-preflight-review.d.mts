/** Type surface for `kovo-dispatch-preflight-review.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { KernelGuardResult } from './kovo-dispatch-kernel-guard.mjs'
/** Plan-level `--preflight-review` wiring (`plan.premerge`; null when off). */
export interface PremergePlan {
  readonly reviewBase: string
  readonly gate: string
  readonly review: string
  readonly maxSelfRepair: number
  readonly note: string
}
/** The job-done ctx fields of the pre-merge lanes. */
export interface PremergeJobCtx {
  readonly kernelReview: boolean
  readonly kernelLane: boolean
  readonly kernelReviewMode?: string
  readonly preflightReview: boolean
  readonly targetPreflight?: boolean
  readonly noPreflightRepair?: true
  readonly reviewBase?: string
}
export type PreMergeOutcome =
  | { readonly kind: 'ok'; readonly head: string }
  | { readonly kind: 'skipped' }
  | {
      readonly kind: 'needs-review' | 'failed'
      readonly detail: string
      readonly reason: string
    }
export declare const PREFLIGHT_REVIEW_USAGE: string
export declare const PREMERGE_FLAGS: Readonly<Record<string, string>>
export declare const PREMERGE_HEAD_UNATTESTED: 'premerge-head-unattested'
export declare function premergePlan(opts: {
  readonly preflightReview?: boolean
  readonly targetBranch?: string | null
}): PremergePlan | null
export declare function premergeJobCtx(
  job: {
    readonly mode: string
    readonly kernelReview?: boolean
    readonly syncKernelReview?: boolean
    readonly targetMerge?: { readonly into: string }
  },
  premerge: PremergePlan | null,
  opts?: { readonly noPreflightRepair?: boolean },
): PremergeJobCtx
export declare function preMergeSeamResult(outcome: PreMergeOutcome): KernelGuardResult
export declare function runPreMergeChain(job: object, deps: object): PreMergeOutcome
