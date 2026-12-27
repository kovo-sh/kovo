/** Type surface for `dispatch-ops-mode.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare const OPS_MODE: 'ops'
export declare const OPS_TOOLS: string
export declare const OPS_OPENCODE_DIRECTIVE: string
export declare function opsClaudeModeArgs(): string[]
export declare const OUT_OF_REPO_HANDOFF_MODES: readonly string[]
export declare function opsLocalPin(o: {
  readonly pool: string | undefined
  readonly localEnabled: boolean
}): string | null
/** The `--dry-run` plan fields an ops job adds. */
export interface OpsJobPlanFields {
  readonly node?: 'local' | 'remote'
  readonly offloadReason?: string
  readonly tools?: string
  readonly worktree?: false
}
export declare function opsJobPlanFields(
  job: { readonly mode: string },
  opts?: { readonly offloaded?: boolean },
): OpsJobPlanFields
export declare function opsFlagConflict(opts: {
  readonly jobs: readonly {
    readonly stream: string
    readonly mode: string
    readonly kernelReview?: boolean
    readonly allowKernel?: boolean
  }[]
  readonly autoMerge?: boolean
  readonly preflightReview?: boolean
  readonly kernelReview?: boolean
  readonly allowKernel?: boolean
  readonly targetBranch?: string | null
}): string | null
