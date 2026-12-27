/** Type surface for `kovo-dispatch-kernel-guard.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export type KernelGuardResult =
  | { readonly ok: true; readonly skipped?: true; readonly kernelFiles?: readonly string[] }
  | {
      readonly ok: false
      readonly detail: string
      readonly reason: string
      readonly kernelFiles?: readonly string[]
    }
export function runKernelGuardedPreMerge<J extends object, D extends object>(
  job: J,
  deps: D,
  chain: (job: J, deps: D) => KernelGuardResult,
): KernelGuardResult
/** `premergeCtx` with the kernel guard's fields: the seam always on for implement, the opt-in and the lease scope. */
export declare function kernelGuardJobCtx<C extends { readonly kernelReview: boolean }>(
  planJob: {
    readonly mode: string
    readonly allowKernel?: boolean
    readonly kernelReview?: boolean
    readonly lease?: readonly string[] | null
  },
  premergeCtx: C,
): C & { readonly allowKernel: boolean; readonly lease: readonly string[] | null }
/** Whether the branch's own changes touch kernel files (an unknown scope does). */
export declare function branchKernelScope(at: {
  readonly repoRoot: string
  readonly branch: string
  readonly baseSha: string | null | undefined
  readonly say: (line: string) => void
}): { readonly touchesKernel: boolean }
