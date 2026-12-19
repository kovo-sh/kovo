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
