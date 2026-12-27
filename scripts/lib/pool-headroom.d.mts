/** Type surface for `pool-headroom.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { BilledJobProfile, JobProfile } from './pool-profiles.mjs'
export declare const MIN_HEADROOM: number
export declare const GATE_JOB_KINDS: readonly string[]
export declare const STANDARD_ADMISSION_RATIO: number
export declare const GATE_PRIORITY_ADMISSION_RATIO: number
export declare const HEADLESS_GATE_FLOOR: {
  readonly ratio: number
  readonly cores: number
  readonly ramGb: number
}
/** The placement cost model of one job profile (`kind` = its JOB_PROFILES name). */
export declare function billedProfile(prof: JobProfile, kind: string): BilledJobProfile
/** Weight of an in-flight job's predicted cost at `ageMs` (full, then fading to `residual`). */
export declare function inflightWeight(
  ageMs: number,
  opts?: { readonly rampMs?: number; readonly residual?: number },
): number
/** Free share of one probed node (0..1 per resource) after its in-flight load. */
export declare function computeHeadroom(node: object): {
  freeCpuRatio: number
  freeRamRatio: number
  effectiveFreeRatio: number
  usableCores: number
}
