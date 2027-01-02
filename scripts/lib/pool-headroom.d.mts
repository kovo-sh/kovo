/** Type surface for `pool-headroom.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export {
  GATE_JOB_KINDS,
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_GATE_FLOOR,
  MIN_HEADROOM,
  STANDARD_ADMISSION_RATIO,
} from './pool-headroom-limits.mts'
export { billedProfile, inflightWeight } from './pool-headroom-cost.mts'
/** Free share of one probed node (0..1 per resource) after its in-flight load. */
export declare function computeHeadroom(node: object): {
  freeCpuRatio: number
  freeRamRatio: number
  effectiveFreeRatio: number
  usableCores: number
}

/** Why a probed node takes no job of `prof` whatever its load; null: nothing speaks against it. */
export function admissionRefusal(node: object, prof: object): string | null
