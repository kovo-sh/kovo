/** Type surface for `run-batch.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { HeadroomSpill } from './lib/codex-headroom-spill.mts'
/** One job of a batch (`jobs` of `runBatch`). */
export interface BatchJobSpec {
  readonly name: string
  readonly cmd: string
  readonly cwd?: string
  readonly kind?: string
  readonly nodes?: readonly string[]
  readonly spill?: HeadroomSpill
}
/** One finished batch job (`exit` null: it never ran to an exit code). */
export type BatchJobResult = {
  readonly name: string
  readonly exit: number | null
  readonly node?: string | null
  readonly logPath: string
  readonly tail?: string
  readonly endedAt?: number
}
export interface RunBatchOptions {
  readonly jobs: readonly BatchJobSpec[]
  readonly maxParallel: number
  readonly failFast: boolean
  readonly keepRunning: boolean
  readonly logDir: string | undefined
  readonly onJobDone: string | undefined
  readonly jobTimeoutSec: number | undefined
  readonly pool: string
  readonly jobKind: string
}
export declare const MAX_JOB_TIMEOUT_SEC: number
export declare const TIMEOUT_EXIT_CODE: number
export declare const POOL_UNAVAILABLE_EXIT_CODE: number
export declare function poolOffByEnv(env: Readonly<Record<string, string | undefined>>): boolean
export declare function runBatch(
  opts: RunBatchOptions,
  deps?: Readonly<Record<string, unknown>>,
): Promise<{ readonly jobs: readonly BatchJobResult[] }>
