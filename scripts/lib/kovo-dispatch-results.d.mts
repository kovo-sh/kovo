/** Type surface for `kovo-dispatch-results.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { spawnSync } from 'node:child_process'
type Env = Readonly<Record<string, string | undefined>>
type Say = (line: string) => void
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }
export interface PreGateOxfmtResult {
  readonly fixed: boolean
  readonly reason: string | null
  readonly files?: readonly string[]
  readonly legacy?: number
}
export interface PreGateOxfmtJob {
  readonly stream: string
  readonly mode: string
  readonly branch: string | null
  readonly localWorktree?: string | null
}
export interface PreGateOxfmtDeps {
  readonly env?: Env
  readonly say?: Say
  readonly git?: Git
  readonly base?: string
  readonly spawnSync?: typeof spawnSync
  readonly exists?: (path: string) => boolean
}
export declare class KovoDispatchUsageError extends Error {}
export declare const ABORT_EXIT_CODE: number
export declare const MERGE_REMOTE_GATE: string
export declare function buildMergeCommand(branch: string): string[]
export declare function finalExitCode(exits: readonly number[]): number
export declare function readOr<F extends string | null>(
  path: string | null | undefined,
  fallback: F,
): string | F
export declare function statusForExit(exit: number): string
export declare function runJobDone(
  argv: readonly string[],
  deps?: Readonly<Record<string, unknown>>,
): Promise<number>
export declare function runMergeStream(
  branch: string,
  opts: {
    readonly repoRoot: string
    readonly env: Env
    readonly spawnSync?: typeof spawnSync | undefined
    readonly say?: Say
    readonly label?: string
  },
): { readonly exit: number; readonly line?: string }
export declare function runPreGateOxfmtAll(
  job: PreGateOxfmtJob,
  deps?: PreGateOxfmtDeps,
): PreGateOxfmtResult
