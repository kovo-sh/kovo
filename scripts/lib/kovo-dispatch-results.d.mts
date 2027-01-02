/** Type surface for `kovo-dispatch-results.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { spawnSync } from 'node:child_process'
import type { CollectedRun } from './kovo-dispatch-merge-spawn.mts'
import type { PoolOpPorts } from './pool-op.mts'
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
  /** The repo holding `job.branch` (default: the job's worktree). */
  readonly repoRoot?: string
  readonly spawnSync?: typeof spawnSync
  readonly exists?: (path: string) => boolean
  /** The pool transport of a parked host (default: the production one). */
  readonly ports?: PoolOpPorts
}
export declare class KovoDispatchUsageError extends Error {}
export declare const ABORT_EXIT_CODE: number
export declare const MERGE_REMOTE_GATE: string
export declare function buildMergeCommand(branch: string): string[]
/** The `DONE` line and one `STREAM | MODE | ... | LOG` row per settled job. */
export declare function formatSummary(rows: readonly object[], exitCode: number): string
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
export { mergeFailureDetail } from './kovo-dispatch-merge-failure.mts'
export { MERGE_LOCK_TIMEOUT_MS } from './kovo-dispatch-merge-lock.mjs'
export declare const MERGE_LOCK_POLL_MS: number
/** One finished merge-stream child's row. */
export interface MergeStreamOutcome {
  readonly exit: number
  readonly line: string
  readonly status?: string
  readonly summary?: string
}
export declare function mergeStreamSpawnArgs(
  branch: string,
  opts: { readonly repoRoot: string; readonly env: Env; readonly say: Say },
): [
  file: string,
  args: string[],
  options: { cwd: string; env: NodeJS.ProcessEnv; encoding: 'utf8'; maxBuffer: number },
]
export declare function mergeStreamOutcome(
  branch: string,
  run: CollectedRun,
  opts: { readonly env: Env; readonly say: Say },
): MergeStreamOutcome
