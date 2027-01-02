/** Type surface for `kovo-dispatch-helpers.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { TrackedIndex } from './dispatch-preflight.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
export declare function targetBranchProblem(ref: unknown): string | null
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }
/** A cited file close to the single-read line limit. */
export interface TightFile {
  readonly path: string
  readonly lines: number
}
export declare function applyFileSizePreflight(
  prompt: string,
  opts: {
    readonly tracked: TrackedIndex
    readonly lineCount: (rel: string) => number | null
  },
): { readonly prompt: string; readonly tight: readonly TightFile[] }
export declare function repoLineCounter(repoRoot: string): (rel: string) => number | null
export declare function targetLockDir(commonDir: string, ref: string): string
export declare function buildPromoteCommand(ref: string): string[]
export declare function ensureTargetBranch(o: {
  readonly repoRoot: string
  readonly ref: string
  readonly git: Git
}): {
  readonly ok: boolean
  readonly created: boolean
  readonly sha: string | null
  readonly note: string
}
/** One integration-branch landing (`status`: merged | fast-forward | noop | conflict | not-ff | head-moved | failed). */
export interface TargetMergeResult {
  readonly exit: number
  readonly status: string
  readonly line: string
  readonly sha?: string
}
export declare function fastMergeOntoTarget(o: {
  readonly repoRoot: string
  readonly target: string
  readonly branch: string
  readonly head: string
  readonly git: Git
  readonly targetWorktree?: string | null
  readonly isDirty?: (worktree: string) => boolean
}): TargetMergeResult
export declare function recordCooldownLease(o: {
  readonly node: string
  readonly jobKind: string | undefined
  readonly registry: readonly PoolNodeConfig[] | undefined
  readonly env: Readonly<Record<string, string | undefined>>
  readonly stderr: { write(s: string): unknown }
}): { readonly ttlMs: number } | null
export declare function retryPlacementLadder(o: {
  readonly node: string | null | undefined
  readonly pool: string
  readonly registry: readonly PoolNodeConfig[]
  readonly localDisabled: boolean
}): readonly { readonly pool: 'local' | 'remote'; readonly nodes: readonly string[] }[]
