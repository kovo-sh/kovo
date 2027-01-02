/** Type surface for `worker-memcap.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { SpawnSyncReturns } from 'node:child_process'
type Env = Readonly<Record<string, string | undefined>>
export declare const WORKERS_SLICE: string
export declare const HIGH_RAM_HOST_BYTES: number
export declare const DEFAULT_WORKER_MEM_MAX: string
export declare const HIGH_RAM_WORKER_MEM_MAX: string
export declare const UNIT_PREFIX: string
export declare const MEM_TIERS: readonly string[]
export declare const OOM_EXIT_CODE: 137
/** The resolved per-worker cap. */
export interface MemCapConfig {
  readonly enabled: boolean
  readonly reason: string | null
  readonly memMax: string
  readonly memMaxBytes: number | null
  readonly source: string
  readonly memTier: string
  readonly slice: string
  readonly sliceMax: string | null
  readonly sliceMaxBytes: number | null
}
/** The slice of a `createMemCap()` handle the dry-run plan reads. */
export interface MemCap {
  readonly config: MemCapConfig
  readonly enabled: boolean
  readonly reason: string | null
  readonly probe: { readonly sliceNeedsSet?: boolean } | null
  unitFor(role?: string): string
}
export declare function resolveDefaultWorkerMemMax(totalMemBytes: number | undefined): string
export declare function parseMemSize(value: unknown): number | null
export declare function resolveMemCapConfig(
  flags?: { readonly memTier?: string | undefined },
  env?: Env,
): MemCapConfig
export declare function buildScopeArgs(o: {
  readonly unit: string
  readonly config: MemCapConfig
  readonly command: string
  readonly args?: readonly string[]
}): string[]
/** One system call, `spawnSync` shape. */
export declare function makeSystemRunner(
  env?: Env,
): (cmd: string, args: readonly string[]) => SpawnSyncReturns<string>
export declare function wrapInvocation<
  I extends { readonly command: string; readonly args: readonly string[]; readonly env: Env },
>(
  inv: I,
  o: { readonly unit: string; readonly config: Pick<MemCapConfig, 'slice' | 'memMaxBytes'> },
): Omit<I, 'command' | 'args' | 'env'> & {
  readonly command: string
  readonly args: string[]
  readonly env: Record<string, string | undefined>
}
type Invocation = {
  readonly command: string
  readonly args: readonly string[]
  readonly env: Env
}
/** A wrapped child's unit; `finish` stops its tracker. */
export interface MemCapScope {
  readonly unit: string
  /** `oomKills`: processes of the scope the kernel killed at its cap, as far as sampled. */
  readonly tracker: { start(): void; readonly oomKills: number }
}
/** What `createMemCap()` returns: the plan's view plus the wrap / finish pair around one child. */
export interface MemCapController extends MemCap {
  wrap(
    inv: Invocation,
    role?: string,
  ): {
    readonly inv: { command: string; args: string[]; env: Record<string, string | undefined> }
    readonly scope: MemCapScope | null
  }
  finish(
    scope: MemCapScope | null,
    exit: { readonly exitCode: number | null; readonly signal: NodeJS.Signals | null },
  ): { readonly oom: boolean; readonly evidence: string | null }
}
export declare function createMemCap(o: {
  readonly config: MemCapConfig
  readonly env: Env
  readonly run: (cmd: string, args: readonly string[]) => SpawnSyncReturns<string>
  readonly worktree: string
  readonly apply: boolean
  readonly cgroupRoot?: string | undefined
}): MemCapController
