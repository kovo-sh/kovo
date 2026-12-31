/** Type surface for `dispatch-codex.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { splitLocalCliPlan } from './dispatch-agy.mts'
import type { WorkerRunResult } from '../dispatch-worker.mjs'
import type { PoolNodeConfig } from './pool-registry.mts'
type Env = Readonly<Record<string, string | undefined>>
/** Where a codex job runs (`placeCodexJob`; null for a non-codex model). */
export type CodexJobPlacement =
  | { readonly kind: 'local'; readonly reason: string }
  | { readonly kind: 'remote'; readonly nodes: readonly string[]; readonly reason: string }
  | { readonly kind: 'refused'; readonly code: string; readonly reason: string }
interface ResolvedCodexModel {
  readonly model: string
  readonly serviceTier: string | null
  readonly reasoningEffort: string
  readonly daybreak: boolean
}
/** The `--dry-run` plan fields a codex job adds (they replace the Claude ones). */
interface CodexJobPlanFields {
  readonly backend?: 'codex'
  readonly claudeModel?: null
  readonly expectedModel?: string
  readonly serviceTier?: string | null
  readonly reasoningEffort?: string
  readonly daybreak?: boolean
  readonly codexArgv?: readonly string[]
  readonly worker?: {
    readonly script: string
    readonly bin: string
    readonly argv: readonly string[]
    readonly prompt: string
    readonly sandbox: string
    readonly commit?: string
  }
}
export declare const CODEX_BACKEND: 'codex'
export declare const CODEX_AUTH_MISSING: 'CODEX_AUTH_MISSING'
export declare const CODEX_MODEL_ALIASES: readonly string[]
export declare function isCodexModel(model: unknown): boolean
export declare function resolveCodexModel(
  model: unknown,
  serviceTier?: string | null,
  opts?: { readonly UsageError?: new (message: string) => Error },
): ResolvedCodexModel | null
export declare function codexJobPlanFields(
  job: { readonly model: string; readonly mode: string; readonly serviceTier?: string },
  opts: { readonly cwd: string; readonly env?: Env },
): CodexJobPlanFields
export declare const CODEX_NICE_LEVEL: number
export declare function runCodexWorker(o: {
  readonly mode: string
  readonly model: string
  readonly stream: string
  readonly serviceTier?: string
  readonly worktree: string
  readonly prompt: string
  readonly env: Env
  readonly signal: AbortSignal
  readonly spawnImpl?: unknown
}): Promise<WorkerRunResult>
export declare function formatCodexDone(res: object, opts: { readonly mode: string }): string
/** The nodes of a split batch (null: no attested node is left; undefined: run-batch's own registry). */
export declare function codexBatchPoolNodes(
  jobs: readonly object[],
  poolNodes: PoolNodeConfig[] | undefined,
  registry: () => PoolNodeConfig[],
): PoolNodeConfig[] | null | undefined
export declare function codexPlacementLine(job: object, requestedPool: string): string | null
export declare function placeCodexJob(
  model: string,
  at: {
    readonly pool: string
    readonly registry: () => readonly PoolNodeConfig[]
    readonly env: Env
  },
): CodexJobPlacement | null
/** One batch per remote codex job, then `splitRest`'s parts; every part is a copy of `plan` with fewer jobs. */
export declare function splitCodexRemotePlan<P extends { readonly jobs: readonly object[] }>(
  plan: P,
  splitRest: typeof splitLocalCliPlan,
): P[]
export declare function codexLocalEnv(env: Env): Record<string, string | undefined>
