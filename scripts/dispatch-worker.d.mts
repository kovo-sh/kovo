/** Type surface for `dispatch-worker.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
type Env = Readonly<Record<string, string | undefined>>
/** A started worker's registry row (null: the registry is disabled or the row was not written). */
export type WorkerHandle = object | null
/** The settled worker run. `text` / `threadId` are the local-CLI backends' fields (absent on a Claude run). */
export interface WorkerRunResult {
  readonly exitCode: number
  readonly reason?: string | null
  readonly oom?: boolean
  readonly handoffPath?: string | null
  readonly logPath?: string | null
  readonly text?: string | null
  readonly threadId?: string | null
  readonly warnings?: readonly string[]
}
export interface WorkerRunDeps {
  readonly env: Env
  readonly stdout: { write(chunk: string): unknown }
  readonly stderr: { write(chunk: string): unknown }
  readonly signal: AbortSignal
  readonly spawnImpl: unknown
  readonly onWorkerStart: (info: object) => void
}
export { buildClaudeInvocation, claudeWorkerLoadsHooks } from './lib/dispatch-worker-invocation.mts'
export { DEFAULT_EXPECTED_MODEL, RESEARCH_HANDOFF_DIRNAME } from './lib/dispatch-worker-options.mts'
export declare function registerWorkerStart(info: object): WorkerHandle
export declare function registerWorkerExit(
  handle: WorkerHandle,
  exitCode: number,
  opts?: { readonly oom?: boolean },
): void
export declare function runDispatch(
  argv: readonly string[],
  deps: WorkerRunDeps,
): Promise<WorkerRunResult>
