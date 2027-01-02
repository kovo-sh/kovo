/** Type surface for `worker-registry.mjs` consumed by typed callers (run-batch-failover-registry.mts). */
type Env = Readonly<Record<string, string | undefined>>
export type WorkerRow = Readonly<Record<string, unknown>>
export declare const HANDOFF_EXIT_CODE: 42
export declare function workerStreamName(env?: Env): string | null
export declare function workerLogLabel(o: {
  readonly mode: string | undefined
  readonly branch: string | null
  readonly stream: string | null
}): string | null
export declare function workerRegistryPath(env?: Env): string
export declare function workerRegistryEnabled(env?: Env): boolean
export declare function registryExitStatus(
  exitCode: number,
  action?: 'oom',
): 'oom' | 'done' | 'handoff' | 'failed'
export declare function upsertWorkerRegistry(
  path: string,
  key: string,
  patch: WorkerRow,
  opts?: {
    now?: number
    isAlive?: (pid: unknown, owner: unknown) => boolean
    ownerPid?: number
    replace?: boolean
  },
): WorkerRow | null
export declare const WORKER_SELF_CHECK_STREAM_ENV: 'KOVO_WORKER_STREAM'
export declare const WORKER_STREAM_ENV: 'KOVO_JOB_STREAM'
