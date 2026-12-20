/** Type surface for `worker-registry.mjs` consumed by typed callers (run-batch-failover-registry.mts). */
type Env = Readonly<Record<string, string | undefined>>
export type WorkerRow = Readonly<Record<string, unknown>>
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
