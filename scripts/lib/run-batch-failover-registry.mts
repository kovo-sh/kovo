/**
 * Worker-registry row for a remote job run-batch relaunched on a sibling node after an infra exit (REMOTE_NODE_LOST /
 * launch_failed, exit 75; run-batch `retryElsewhere`).
 *
 * A remote job's own row lives on the node that runs it (worker-exec -> dispatch-worker `registerWorkerStart`). Once
 * node A is lost, that row is unreachable and nothing on this host says the job still runs: run-batch is the only
 * process that knows it moved. So the relaunch writes ONE row into this host's `worker-registry.json` the moment the
 * sibling's remote-exec spawns, and owns it until that process ends:
 *
 *   relaunched(job, from, to)  replace-upsert `{ status: 'running', node, nodeHost, pid, owner, relaunchCount,
 *                              failoverFrom, ... }`; `pid` / `owner` are the local remote-exec process holding the
 *                              relaunch, so a run-batch that dies without settling leaves a dead-pid row that
 *                              `reconcileRegistry` marks `exited (stale pid)` (never a ghost `running` row).
 *   settle(job, exitCode)      finalize it (`registryExitStatus`: done / handoff / failed) under `ownerPid`.
 *   close(exitCode)            finalize every unsettled row: run-batch's SIGINT / SIGTERM teardown kills the jobs
 *                              without a per-job end.
 *
 * Best effort like every registry writer: a registry fault is logged and never blocks or fails the batch.
 */
import { bootIdentity } from './boot-safe-lock.mts'
import {
  registryExitStatus,
  upsertWorkerRegistry,
  workerRegistryEnabled,
  workerRegistryPath,
} from './worker-registry.mjs'

type Env = Readonly<Record<string, string | undefined>>

export interface FailoverJob {
  readonly name: string
  readonly state: string
  readonly kind?: string
  readonly remoteBranch?: string
  readonly child?: { readonly pid?: number | undefined } | null
}

export interface FailoverNode {
  readonly name: string
  readonly host?: string | null
}

export interface FailoverRegistry {
  relaunched(job: FailoverJob, from: FailoverNode, to: FailoverNode): void
  settle(job: FailoverJob, exitCode: number): void
  close(exitCode: number): void
}

interface LiveRow {
  readonly path: string
  readonly key: string
  readonly pid: number
  readonly relaunchCount: number
}

/** The row key a remote worktree's own row uses (`workerRegistryKey`): the target stream, else the job name. */
export function failoverRegistryKey(job: Pick<FailoverJob, 'name' | 'remoteBranch'>): string {
  const branch = (job.remoteBranch ?? '').trim()
  return branch ? branch.replace(/^agents\//, '') : job.name
}

export function createFailoverRegistry({
  env,
  stderr,
  now = Date.now,
}: {
  env: Env
  stderr: { write(text: string): unknown }
  now?: () => number
}): FailoverRegistry {
  const live = new Map<FailoverJob, LiveRow>() // run-scoped: settle / close delete every entry
  const skipped = (what: string, err: unknown) =>
    stderr.write(
      `[run-batch] worker registry failover ${what} skipped: ${(err as Error)?.message ?? err}\n`,
    )
  const finalize = (job: FailoverJob, row: LiveRow, exitCode: number) => {
    live.delete(job)
    try {
      const at = now()
      const patch = {
        status: registryExitStatus(exitCode),
        exitCode,
        finishedAt: new Date(at).toISOString(),
      }
      const done = upsertWorkerRegistry(row.path, row.key, patch, { now: at, ownerPid: row.pid })
      if (!done)
        stderr.write(
          `[run-batch] worker registry failover exit skipped: row ${row.key} owned by another pid\n`,
        )
    } catch (err) {
      skipped('exit', err)
    }
  }
  return {
    relaunched(job, from, to) {
      const pid = job.child?.pid
      // A relaunch whose spawn / log open failed already ended (state done): there is no live job to show.
      if (!workerRegistryEnabled(env) || job.state !== 'running' || !Number.isInteger(pid)) return
      const prev = live.get(job)
      const row: LiveRow = {
        path: workerRegistryPath(env),
        key: failoverRegistryKey(job),
        pid: pid as number,
        relaunchCount: (prev?.relaunchCount ?? 0) + 1,
      }
      try {
        const at = now()
        const startedAt = new Date(at).toISOString()
        upsertWorkerRegistry(
          row.path,
          row.key,
          {
            stream: row.key,
            job: job.name,
            kind: job.kind ?? null,
            branch: job.remoteBranch ?? null,
            node: to.name,
            nodeHost: to.host ?? to.name,
            pid: row.pid,
            owner: bootIdentity(row.pid),
            status: 'running',
            relaunchCount: row.relaunchCount,
            failoverFrom: from.name,
            startedAt,
            exitCode: null,
            finishedAt: null,
          },
          { now: at, replace: true },
        )
        live.set(job, row)
      } catch (err) {
        skipped('start', err)
      }
    },
    settle(job, exitCode) {
      const row = live.get(job)
      if (row) finalize(job, row, exitCode)
    },
    close(exitCode) {
      for (const [job, row] of [...live]) finalize(job, row, exitCode)
    },
  }
}
