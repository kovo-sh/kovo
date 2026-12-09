/**
 * Worker shell for hosted runners (`arena-race`, `experiment-smoke`): `createKovoScanRuntime` serves
 * `sandbox.execBash` ONLY through a worker session's `shell_exec` (one path, no host-side shell). EVERY cell binds a
 * lazy worker shell (Harness Law 4: black-box and white-box cells share one toolchain): the first `shellExec` opens
 * ONE Docker worker session (`--network none --read-only`; a `--repo-dir` cell also mounts the staged `/repos`
 * snapshot, a black-box cell mounts no `/repos`) and every later call reuses it. Building it is free (cells that never
 * shell out start no container); a missing Docker worker image fails that call loudly (no source-blind fallback).
 * `workspaceSessions` opens one DEDICATED worker session per swarm workspace with its private scratch mounted at
 * `/kovo-scratch` (`createKovoScanRuntime({ workspaceSessions })` -> `rt.openWorkspace`); `close()` closes them all.
 */
import type {
  RuntimeShellSession,
  RuntimeWorkspaceSession,
  RuntimeWorkspaceSessions,
} from '../../src/server/app/kovo-scan-runtime-sandbox.ts'
import type {
  WorkerBackend,
  WorkerSession,
} from '../../src/server/runtime/sandbox/worker-backend.ts'
import { selectVerifierBackend } from '../benchmark-backend.ts'

export const HOSTED_REPO_SHELL_ASSIGNMENT_ID = 'hosted-repo-shell'

export interface HostedRepoShell {
  /** Passed to `createKovoScanRuntime({ shellSession })`; bound for every cell (black-box: no `/repos` mount). */
  readonly shellSession: RuntimeShellSession
  /** Passed to `createKovoScanRuntime({ workspaceSessions })`; bound for every cell (black-box: no `/repos` mount). */
  readonly workspaceSessions: RuntimeWorkspaceSessions
  /** Idempotent, never throws: aborts the session signal and closes the worker container (if one was opened). */
  close(): Promise<void>
}

type Opened = { readonly backend: WorkerBackend; readonly session: WorkerSession }

/** Bind the worker shell for one hosted cell; black-box cells (`repoDir === null`) open sessions without `/repos`. */
export function createHostedRepoShell(input: {
  readonly repoDir: string | null
  readonly runId: string
  readonly signal?: AbortSignal
}): HostedRepoShell {
  const { repoDir } = input
  const reposMount = repoDir !== null ? { reposDir: repoDir } : {}
  const controller = new AbortController()
  const onAbort = (): void => controller.abort(input.signal?.reason)
  if (input.signal?.aborted) onAbort()
  else input.signal?.addEventListener('abort', onAbort, { once: true })
  let opening: Promise<Opened> | null = null
  let closing: Promise<void> | null = null
  let backendOnce: Promise<WorkerBackend> | null = null
  const backend = (): Promise<WorkerBackend> =>
    (backendOnce ??= selectVerifierBackend('docker').then(selected => selected.backend))
  /** `close` of every still-open workspace session (idempotent wrappers). */
  const workspaces = new Set<() => Promise<void>>()
  let workspaceSeq = 0

  const open = async (): Promise<Opened> => {
    const selected = await backend()
    const session = await selected.openSession(HOSTED_REPO_SHELL_ASSIGNMENT_ID, controller.signal, {
      ...reposMount,
      runId: input.runId,
    })
    if (typeof session.shellExec !== 'function') {
      await session.close()
      throw new Error(
        'hosted repo shell: worker session lacks shell_exec (rebuild the worker image).',
      )
    }
    return { backend: selected, session }
  }

  const workspaceSessions: RuntimeWorkspaceSessions = {
    async open(mounts, signal): Promise<RuntimeWorkspaceSession> {
      if (closing !== null || controller.signal.aborted)
        throw new Error('hosted repo shell is closed.')
      const assignmentId = `${HOSTED_REPO_SHELL_ASSIGNMENT_ID}-ws-${workspaceSeq++}`
      const session = await (
        await backend()
      ).openSession(assignmentId, AbortSignal.any([signal, controller.signal]), {
        ...reposMount,
        runId: input.runId,
        ...mounts,
      })
      let closed: Promise<void> | null = null
      const closeSession = (): Promise<void> =>
        (closed ??= session.close().finally(() => workspaces.delete(closeSession)))
      if (closing !== null) {
        await closeSession()
        throw new Error('hosted repo shell is closed.')
      }
      workspaces.add(closeSession)
      return {
        ...(session.shellExec ? { shellExec: session.shellExec.bind(session) } : {}),
        close: closeSession,
      }
    },
  }

  const shellSession: RuntimeShellSession = {
    async shellExec(req, signal) {
      if (closing !== null || controller.signal.aborted)
        throw new Error('hosted repo shell is closed.')
      // An open failure is memoized: every later call fails the same way (no container retry storm).
      const { session } = await (opening ??= open())
      return session.shellExec!(req, AbortSignal.any([signal, controller.signal]))
    },
  }

  const close = (): Promise<void> =>
    (closing ??= (async () => {
      input.signal?.removeEventListener('abort', onAbort)
      controller.abort(new Error('hosted repo shell closed'))
      const opened = await opening?.catch(() => null)
      const openWorkspaces = [...workspaces]
      for (const r of await Promise.allSettled(
        openWorkspaces.map(closeWorkspace => closeWorkspace()),
      )) {
        if (r.status === 'rejected') {
          const msg = r.reason instanceof Error ? r.reason.message : String(r.reason)
          console.error(`hosted repo workspace close failed: ${msg}`)
        }
      }
      if (!opened) {
        if (openWorkspaces.length > 0)
          await (await backendOnce?.catch(() => null))?.closeWarmPool?.()
        return
      }
      try {
        await opened.session.close()
        await opened.backend.closeWarmPool?.()
      } catch (err) {
        // Teardown diagnostics only: never masks the cell outcome.
        console.error(
          `hosted repo shell close failed: ${err instanceof Error ? err.message : String(err)}`,
        )
      }
    })())

  return { shellSession, workspaceSessions, close }
}
