/**
 * White-box shell for hosted runners (`arena-race`, `experiment-smoke`): `createKovoScanRuntime` serves
 * `sandbox.execBash` ONLY through a worker session's `shell_exec` (one path, no host-side shell). A cell that stages
 * `--repo-dir` binds a lazy worker shell: the first `shellExec` opens ONE Docker worker session (`--network none
 * --read-only`, the staged `/repos` snapshot) and every later call reuses it. Building it is free (cells that never
 * shell out start no container); a missing Docker worker image fails that call loudly (no source-blind fallback).
 */
import type { RuntimeShellSession } from '../../src/server/app/kovo-scan-runtime-sandbox.ts'
import type {
  WorkerBackend,
  WorkerSession,
} from '../../src/server/runtime/sandbox/worker-backend.ts'
import { selectVerifierBackend } from '../benchmark-backend.ts'

export const HOSTED_REPO_SHELL_ASSIGNMENT_ID = 'hosted-repo-shell'

export interface HostedRepoShell {
  /** Passed to `createKovoScanRuntime({ shellSession })`; `undefined` for black-box cells (no sandbox port). */
  readonly shellSession: RuntimeShellSession | undefined
  /** Idempotent, never throws: aborts the session signal and closes the worker container (if one was opened). */
  close(): Promise<void>
}

type Opened = { readonly backend: WorkerBackend; readonly session: WorkerSession }

/** Bind the white-box worker shell for one hosted cell; black-box cells (`repoDir === null`) get no session. */
export function createHostedRepoShell(input: {
  readonly repoDir: string | null
  readonly runId: string
  readonly signal?: AbortSignal
}): HostedRepoShell {
  const { repoDir } = input
  if (repoDir === null) return { shellSession: undefined, close: async () => undefined }
  const controller = new AbortController()
  const onAbort = (): void => controller.abort(input.signal?.reason)
  if (input.signal?.aborted) onAbort()
  else input.signal?.addEventListener('abort', onAbort, { once: true })
  let opening: Promise<Opened> | null = null
  let closing: Promise<void> | null = null

  const open = async (): Promise<Opened> => {
    const { backend } = await selectVerifierBackend('docker')
    const session = await backend.openSession(HOSTED_REPO_SHELL_ASSIGNMENT_ID, controller.signal, {
      reposDir: repoDir,
      runId: input.runId,
    })
    if (typeof session.shellExec !== 'function') {
      await session.close()
      throw new Error(
        'hosted repo shell: worker session lacks shell_exec (rebuild the worker image).',
      )
    }
    return { backend, session }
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
      if (!opened) return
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

  return { shellSession, close }
}
