/**
 * Can this computer run a scan worker? One real worker through the production path (`WorkerBackend.openSession`, so the
 * arguments of `workerContainerCreateArgs`), a trivial command in it, and its removal: no model, no target, no network.
 * `kovo setup` asks before it says "ready" and `kovo doctor` reports it (`checkScanWorker` in `src/actions.ts`).
 */
import { dockerCliRunner, type WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../../runtime/sandbox/worker-backend-types.ts'
import {
  WORKER_CREATE_PROBE_TIMEOUT_MS,
  workerLimitsRefusal,
  workerSandboxStartupFailureOf,
  type WorkerSandboxStartupCode,
  type WorkerSandboxStartupError,
} from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import type { ActionContext } from '../action-context.ts'

/** Below the CLI's 60 s RPC timeout, so a slow engine is reported in these words and not as an unreachable server. */
const SCAN_WORKER_CHECK_TIMEOUT_MS = 45_000

/**
 * `refused`: no scan worker can start on this engine as it is. `failed`: this one did not (a slow or busy engine, or an
 * error Kovo has no name for), and another try may work.
 */
export type ScanWorkerCheck =
  | { readonly kind: 'started' }
  | {
      readonly kind: 'refused'
      readonly code: WorkerSandboxStartupCode
      readonly detail: string
    }
  | { readonly kind: 'failed'; readonly detail: string }

const refusedBy = (refusal: WorkerSandboxStartupError): ScanWorkerCheck => ({
  kind: 'refused',
  code: refusal.code,
  detail: refusal.message,
})

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

export async function startOneScanWorker(
  backend: Pick<WorkerBackend, 'openSession'>,
  docker: DockerRunner,
  signal: AbortSignal,
): Promise<ScanWorkerCheck> {
  try {
    // Asked first: an engine that discards the limits starts the worker all the same.
    const unlimited = await workerLimitsRefusal(docker, signal, WORKER_CREATE_PROBE_TIMEOUT_MS)
    if (unlimited !== null) return refusedBy(unlimited)
    const session = await backend.openSession('scan-worker-check', signal)
    try {
      const { exitCode } = await session.shellExec({ command: 'true' }, signal)
      if (exitCode === 0) return { kind: 'started' }
      return {
        kind: 'failed',
        detail: `a trivial command in the scan worker exited with ${exitCode}`,
      }
    } finally {
      await session.close()
    }
  } catch (error) {
    const refusal = workerSandboxStartupFailureOf(error)
    if (refusal !== null) return refusedBy(refusal)
    if (signal.aborted)
      return { kind: 'failed', detail: 'the container engine did not start it in time' }
    return { kind: 'failed', detail: messageOf(error) }
  }
}

function checkScanWorker({ execution }: ActionContext): Promise<ScanWorkerCheck> {
  const signal = AbortSignal.timeout(SCAN_WORKER_CHECK_TIMEOUT_MS)
  return startOneScanWorker(execution().backend, dockerCliRunner, signal)
}

/** Refuse a scan before any model spend when the engine reports that it cannot apply a scan worker's limits. */
export async function assertScanWorkerLimits(): Promise<void> {
  const signal = AbortSignal.timeout(WORKER_CREATE_PROBE_TIMEOUT_MS)
  const refusal = await workerLimitsRefusal(dockerCliRunner, signal, WORKER_CREATE_PROBE_TIMEOUT_MS)
  if (refusal !== null) throw refusal
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const scanWorkerRpc = Object.freeze({ checkScanWorker })
