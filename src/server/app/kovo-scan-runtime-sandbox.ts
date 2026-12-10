/**
 * Runtime `sandbox` binding for `createKovoScanRuntime`: `KovoScanRuntime.sandbox.execBash` is served exclusively by
 * `WorkerSession.shellExec` (session `shell_exec`: real `/bin/bash -c` on the worker rootfs over the existing stdio
 * session bridge — zero `docker exec`, so it stays compatible with `docker-proxy EXEC=0`). The legacy `just-bash`
 * session `exec` op is never reachable from here.
 *
 *   - every result field the worker returns is preserved (exit status, spill head/tail, `outputPath`, `totalBytes`,
 *     `truncated`, `spillTruncated`); nothing is re-sliced host-side;
 *   - truncation telemetry: spills count `sandbox.shell_exec.spilled`, disk-ceiling spills additionally count
 *     `sandbox.shell_exec.spill_truncated` (ceilings live in `core/budgets/run-safety-budgets-shell.ts`);
 *   - run-scoped disposal: one per-runtime `AbortController` aborts every in-flight shell turn on `dispose()`, and a
 *     disposed binding refuses new turns (fail closed).
 *   - `openWorkspace`: with a `workspaceSessions` source, each swarm worker gets the SAME sticky workspace the live
 *     seam uses (`createSeamSandbox`: private scratch DooD-mounted read/write at `/kovo-scratch`, one dedicated
 *     container per worker, released in `finally`); every workspace still open is released on `dispose()`. The
 *     run-shared `/kovo-shared` plane is seeded by the caller's required seeder (white-box: repo topology docs).
 */
import type {
  RuntimeSandboxExecRequest,
  RuntimeSandboxExecResult,
  RuntimeSandboxPort,
} from '../core/ports/kovo-scan-runtime.ts'
import { createSeamSandbox, type SeamSandboxPool } from '../engine/coding-swarm/seam-workspace.ts'
import type { SwarmWorkspace } from '../engine/coding-swarm/run-artifacts.ts'
import type { WorkerShellMounts } from '../engine/worker-shell-pool.ts'
import type { WorkerSession } from '../runtime/sandbox/worker-backend.ts'

/** The worker-session surface the sandbox binding needs (a live `WorkerSession` from `openSession`). */
export type RuntimeShellSession = Pick<WorkerSession, 'shellExec'>

/** A dedicated worker session (its own container) opened with a private scratch mount. */
export type RuntimeWorkspaceSession = Pick<WorkerSession, 'shellExec' | 'close'>

/** Opens one dedicated worker session per swarm workspace (hosted runners: `createHostedRepoShell`). */
export interface RuntimeWorkspaceSessions {
  open(mounts: WorkerShellMounts, signal: AbortSignal): Promise<RuntimeWorkspaceSession>
}

export interface RuntimeSandboxBinding {
  /** Spread into the runtime: `{ sandbox }` / `{ openWorkspace }` when bound, `{}` otherwise. */
  readonly fields: {
    readonly sandbox?: RuntimeSandboxPort
    readonly openWorkspace?: (workerId: string, signal: AbortSignal) => Promise<SwarmWorkspace>
  }
  dispose(): void
}

/** Sticky-workspace pool over dedicated sessions; a mount-less acquire is a wiring bug (the shared port is `sandbox`). */
function workspacePool(sessions: RuntimeWorkspaceSessions): SeamSandboxPool {
  return {
    async acquire(signal, mounts) {
      if (!mounts) throw new Error('runtime workspace pool: shared leases are served by `sandbox`.')
      const opened = await sessions.open(mounts, signal)
      const shellExec = opened.shellExec?.bind(opened)
      if (!shellExec) {
        await opened.close()
        throw new Error('runtime workspace session does not expose shellExec.')
      }
      const session = { shellExec, close: () => opened.close() }
      let released: Promise<void> | undefined
      return { session, release: () => (released ??= session.close()) }
    },
  }
}

/** Host-side seeding of the run-shared plane (`RuntimeSurfaceBinding.seedSharedPlane`); a throw fails the workspace open. */
export type RuntimeSharedPlaneSeeder = (sharedDir: string) => void

/** Bind `openWorkspace` over the shared sticky-workspace primitive; absent `sessions` => no workspace (host scratch). */
function createRuntimeWorkspaceBinding(
  sessions: RuntimeWorkspaceSessions | undefined,
  bump: (name: string, delta?: number) => void,
  seedSharedPlane: RuntimeSharedPlaneSeeder,
): RuntimeSandboxBinding {
  if (sessions === undefined) return { fields: {}, dispose: () => undefined }
  // Same spine as production: every workspace mounts the run-shared `/kovo-shared` plane (ephemeral here: no run root),
  // seeded once with the `$0` repo topology docs exactly as the live seam seeds it (`seam-surface.ts`).
  const seam = createSeamSandbox({ pool: workspacePool(sessions), bump, seedSharedPlane })
  return {
    fields: { openWorkspace: (workerId, signal) => seam.openWorkspace(workerId, signal) },
    dispose: () =>
      void seam.dispose().catch((err: unknown) => {
        bump('workspace.dispose_failed')
        console.error(
          `runtime workspace dispose failed: ${err instanceof Error ? err.message : String(err)}`,
        )
      }),
  }
}

/** Build the runtime sandbox binding; a session without `shellExec` fails fast (no silent `exec` fallback). */
export function createRuntimeSandboxBinding(
  session: RuntimeShellSession | undefined,
  bump: (name: string, delta?: number) => void,
  seedSharedPlane: RuntimeSharedPlaneSeeder,
  workspaceSessions?: RuntimeWorkspaceSessions,
): RuntimeSandboxBinding {
  if (session === undefined)
    return createRuntimeWorkspaceBinding(workspaceSessions, bump, seedSharedPlane)
  const shellExec = session.shellExec?.bind(session)
  if (!shellExec) {
    throw new Error(
      'createKovoScanRuntime: shellSession does not expose shellExec (worker session `shell_exec` op required).',
    )
  }
  const workspaces = createRuntimeWorkspaceBinding(workspaceSessions, bump, seedSharedPlane)
  const controller = new AbortController()
  const sandbox: RuntimeSandboxPort = {
    async execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecResult> {
      if (controller.signal.aborted) throw new Error('KovoScanRuntime sandbox is disposed.')
      bump('sandbox.shell_exec.calls')
      const res = await shellExec(
        {
          command: req.command,
          ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
          ...(req.env !== undefined ? { env: { ...req.env } } : {}),
          ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
        },
        controller.signal,
      )
      if (res.truncated) bump('sandbox.shell_exec.spilled')
      if (res.spillTruncated) bump('sandbox.shell_exec.spill_truncated')
      return {
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        timedOut: res.timedOut,
        durationMs: res.durationMs,
        signal: res.signal,
        totalBytes: res.totalBytes,
        truncated: res.truncated,
        ...(res.head !== undefined ? { head: res.head } : {}),
        ...(res.tail !== undefined ? { tail: res.tail } : {}),
        ...(res.outputPath !== undefined ? { outputPath: res.outputPath } : {}),
        ...(res.spillTruncated !== undefined ? { spillTruncated: res.spillTruncated } : {}),
      }
    },
  }
  return {
    fields: { sandbox, ...workspaces.fields },
    dispose: () => {
      controller.abort(new Error('KovoScanRuntime disposed.'))
      workspaces.dispose()
    },
  }
}

/** Coverage observation over the shared port AND every workspace shell (parity with the live seam bridge). */
export function observeRuntimeShell(
  fields: RuntimeSandboxBinding['fields'],
  observe: (f: { readonly sandbox?: RuntimeSandboxPort }) => {
    readonly sandbox?: RuntimeSandboxPort
  },
): RuntimeSandboxBinding['fields'] {
  const { openWorkspace } = fields
  const shared = fields.sandbox ? observe({ sandbox: fields.sandbox }) : {}
  if (!openWorkspace) return shared
  return {
    ...shared,
    openWorkspace: async (workerId, signal) => {
      const ws = await openWorkspace(workerId, signal)
      return { ...ws, sandbox: observe({ sandbox: ws.sandbox }).sandbox ?? ws.sandbox }
    },
  }
}
