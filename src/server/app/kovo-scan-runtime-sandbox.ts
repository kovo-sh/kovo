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
 */
import type {
  RuntimeSandboxExecRequest,
  RuntimeSandboxExecResult,
  RuntimeSandboxPort,
} from '../core/ports/kovo-scan-runtime.ts'
import type { WorkerSession } from '../runtime/sandbox/worker-backend.ts'

/** The worker-session surface the sandbox binding needs (a live `WorkerSession` from `openSession`). */
export type RuntimeShellSession = Pick<WorkerSession, 'shellExec'>

export interface RuntimeSandboxBinding {
  /** Spread into the runtime: `{ sandbox }` when a shell session is bound, `{}` otherwise. */
  readonly fields: { readonly sandbox?: RuntimeSandboxPort }
  dispose(): void
}

/** Build the runtime sandbox binding; a session without `shellExec` fails fast (no silent `exec` fallback). */
export function createRuntimeSandboxBinding(
  session: RuntimeShellSession | undefined,
  bump: (name: string, delta?: number) => void,
): RuntimeSandboxBinding {
  if (session === undefined) return { fields: {}, dispose: () => undefined }
  const shellExec = session.shellExec?.bind(session)
  if (!shellExec) {
    throw new Error(
      'createKovoScanRuntime: shellSession does not expose shellExec (worker session `shell_exec` op required).',
    )
  }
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
    fields: { sandbox },
    dispose: () => controller.abort(new Error('KovoScanRuntime disposed.')),
  }
}
