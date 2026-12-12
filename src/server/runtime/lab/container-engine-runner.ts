/**
 * Shared admission for every container-engine command (lab, relay and sandbox worker), including streaming attach
 * sessions and synchronous exit-time cleanup. A rejected command never launches the CLI or increments the admission
 * counter. The endpoint policy follows the role: lab / relay argv reach a local Unix socket only; worker argv reach
 * the validated worker endpoint (local socket, active CLI context, or an allow-listed DooD proxy).
 */
import { spawnSync } from 'node:child_process'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { spawnDisposable, type DisposableChild } from '../disposable-handles.ts'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
} from '../sandbox/worker-backend-portability.ts'
import { assertSandboxRuleArgv, type SandboxRuleRole } from './sandbox-rule.ts'

const CONTAINER_ENGINE_BINARY = 'docker'
const allowlistChecked = channel('lab.sandbox_rule.allowlist_checked')

function engineCliEnv(role: SandboxRuleRole, env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  switch (role) {
    case 'lab':
    case 'relay':
      if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
        throw new Error('Kovo LabRunner requires a local Docker Unix socket.')
      }
      return cliEnv
    case 'worker':
      return cliEnv
    default:
      return assertNever(role)
  }
}

function admitEngineArgv(argv: readonly string[], role: SandboxRuleRole, env: NodeJS.ProcessEnv) {
  const verb = assertSandboxRuleArgv(argv, role)
  const cliEnv = engineCliEnv(role, env)
  allowlistChecked.publish({ by: 1, verb })
  return { verb, cliEnv }
}

/**
 * Spawn an admitted engine argv with piped stdio (stdin streaming for attach sessions) in a process group that
 * `host` reaps on disposal. Throws synchronously (nothing launched) when the grammar or endpoint rejects it.
 */
export function spawnEngineArgv(
  host: TeardownHost,
  argv: readonly string[],
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
): DisposableChild {
  const args = [...argv]
  const { cliEnv } = admitEngineArgv(args, role, env)
  return spawnDisposable(host, CONTAINER_ENGINE_BINARY, args, {
    env: cliEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
}

/** Run an admitted engine argv in a process group that is reaped on completion or cancellation. */
export async function runEngineArgv(
  argv: readonly string[],
  signal: AbortSignal | undefined,
  role: SandboxRuleRole,
  env: NodeJS.ProcessEnv,
): Promise<string> {
  signal?.throwIfAborted()
  const args = [...argv]
  const { verb, cliEnv } = admitEngineArgv(args, role, env)
  signal?.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, CONTAINER_ENGINE_BINARY, args, {
    env: cliEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const stdoutChunks: Buffer[] = []
  const stderrChunks: Buffer[] = []
  // `logs` replays the container's stderr on the CLI's stderr: it is payload, merged in arrival order (`2>&1`).
  const stderrIsPayload = verb === 'logs'
  child.stdout?.on('data', (chunk: Buffer) => stdoutChunks.push(chunk))
  child.stderr?.on('data', (chunk: Buffer) => {
    stderrChunks.push(chunk)
    if (stderrIsPayload) stdoutChunks.push(chunk)
  })
  return await new Promise<string>((resolvePromise, reject) => {
    if (signal) teardown.use(addAbortListener(signal, () => reject(signal.reason)))
    child.once('error', reject)
    child.once('close', (code, exitSignal) => {
      if (code === 0) return resolvePromise(Buffer.concat(stdoutChunks).toString('utf8'))
      const stderr = Buffer.concat(stderrChunks).toString('utf8').trim()
      const status = code === null ? `signal ${exitSignal ?? 'unknown'}` : `exit ${code}`
      reject(new Error(`Docker command failed (${verb}): ${stderr || status}`))
    })
  })
}

/** Best-effort exit-time reaping under `role`. An empty response leaves reconciliation to the next startup. */
export function runEngineArgvSyncAs(
  argv: readonly string[],
  role: SandboxRuleRole,
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): string {
  try {
    const args = [...argv]
    const { cliEnv } = admitEngineArgv(args, role, env)
    const result = spawnSync(CONTAINER_ENGINE_BINARY, args, {
      env: cliEnv,
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    if (result.error) throw result.error
    return result.status === 0 ? result.stdout : ''
  } catch (error) {
    console.warn(`[${role}] Synchronous Docker cleanup failed:`, error)
    return ''
  }
}

/** Lab exit-time reaping (`runEngineArgvSyncAs` under the `lab` role). */
export function runEngineArgvSync(
  argv: readonly string[],
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): string {
  return runEngineArgvSyncAs(argv, 'lab', timeoutMs, env)
}

function assertNever(value: never): never {
  throw new Error(`Unhandled sandbox-rule role ${JSON.stringify(value)}`)
}
