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
  cachedWorkerPortabilityPlan,
  resolveWorkerDockerHost,
  workerDockerCliEnv,
  workerEngineCli,
  type EngineCli,
} from '../sandbox/worker-backend-portability.ts'
import { assertSandboxRuleArgv, type SandboxRuleRole } from './sandbox-rule.ts'

const allowlistChecked = channel('lab.sandbox_rule.allowlist_checked')

/**
 * The engine CLI per role. Lab / relay argv speak the Docker CLI (its `--config <dir>` global option has no Podman
 * equivalent) over the Docker-compat API of whatever engine serves the local socket. Worker argv carry the
 * engine-specific identity plan (`--userns keep-id` exists only on Podman), so they run on the plan's engine CLI.
 */
function engineCli(role: SandboxRuleRole, env: NodeJS.ProcessEnv): EngineCli {
  const cliEnv = workerDockerCliEnv(env, resolveWorkerDockerHost(env))
  switch (role) {
    case 'lab':
    case 'relay':
      if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
        throw new Error('Kovo LabRunner requires a local Docker Unix socket.')
      }
      return { binary: 'docker', env: cliEnv }
    case 'worker':
      return workerEngineCli(cachedWorkerPortabilityPlan(env), cliEnv)
    default:
      return assertNever(role)
  }
}

function admitEngineArgv(argv: readonly string[], role: SandboxRuleRole, env: NodeJS.ProcessEnv) {
  const verb = assertSandboxRuleArgv(argv, role)
  const cli = engineCli(role, env)
  allowlistChecked.publish({ by: 1, verb })
  return { verb, cli }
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
  const { cli } = admitEngineArgv(args, role, env)
  return spawnDisposable(host, cli.binary, args, {
    env: cli.env,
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
  const { verb, cli } = admitEngineArgv(args, role, env)
  signal?.throwIfAborted()
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, cli.binary, args, {
    env: cli.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const stdoutChunks: Buffer[] = []
  const stderrChunks: Buffer[] = []
  // `logs` replays the container's stderr on the CLI's stderr: it is body output, merged in arrival order (`2>&1`).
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
    const { cli } = admitEngineArgv(args, role, env)
    const result = spawnSync(cli.binary, args, {
      env: cli.env,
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
