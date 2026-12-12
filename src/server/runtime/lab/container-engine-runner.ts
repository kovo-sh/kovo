/**
 * Shared admission for lab Docker commands, including synchronous exit-time cleanup. A rejected
 * command never launches the CLI or increments the admission counter.
 */
import { spawnSync } from 'node:child_process'
import { channel } from 'node:diagnostics_channel'
import { addAbortListener } from 'node:events'
import { spawnDisposable } from '../disposable-handles.ts'
import { dockerEnv } from '../sandbox/worker-backend.ts'
import { assertSandboxRuleArgv, type SandboxRuleRole } from './sandbox-rule.ts'

const CONTAINER_ENGINE_BINARY = 'docker'
const allowlistChecked = channel('lab.sandbox_rule.allowlist_checked')

function admitEngineArgv(argv: readonly string[], role: SandboxRuleRole, env: NodeJS.ProcessEnv) {
  const verb = assertSandboxRuleArgv(argv, role)
  const cliEnv = dockerEnv(env)
  if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(cliEnv.DOCKER_HOST ?? '')) {
    throw new Error('Kovo LabRunner requires a local Docker Unix socket.')
  }
  allowlistChecked.publish({ by: 1, verb })
  return { verb, cliEnv }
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
  child.stdout?.on('data', (chunk: Buffer) => stdoutChunks.push(chunk))
  child.stderr?.on('data', (chunk: Buffer) => stderrChunks.push(chunk))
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

/** Best-effort exit-time reaping. An empty response leaves reconciliation to the next startup. */
export function runEngineArgvSync(
  argv: readonly string[],
  timeoutMs: number,
  env: NodeJS.ProcessEnv,
): string {
  try {
    const args = [...argv]
    const { cliEnv } = admitEngineArgv(args, 'lab', env)
    const result = spawnSync(CONTAINER_ENGINE_BINARY, args, {
      env: cliEnv,
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    if (result.error) throw result.error
    return result.status === 0 ? result.stdout : ''
  } catch (error) {
    console.warn('[lab] Synchronous Docker cleanup failed:', error)
    return ''
  }
}
