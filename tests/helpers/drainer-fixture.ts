/**
 * Shared real-process plumbing for the coord-backlog drainer CLI suites: an async node spawn (so independent
 * fixtures run concurrently) and the runner's compile cache carried into suiteStateEnv-built child envs.
 */
import type { TestContext } from 'node:test'
import { spawnDisposable } from './disposable.ts'

export interface NodeRun {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** The runner's NODE_COMPILE_CACHE, when set, so a hermetic child env still reuses compiled modules. */
export function compileCacheEnv(): NodeJS.ProcessEnv {
  const dir = process.env.NODE_COMPILE_CACHE
  return dir ? { NODE_COMPILE_CACHE: dir } : {}
}

/** Run `node <args>` with `env` (in `cwd`, default this process's); the process group is torn down with the test. */
export async function runNode(
  t: Pick<TestContext, 'after'>,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  cwd: string = process.cwd(),
): Promise<NodeRun> {
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
  const code = await new Promise<number | null>((done, fail) => {
    child.once('error', fail)
    child.once('close', c => done(c))
  })
  return { code, stdout, stderr }
}
