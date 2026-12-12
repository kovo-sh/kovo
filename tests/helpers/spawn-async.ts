/**
 * Async twins of `spawnSync` / `execFileSync` so a test can overlap independent child processes with `Promise.all`
 * instead of blocking the event loop on each one in turn. Children go through `spawnDisposable`, so the process group
 * is torn down by the test's `t.after` even when an assertion throws before a sibling child settles.
 */
import type { TestContext } from 'node:test'
import { spawnDisposable } from './disposable.ts'

interface SpawnAsyncBase {
  readonly cwd: string
  readonly env?: NodeJS.ProcessEnv
}

/**
 * The child's lifetime bound, exactly one of:
 * - `timeout`: kill the child with `SIGTERM` after this many ms (the result then carries `status: null`, like
 *   `spawnSync`).
 * - `signal`: the owning test's `t.signal`, so the test harness's own case budget (`--test-timeout`, scaled on CI)
 *   is the only clock. node:test aborts it when it times the test out or cancels it; the child's partial
 *   stdout/stderr is then written to stderr and the promise rejects with it, so a wedged child surfaces its output. Use it for CPU-bound
 *   real-process chains whose wall time grows with host load (a fixed `timeout` kills a still-progressing child).
 */
export type SpawnAsyncOptions = SpawnAsyncBase &
  ({ readonly timeout: number } | { readonly signal: AbortSignal })

export interface SpawnAsyncResult {
  /** Exit code, or `null` when a signal (including the timeout kill) ended the child. */
  readonly status: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
}

/** `spawnSync` semantics: resolves with the exit status and never rejects on a non-zero exit. */
export function spawnAsync(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  options: SpawnAsyncOptions,
): Promise<SpawnAsyncResult> {
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, file, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      ...('signal' in options ? { signal: options.signal } : { timeout: options.timeout }),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
    child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
    child.once('error', error => {
      if (error.name !== 'AbortError') return reject(error)
      const report =
        `${file} ${args.join(' ')} was aborted with its test (still running):\n` +
        `--- stdout ---\n${stdout}\n--- stderr ---\n${stderr}\n`
      // The harness already failed the test (timeout/cancel), so a late rejection is dropped: write it out too.
      process.stderr.write(report)
      reject(new Error(report, { cause: error }))
    })
    child.once('close', (status, signal) => resolve({ status, signal, stdout, stderr }))
  })
}

/** `execFileSync` semantics: resolves with stdout and rejects (with stderr) unless the child exits 0. */
export async function execFileAsync(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  options: SpawnAsyncOptions,
): Promise<string> {
  const res = await spawnAsync(t, file, args, options)
  if (res.status !== 0) {
    throw new Error(
      `${file} exited with status ${String(res.status)} (signal ${String(res.signal)}):\n${res.stderr}`,
    )
  }
  return res.stdout
}
