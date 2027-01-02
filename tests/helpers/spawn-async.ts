/**
 * Async twins of `spawnSync` / `execFileSync` so a test can overlap independent child processes with `Promise.all`
 * instead of blocking the event loop on each one in turn. Each child leads its own process group, torn down by the
 * test's `t.after` (SIGTERM, then SIGKILL after a grace) even when an assertion throws before a sibling settles.
 * Its imports are Node builtins and one script module that itself has only builtins: pure script tests importing this
 * helper never pull `src/server/runtime/**` into their graph.
 */
import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process'
import { once } from 'node:events'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { signalGroupOrThrow } from '../../scripts/lib/process-group-reaper.mts'

/** Wait between `SIGTERM` and `SIGKILL` to a child's process group, and after `SIGKILL` before failing teardown. */
const GROUP_KILL_GRACE_MS = 2_000
const GROUP_EXIT_POLL_MS = 20

async function groupExited(pid: number, waitMs: number): Promise<boolean> {
  const deadline = Date.now() + waitMs
  while (signalGroupOrThrow(pid, 0)) {
    if (Date.now() >= deadline) return false
    await delay(GROUP_EXIT_POLL_MS)
  }
  return true
}

/** Spawn `file` as a process-group leader whose whole group is killed in the test's `t.after`. */
function spawnGroupForTest(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  opts: Omit<SpawnOptions, 'detached'>,
): ChildProcess {
  const child = spawn(file, args, { ...opts, detached: true })
  t.after(() => endGroup(child))
  return child
}

/** End the process group of `child`, and return once nothing of it is left. */
async function endGroup(child: ChildProcess): Promise<void> {
  const pid = child.pid
  if (pid === undefined) return
  const endedBy = async (signal: NodeJS.Signals): Promise<boolean> =>
    !signalGroupOrThrow(pid, signal) || (await groupExited(pid, GROUP_KILL_GRACE_MS))
  if (!(await endedBy('SIGTERM')) && !(await endedBy('SIGKILL')))
    throw new Error(
      `spawnAsync: process group ${pid} survived SIGKILL for ${GROUP_KILL_GRACE_MS}ms`,
    )
  // On macOS a group is gone before its finished leader is collected: the test still ends after the child's exit.
  if (child.exitCode === null && child.signalCode === null) await once(child, 'exit')
}

/**
 * `/bin/sh` arguments that run `file` in the shell's own pid (`exec`), on an empty stdin, tied to the spawning process:
 * a watcher in the same process group blocks on the stdin pipe that process holds and SIGKILLs the group once the pipe
 * ends, however its holder died (no `t.after` runs after a SIGKILL). Node closes the pipe when the child exits, which
 * ends the watcher too. Spawn it with `detached: true` and a `'pipe'` stdin that is never ended.
 */
export function tetheredArgs(file: string, args: readonly string[]): string[] {
  const tether = `exec 3<&0 </dev/null
(read -r _ <&3; kill -KILL 0) >/dev/null 2>&1 &
exec 3<&- "$@"`
  return ['-c', tether, 'sh', file, ...args]
}

interface SpawnAsyncBase {
  readonly cwd: string
  readonly env?: NodeJS.ProcessEnv
  /** Written to the child's stdin, like `spawnSync`'s `input`; without it stdin is `/dev/null`. */
  readonly input?: string | Uint8Array
}

/**
 * The child's lifetime bound, exactly one of:
 * - `timeout`: kill the child with `SIGTERM` after this many ms (the result then carries `status: null`, like
 *   `spawnSync`).
 * - `signal`: the owning test's `t.signal`, so the test harness's own limits (the case's `timeout` option, the runner's
 *   stop of a stuck file) are the only clock. node:test aborts it when it times the test out or cancels it; the child's partial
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
  return capture(t, file, args, options, options.input === undefined ? 'empty' : 'input')
}

/** `spawnAsync` for a long-running child that must not outlive this process, SIGKILL included (`tetheredArgs`). */
export function spawnTetheredAsync(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  options: SpawnAsyncOptions & { readonly input?: never },
): Promise<SpawnAsyncResult> {
  return capture(t, '/bin/sh', tetheredArgs(file, args), options, 'held')
}

function capture(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  options: SpawnAsyncOptions,
  stdin: 'empty' | 'input' | 'held',
): Promise<SpawnAsyncResult> {
  return new Promise((resolve, reject) => {
    const child = spawnGroupForTest(t, file, args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      ...('signal' in options ? { signal: options.signal } : { timeout: options.timeout }),
      stdio: [stdin === 'empty' ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    })
    // A child may exit without reading its stdin: that EPIPE is no failure (as in `spawnSync`), its exit status decides.
    child.stdin?.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EPIPE' && error.code !== 'ECONNRESET') reject(error)
    })
    if (stdin === 'input') child.stdin?.end(options.input)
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

/** A long-running child of the test: its merged output so far, and the handle to signal it. Killed in `t.after`. */
export interface RunningChild {
  readonly child: ChildProcess
  output(): string
  /**
   * End it and all it started, before the test does. Needed when it writes into a folder that the test made first: hooks
   * run in the order they were added, so that folder is removed before `t.after` ends the child.
   */
  stop(): Promise<void>
}

export function startForTest(
  t: Pick<TestContext, 'after'>,
  file: string,
  args: readonly string[],
  options: {
    readonly cwd: string
    readonly env: NodeJS.ProcessEnv
    /** `pipe`: the test ends the child's stdin itself, as a signal it can wait for (default: an empty one). */
    readonly stdin?: 'ignore' | 'pipe'
    /** A pipe the child writes to on its fd 3 (`child.stdio[3]`). */
    readonly fd3?: 'pipe'
  },
): RunningChild {
  const { cwd, env, stdin = 'ignore', fd3 } = options
  const stdio = [stdin, 'pipe', 'pipe', ...(fd3 ? [fd3] : [])] as const
  const child = spawnGroupForTest(t, file, args, { cwd, env, stdio: [...stdio] })
  let text = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (text += chunk))
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (text += chunk))
  child.once('error', error => (text += String(error)))
  return { child, output: () => text, stop: () => endGroup(child) }
}

/**
 * The program of a node child (`startForTest` with `stdin: 'pipe'`) that must not outlive this process, SIGKILL included: it
 * lives, whatever else it does, until the pipe this process holds ends.
 */
export const UNTIL_THE_TEST_ENDS = `process.stdin.resume().once('close', () => process.exit())`

/**
 * The same for a shell script that waits: a condition, true while this process is there. It looks at the test and never at the
 * script's own parent, so a program can still outlive the one that started it. `kill` is part of the shell: no process starts.
 */
export const THE_TEST_RUNS = `kill -0 ${process.pid} 2>/dev/null`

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
