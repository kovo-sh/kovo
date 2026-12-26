/**
 * Fast-test child spawn (FLEET-CPU-OPTIMIZE b2): every `node --test` child of `scripts/run-fast-tests.sh` runs as
 * its own process-group leader via the shared `spawnDisposable` primitive (`detached: true`), so a timeout signals
 * the WHOLE group (`SIGTERM` to `-pid`, `SIGKILL` after `FAST_TEST_KILL_GRACE_MS`) and grandchildren (`git`,
 * nested `node`, a SIGTERM-ignoring shell) can never orphan and spin on after their test is gone.
 *
 *   - Timeout: group `SIGTERM`, then `SIGKILL` after the grace; the result carries `err.killed === true`.
 *   - Idle hang (`idle` watch): no growth of the child's TAP file for `idleMs` -> group `SIGKILL` at once (a thread
 *     blocked in a sync wait such as `Atomics.wait` runs no JS, so node:test's SIGTERM handler never fires); the
 *     result carries `err.killed === true` plus `idleHang`, so callers treat it as a timeout and can name the hang.
 *   - Normal exit: the group is reaped too (a backgrounded grandchild still holding the stdout pipe would
 *     otherwise keep the child's `close` from ever firing).
 *   - Escaped process (its own group, e.g. a detached server the test never stopped) still holding a pipe once the
 *     group is gone: the pipes are drained and dropped, and one stderr line names the leak. It never changes `err`.
 *   - Runner exit / `SIGINT` / `SIGTERM` / `SIGHUP`: every live child group gets a synchronous `SIGKILL` (detached
 *     groups no longer share the runner's group, so the runner reaps them itself).
 *
 * `err` mirrors `execFile`'s callback error (`code` = exit status or errno string, `signal`, `killed`), so callers
 * keep their existing classification (`isWallClockTimeout` in scripts/lib/fast-test-batches.mjs).
 */
import { statSync } from 'node:fs'
import type { Readable } from 'node:stream'
import type { TeardownHost } from '../../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { drainExitedChild } from './exit-settled-spawn.mts'

/** Group `SIGTERM` -> `SIGKILL` escalation grace on a timed-out test child. */
export const FAST_TEST_KILL_GRACE_MS = 5_000

export interface TestChildError extends Error {
  /** Exit status, an errno / `ERR_CHILD_PROCESS_STDIO_MAXBUFFER` string, or null when signalled. */
  code: number | string | null
  signal: NodeJS.Signals | null
  /** True only when the wall clock (`timeoutMs`) fired: the group was killed as a timeout. */
  killed: boolean
}

export interface TestChildResult {
  readonly err: TestChildError | null
  readonly stdout: string
  readonly stderr: string
  /**
   * Spawn -> child `exit` wall time: the test's own run, excluding the post-exit group teardown (kill grace on a
   * lingering grandchild) and the wait for `close`. A child that never spawned reports spawn -> settle.
   */
  readonly ms: number
  /** Set only when the `idle` watch killed the group: the silent span and the TAP bytes seen before it. */
  readonly idleHang: TestChildIdleHang | null
}

/** TAP-idle watch: `progressPath` (the child's TAP reporter destination) not growing for `idleMs` is a hang. */
export interface TestChildIdleWatch {
  readonly progressPath: string
  readonly idleMs: number
}

export interface TestChildIdleHang {
  readonly idleMs: number
  readonly progressBytes: number
}

function fileBytes(path: string): number {
  try {
    return statSync(path).size
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 0
    throw err
  }
}

export interface SpawnTestChildOptions {
  readonly env: NodeJS.ProcessEnv
  readonly timeoutMs: number
  /** Combined stdout + stderr ceiling; exceeding it kills the group (execFile `maxBuffer` parity). */
  readonly maxOutputBytes: number
  /** TAP-idle watch (`null`: wall clock only). */
  readonly idle: TestChildIdleWatch | null
  readonly killGraceMs?: number
}

/** Pids of live child process groups (each child leads its own group). */
const liveGroups = new Set<number>()
let reaperInstalled = false

function killLiveGroupsSync(): void {
  for (const pid of liveGroups) {
    try {
      process.kill(-pid, 'SIGKILL')
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ESRCH')
        process.stderr.write(`fast-test-spawn: SIGKILL group ${pid} failed: ${code}\n`)
    }
  }
  liveGroups.clear()
}

/** Once per process: reap every live child group when the runner exits or is signalled, then re-raise. */
function installRunnerReaper(): void {
  if (reaperInstalled) return
  reaperInstalled = true
  process.on('exit', killLiveGroupsSync)
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    process.once(sig, () => {
      killLiveGroupsSync()
      process.kill(process.pid, sig)
    })
  }
}

function childError(
  message: string,
  fields: { code: number | string | null; signal: NodeJS.Signals | null; killed: boolean },
): TestChildError {
  return Object.assign(new Error(message), fields)
}

/** Spawn one test child as a detached process-group leader; resolves once the child AND its group are gone. */
export function spawnTestChild(
  file: string,
  args: readonly string[],
  opts: SpawnTestChildOptions,
): Promise<TestChildResult> {
  installRunnerReaper()
  const graceMs = opts.killGraceMs ?? FAST_TEST_KILL_GRACE_MS
  const t0 = performance.now()
  const teardown: Array<() => unknown> = []
  const host: TeardownHost = { defer: fn => void teardown.push(fn) }
  const { child, killGroup } = spawnDisposable(host, file, args, {
    env: opts.env,
    stdio: ['ignore', 'pipe', 'pipe'],
    graceMs,
  })
  const groupPid = child.pid
  if (groupPid !== undefined) liveGroups.add(groupPid)
  return new Promise(resolve => {
    const out: Record<'stdout' | 'stderr', Buffer[]> = { stdout: [], stderr: [] }
    let outBytes = 0
    let overflow = false
    let timedOut = false
    let spawnError: NodeJS.ErrnoException | null = null
    let killError: unknown = null
    let killing: Promise<void> | null = null
    let exitedAt: number | null = null
    let heldPipes: readonly string[] = []
    const stopGroup = (start: () => Promise<unknown>): Promise<void> =>
      (killing ??= Promise.resolve()
        .then(start)
        .then(
          () => undefined,
          (err: unknown) => {
            killError = err
            child.stdout?.destroy()
            child.stderr?.destroy()
          },
        ))
    const timer = setTimeout(() => {
      timedOut = true
      void stopGroup(() => killGroup('SIGTERM'))
    }, opts.timeoutMs)
    let idleHang: TestChildIdleHang | null = null
    const idleWatch = opts.idle
    let progressBytes = 0
    let grewAt = performance.now()
    const idleTimer =
      idleWatch === null
        ? null
        : setInterval(
            () => {
              const size = fileBytes(idleWatch.progressPath)
              if (size !== progressBytes) {
                progressBytes = size
                grewAt = performance.now()
              } else if (killing === null && performance.now() - grewAt >= idleWatch.idleMs) {
                idleHang = { idleMs: idleWatch.idleMs, progressBytes }
                void stopGroup(() => killGroup('SIGKILL'))
              }
            },
            Math.min(1000, Math.max(20, Math.floor(idleWatch.idleMs / 8))),
          )
    const capture = (stream: Readable | null, key: 'stdout' | 'stderr') =>
      stream?.on('data', (chunk: Buffer) => {
        if (overflow) return
        outBytes += chunk.length
        if (outBytes > opts.maxOutputBytes) {
          overflow = true
          // Already draining: an escaped process that never stops writing must not keep the drain going.
          if (exitedAt !== null) {
            child.stdout?.destroy()
            child.stderr?.destroy()
          }
          void stopGroup(() => killGroup('SIGTERM'))
          return
        }
        out[key].push(chunk)
      })
    capture(child.stdout, 'stdout')
    capture(child.stderr, 'stderr')
    child.on('error', err => {
      spawnError = err
      // Never spawned: no `exit` / group to reap, and `close` is not guaranteed.
      if (groupPid === undefined) void finish(null, null)
    })
    // Exit (not close): a lingering grandchild holding the pipe keeps `close` pending until its group is reaped, and
    // one that left the group keeps it pending for its whole life. Dropping the drained pipes lets `close` fire.
    child.on('exit', () => {
      exitedAt = performance.now()
      void stopGroup(() => Promise.all(teardown.map(fn => fn())))
        .then(() => (killError === null ? drainExitedChild(child) : []))
        .then(held => (heldPipes = held))
    })
    let settled = false
    const finish = async (code: number | null, signal: NodeJS.Signals | null): Promise<void> => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (idleTimer !== null) clearInterval(idleTimer)
      const endedAt = exitedAt ?? performance.now()
      await (killing ?? stopGroup(() => Promise.all(teardown.map(fn => fn()))))
      if (groupPid !== undefined) liveGroups.delete(groupPid)
      const ms = Math.round(endedAt - t0)
      const stdout = Buffer.concat(out.stdout).toString('utf8')
      let stderr = Buffer.concat(out.stderr).toString('utf8')
      if (killError)
        stderr += `\nfast-test-spawn: ${String((killError as Error).message ?? killError)}\n`
      const cmd = `${file} ${args.join(' ')}`
      if (heldPipes.length > 0) {
        const leak =
          `fast-test-spawn: leaked process: ${heldPipes.join(' + ')} still held after the test's process group ` +
          `was gone (a process it started in another group outlived it): ${cmd.replace(/\s+/g, ' ')}\n`
        stderr += `\n${leak}`
        // Callers drop a passing child's stderr, so the runner's own log names the leak too.
        process.stderr.write(leak)
      }
      let err: TestChildError | null = null
      if (spawnError) {
        const e: NodeJS.ErrnoException = spawnError
        err = childError(e.message, { code: e.code ?? 'ESPAWN', signal: null, killed: false })
      } else if (overflow) {
        err = childError(`Command output exceeded ${opts.maxOutputBytes} bytes: ${cmd}`, {
          code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER',
          signal,
          killed: false,
        })
      } else if (idleHang !== null) {
        const why = `no TAP growth for ${idleHang.idleMs}ms after ${idleHang.progressBytes} byte(s)`
        err = childError(`Command hung (${why}): ${cmd}`, { code, signal, killed: true })
      } else if (timedOut || code !== 0 || signal !== null) {
        const why = timedOut ? `timed out after ${opts.timeoutMs}ms` : `exit ${code ?? signal}`
        err = childError(`Command failed (${why}): ${cmd}`, { code, signal, killed: timedOut })
      }
      resolve({ err, stdout, stderr, ms, idleHang })
    }
    child.on(
      'close',
      (code: number | null, signal: NodeJS.Signals | null) => void finish(code, signal),
    )
  })
}
