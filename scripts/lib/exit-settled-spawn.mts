/**
 * Exit-settled child capture for the standing merge-queue consumer's awaited children (merge-queue-consumer.mts
 * `spawnGroup`: the consume cycle, the legacy merge command, red-revert; merge-train-standing-consumer.mts: the
 * post-landing recheck).
 *
 * A child's `'close'` event waits until EVERY holder of its stdio pipes has closed them, not just the child: a
 * descendant that inherits the pipe and outlives the child (a daemonized OpenSSH `ControlPersist` master, a `&`
 * background job of a gate script) keeps `'close'` pending for its whole life — with zero children left under the
 * awaiting process and nothing logged (kovo-pool-sync.mjs settles on exit + EOF for the same reason). So the output
 * goes to a private 0600 capture file instead of a pipe and the result settles on the child's OWN `'exit'` (or its
 * spawn failure): a descendant holding the file descriptor can no longer hold the await.
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { type ChildExit, closeExit } from './merge-infra-verdict.mts'

export interface ExitSettledResult {
  readonly exit: ChildExit
  /** Everything the child wrote to the capture file up to its exit (stdout; stderr too when captured). */
  readonly output: string
}

export interface ExitSettledChild {
  readonly child: ChildProcess
  /** Settles on the child's own exit or spawn failure; rejects only when the capture file cannot be read back. */
  readonly settled: Promise<ExitSettledResult>
}

/** `stderr: 'capture'` writes stderr into the same capture file; `'inherit'` passes this process's stderr through. */
export function spawnExitSettled(
  cmd: string,
  args: readonly string[],
  o: {
    readonly cwd: string
    readonly env: NodeJS.ProcessEnv
    readonly detached: boolean
    readonly stderr: 'capture' | 'inherit'
  },
): ExitSettledChild {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'exit-capture-'))
  const file = join(dir, 'output')
  let child: ChildProcess
  try {
    const fd = openSync(file, 'w', 0o600)
    try {
      child = spawn(cmd, [...args], {
        cwd: o.cwd,
        env: o.env,
        detached: o.detached,
        stdio: ['ignore', fd, o.stderr === 'capture' ? fd : 'inherit'],
      })
    } finally {
      closeSync(fd) // the child holds its own copy
    }
  } catch (err) {
    rmSync(dir, { recursive: true, force: true })
    throw err
  }
  const settled = new Promise<ExitSettledResult>((resolve, reject) => {
    let spawnError = ''
    let done = false
    const finish = (exit: ChildExit) => {
      if (done) return
      done = true
      try {
        resolve({ exit, output: readFileSync(file, 'utf8') })
      } catch (err) {
        reject(new Error(`child output capture ${file} unreadable: ${(err as Error).message}`))
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }
    child.on('error', err => {
      spawnError ||= err.message
      // Never started (ENOENT, EACCES, EMFILE ...): no `exit` is guaranteed to follow.
      if (child.pid === undefined) finish({ kind: 'spawn_error', message: spawnError })
    })
    child.on('exit', (code, signal) =>
      finish(
        spawnError ? { kind: 'spawn_error', message: spawnError } : closeExit(code, signal, ''),
      ),
    )
  })
  return { child, settled }
}
