import { spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { closeSync, openSync } from 'node:fs'
import { releaseClaims } from './coord-backlog-drainer.mts'

/**
 * Start a claimed wave's dispatch with its stdout in `stdoutPath`. If the log cannot be opened or the spawn throws, no
 * child exists whose `close` would settle the wave: hand every claim back (even a retried stream whose branch already
 * exists) and free the subsystem locks, then rethrow.
 */
export function startDispatch(o: {
  readonly command: readonly string[]
  readonly stdoutPath: string
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly backlog: string
  readonly ids: readonly string[]
  readonly launches: Parameters<typeof releaseClaims>[2]
  readonly releaseLocks: () => void
}): ChildProcess {
  const [program, ...args] = o.command
  try {
    // The drainer's lock fd is never passed on (no stdio[3]): kovo-dispatch and every detached review / P0 dispatch it
    // starts would inherit it and hold the drainer lock forever. The claim is already published, so a successor
    // drainer that wins the lock while this dispatch still registers its DAG cannot plan the same items again.
    // stdout (the DAG / job summaries the requeue settles on) goes to a file, never a pipe: an orphaned dispatch
    // must outlive a dead drainer. The drainer relays it to stderr (the journal) once the dispatch closes.
    const out = openSync(o.stdoutPath, 'w', 0o600)
    try {
      return spawn(program, args, { cwd: o.cwd, env: o.env, stdio: ['ignore', out, 2] })
    } finally {
      closeSync(out)
    }
  } catch (err) {
    try {
      releaseClaims(o.backlog, o.ids, o.launches)
    } catch (releaseErr) {
      throw new AggregateError(
        [err, releaseErr],
        `dispatch launch failed (${(err as Error).message}) and its claim release failed ` +
          `(${(releaseErr as Error).message}): claims retained for ${o.ids.join(', ')}`,
      )
    } finally {
      o.releaseLocks()
    }
    throw err
  }
}
