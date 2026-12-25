/**
 * One detached background launch of pre-enqueue's static ratchets (`pre-enqueue-static-ratchets.mts`), in its own process
 * group so `killGroup` stops the whole lane. A lane never outlives its owner: the owner holds the only write end of a
 * pipe (the lane's fd 4), which the kernel closes however the owner dies. A signal handler could not do this: the owner
 * blocks in `spawnSync` (typecheck, FIFO wait), where no JS handler runs, and SIGKILL has none.
 */
import { spawn } from 'node:child_process'
import type { Socket } from 'node:net'

type Env = NodeJS.ProcessEnv

/**
 * A lane runs on Node's default heap, like the merge gate's lanes (gate-static.sh under the daemon env): an inherited
 * `--max-old-space-size` (run-fast-tests.sh exports a 2 GB test-child heap) OOM-aborts the shared-parse runner (SIGABRT,
 * every self-check INCONCLUSIVE). Other NODE_OPTIONS pass through untouched.
 */
function staticLaneEnv(env: Env): Env {
  const kept = (env.NODE_OPTIONS ?? '')
    .split(' ')
    .filter(o => o && !o.startsWith('--max-old-space-size'))
  const { NODE_OPTIONS: _inherited, ...rest } = env
  return kept.length ? { ...rest, NODE_OPTIONS: kept.join(' ') } : rest
}

/**
 * The owner-death watcher blocks on fd 4 until EOF, then signals the FIFO (the owner's orphaned `head` wait returns),
 * and, from a session of its own (it must survive the group kill), kills the lane's group before removing the run's temp
 * root, so nothing re-creates files there. The lane's EXIT trap stops the watcher of a finished lane.
 */
const WATCH_OWNER =
  '{ read -r <&4; printf x >&3; ' +
  `exec setsid bash -c 'kill -KILL -- "-$1"; rm -rf -- "$2"' _ "$$" "\${D%/*}" 3>&- 4<&-; } &\n`

/**
 * `bash` runs `argv` (stdout `out.log`, stderr `err.log`), records its status into `rc` (written last, atomically),
 * then writes one byte to the inherited FIFO fd 3 on exit. `argv` never inherits fd 3 or 4: a daemon it spawns must not
 * hold either open. `dir` is a direct child of the run's temp root.
 */
export function launch(
  wt: string,
  dir: string,
  argv: string[],
  fifo: number,
  env: Env,
): number | undefined {
  const script =
    WATCH_OWNER +
    'W=$!\n' +
    `trap 'kill "$W"; printf x >&3' EXIT\n` +
    '"$@" >"$D/out.log" 2>"$D/err.log" 3>&- 4<&-; echo "$?" >"$D/rc.tmp" && mv "$D/rc.tmp" "$D/rc"'
  const child = spawn('bash', ['-c', script, 'pre-enqueue-static', ...argv], {
    cwd: wt,
    env: { ...staticLaneEnv(env), D: dir },
    detached: true,
    stdio: ['ignore', 'ignore', 'ignore', fifo, 'pipe'],
  })
  // A spawn failure leaves `pid` undefined (the caller's inconclusive 'spawn'); its later async 'error' event
  // carries nothing new and must not crash the host process as an unhandled event.
  child.once('error', () => undefined)
  child.unref()
  // Held open for the owner's lifetime, but never what keeps its event loop alive.
  ;(child.stdio[4] as Socket | null | undefined)?.unref()
  return child.pid
}

export function killGroup(pid: number): void {
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (err) {
    // ESRCH: the group already exited. Anything else (EPERM) is a real fault.
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
  }
}
