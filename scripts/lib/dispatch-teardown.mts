/**
 * NO-DEVBOX-WORK a: no orphaned worker trees after a cancelled dispatch. run-batch already spawns every job as its own
 * process group (`detached: true`, process-group-reaper `ProcessGroupSet`) and reaps the groups on SIGTERM / SIGINT;
 * remote-exec forwards that SIGTERM to the remote CMD_PID group over ssh (pool-remote-run rescue). Two holes stay:
 *
 *  - SIGHUP (the operator's terminal / ssh session closes): the dispatcher died by default, and its detached job groups
 *    never saw the hangup. `installHangupAsTerm` re-delivers it as a real SIGTERM to this process, so the one existing
 *    SIGTERM teardown (or, with no listener, the default termination) runs. Installed at each CLI entry.
 *  - `exit` (an uncaught exception / `process.exit` while jobs run): `sweepGroupOnExit` keeps a process-wide set of
 *    live job groups and SIGTERMs them synchronously at `exit`, so remote-exec still runs its remote rescue and a
 *    local worker checkpoints instead of running on detached. Each group leaves the set when its job closes.
 */
import { signalGroup } from './process-group-reaper.mts'

interface SignalProcess {
  readonly pid: number
  on(event: 'SIGHUP', listener: () => void): unknown
  off(event: 'SIGHUP', listener: () => void): unknown
  kill(pid: number, signal: NodeJS.Signals): unknown
}

/** SIGHUP -> SIGTERM on `proc` itself; returns the unbind function. */
export function installHangupAsTerm(proc: SignalProcess = process): () => void {
  const onHangup = (): void => void proc.kill(proc.pid, 'SIGTERM')
  proc.on('SIGHUP', onHangup)
  return () => void proc.off('SIGHUP', onHangup)
}

const liveGroups = new Set<number>()
let exitSweepBound = false

/** SIGTERM every still-registered group now (the `exit` listener; exported for the in-process test). */
export function sweepLiveGroups(
  signal: (pid: number) => boolean = pid => signalGroup(pid, 'SIGTERM'),
): number[] {
  const hit = [...liveGroups].filter(pid => signal(pid))
  liveGroups.clear()
  return hit
}

/** Register job group `pid` for the process `exit` sweep (one listener per process); returns the unregister. */
export function sweepGroupOnExit(pid: number | undefined): () => void {
  if (!pid) return () => {}
  if (!exitSweepBound) {
    process.once('exit', () => void sweepLiveGroups())
    exitSweepBound = true
  }
  liveGroups.add(pid)
  return () => void liveGroups.delete(pid)
}
