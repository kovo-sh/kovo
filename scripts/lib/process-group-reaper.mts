/**
 * Process-group teardown shared by the long-running script harnesses (run-batch, run-babysitter,
 * benchmark-agentic-matrix, run-micro-exercises). Every tracked child is spawned `detached: true`,
 * so its pid is also its process-group id and `process.kill(-pid, ...)` reaches every grandchild
 * (ssh, docker CLI, nested node) — not just the direct child.
 *
 * Teardown is always SIGTERM -> bounded grace -> SIGKILL, and a vanished group or one owned by another user is a
 * clean no-op. What the refusals of `kill` mean on each platform is known here only (`trySignal`). Once a tracked leader exits, any same-group stragglers it left behind are reaped too, so a
 * harness never orphans grandchildren on abort, timeout, or a normal exit.
 */
import {
  spawn,
  type ChildProcess,
  type ChildProcessByStdio,
  type SpawnOptions,
  type SpawnOptionsWithStdioTuple,
  type StdioNull,
  type StdioPipe,
} from 'node:child_process'
import type { Readable } from 'node:stream'

/** Default SIGTERM -> SIGKILL escalation window for a tracked process group. */
export const PROCESS_GROUP_GRACE_MS = 5_000
const GROUP_POLL_MS = 25

/** `sent`: at least one process got it; `gone`: no such process / group; `denied`: only other users' processes left. */
export type SignalDelivery = 'sent' | 'gone' | 'denied'

/** Where a signal is sent: `process`, or a stand-in with the answers of another platform. */
interface SignalHost {
  readonly platform: NodeJS.Platform
  kill(target: number, signal: NodeJS.Signals | 0): unknown
}

type SignalAttempt =
  | { readonly delivery: 'sent' | 'gone' }
  | { readonly delivery: 'denied'; readonly error: unknown }

/**
 * macOS answers `EPERM` for a group whose members have all finished but are not collected by their parent yet, and
 * `ESRCH` once they are: for a group there, both mean `gone`. Linux signals such a group without an error.
 */
function trySignal(target: number, signal: NodeJS.Signals | 0, host: SignalHost): SignalAttempt {
  try {
    host.kill(target, signal)
    return { delivery: 'sent' }
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException
    if (code === 'ESRCH') return { delivery: 'gone' }
    if (code !== 'EPERM') throw error
    if (target < 0 && host.platform === 'darwin') return { delivery: 'gone' }
    return { delivery: 'denied', error }
  }
}

/** `process.kill(target, signal)` (`-pid` = a whole group) with its expected refusals as outcomes. */
export function deliverSignal(
  target: number,
  signal: NodeJS.Signals | 0,
  host: SignalHost = process,
): SignalDelivery {
  return trySignal(target, signal, host).delivery
}

/**
 * Signal process group `pid` (`0` probes liveness) for a caller that must not miss a refusal: true when sent, false when
 * the group is gone (or never started: no pid), and the original error when it is denied. `gone` can come before the
 * `exit` event of the caller's own child, so a caller that needs that exit still waits for it.
 */
export function signalGroupOrThrow(
  pid: number | undefined,
  signal: NodeJS.Signals | 0,
  host: SignalHost = process,
): boolean {
  if (!pid) return false
  const attempt = trySignal(-pid, signal, host)
  if (attempt.delivery === 'denied') throw attempt.error
  return attempt.delivery === 'sent'
}

/** Signal every member of process group `pid` (`0` probes liveness); false when no member we may signal is left. */
export function signalGroup(pid: number | undefined, signal: NodeJS.Signals | 0): boolean {
  return pid ? deliverSignal(-pid, signal) === 'sent' : false
}

export interface GroupReapOutcome {
  /** Signals actually delivered to a live group, in order (empty: the group was already gone). */
  readonly signals: readonly NodeJS.Signals[]
}

/** SIGTERM group `pid`, poll until every member is gone or `graceMs` elapses, then SIGKILL survivors. */
export async function reapGroup(
  pid: number | undefined,
  graceMs: number = PROCESS_GROUP_GRACE_MS,
): Promise<GroupReapOutcome> {
  const signals: NodeJS.Signals[] = []
  if (!signalGroup(pid, 'SIGTERM')) return { signals }
  signals.push('SIGTERM')
  const deadline = Date.now() + graceMs
  while (Date.now() < deadline) {
    await new Promise(r => setTimeout(r, GROUP_POLL_MS))
    if (!signalGroup(pid, 0)) return { signals }
  }
  if (signalGroup(pid, 'SIGKILL')) signals.push('SIGKILL')
  return { signals }
}

/** Run-scoped set of detached child process groups with deterministic teardown. */
export class ProcessGroupSet {
  readonly #live = new Map<number, ChildProcess>()
  readonly #graceMs: number

  constructor(graceMs: number = PROCESS_GROUP_GRACE_MS) {
    this.#graceMs = graceMs
  }

  /** Track a `detached: true` child; when its leader exits, same-group stragglers are reaped. */
  track<T extends ChildProcess>(child: T): T {
    const pid = child.pid
    if (!pid) return child
    this.#live.set(pid, child)
    child.once('exit', () => {
      void reapGroup(pid, this.#graceMs).finally(() => this.#live.delete(pid))
    })
    return child
  }

  /** `spawn` the command as its own process-group leader (`detached: true`) and track it. */
  spawn(
    command: string,
    args: readonly string[],
    options: SpawnOptionsWithStdioTuple<StdioNull, StdioPipe, StdioPipe>,
  ): ChildProcessByStdio<null, Readable, Readable>
  spawn(command: string, args: readonly string[], options: SpawnOptions): ChildProcess
  spawn(command: string, args: readonly string[], options: SpawnOptions): ChildProcess {
    return this.track(spawn(command, args, { ...options, detached: true }))
  }

  /** Fire-and-forget: deliver `signal` to every group now, SIGKILL survivors after the grace (unref'd timer). */
  signalAll(signal: NodeJS.Signals): void {
    for (const pid of this.#live.keys()) {
      if (!signalGroup(pid, signal)) continue
      setTimeout(() => signalGroup(pid, 'SIGKILL'), this.#graceMs).unref()
    }
  }

  /** SIGTERM -> grace -> SIGKILL every tracked group; resolves once all are gone. */
  async reapAll(): Promise<void> {
    await Promise.all([...this.#live.keys()].map(pid => reapGroup(pid, this.#graceMs)))
  }

  /**
   * Bind teardown to the host process: SIGINT/SIGTERM reap every group (graceful escalation) and a
   * process `exit` (including `process.exit()` from another handler or an uncaught exception)
   * synchronously SIGKILLs whatever is still alive. Returns the unbind function.
   */
  bindProcessTeardown(): () => void {
    const onSignal = (): void => void this.reapAll()
    const onExit = (): void => {
      for (const pid of this.#live.keys()) signalGroup(pid, 'SIGKILL')
    }
    process.once('SIGINT', onSignal)
    process.once('SIGTERM', onSignal)
    process.once('exit', onExit)
    return () => {
      process.off('SIGINT', onSignal)
      process.off('SIGTERM', onSignal)
      process.off('exit', onExit)
    }
  }
}

/** Run `body` with a fresh bound `ProcessGroupSet`; every group is reaped before the result settles. */
export async function withProcessGroupTeardown<T>(
  body: (groups: ProcessGroupSet) => Promise<T>,
  graceMs: number = PROCESS_GROUP_GRACE_MS,
): Promise<T> {
  const groups = new ProcessGroupSet(graceMs)
  const unbind = groups.bindProcessTeardown()
  try {
    return await body(groups)
  } finally {
    await groups.reapAll()
    unbind()
  }
}
