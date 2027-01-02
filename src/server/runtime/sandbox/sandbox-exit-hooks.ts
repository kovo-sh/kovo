/**
 * The process-exit reaping ledger for sandbox containers. An owner of live containers registers one `ExitReaper`;
 * the first registration binds SIGINT / SIGTERM / SIGHUP / `exit`, and each event runs every reaper once under one
 * shared deadline. Reapers drain their own ledgers, so the `exit` pass that follows a signal pass is a no-op.
 */
import { LAB_CONTAINER_RM_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { LAB_DOCKER_ARGV_BATCH_SIZE } from './container-supervisor-contract.ts'

const EXIT_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const
type ExitSignal = (typeof EXIT_SIGNALS)[number]

/** Synchronously removes everything its owner still holds, starting no engine command past `deadlineAtMs`. */
export interface ExitReaper {
  reapSyncAll(deadlineAtMs: number): void
}

const exitReapers = new Set<ExitReaper>()
let hooksBound = false

/** Deadline shared by every reaper of one exit pass; whatever is left is recovered at the next startup. */
export function exitReapDeadline(): number {
  return Date.now() + LAB_CONTAINER_RM_TIMEOUT_MS
}

/** One reaper's failure never keeps the others from running. */
function reapRegistered(): void {
  const deadlineAtMs = exitReapDeadline()
  for (const reaper of exitReapers) {
    try {
      reaper.reapSyncAll(deadlineAtMs)
    } catch (error) {
      console.warn('[sandbox-exit] exit reaper failed; leftovers wait for startup recovery:', error)
    }
  }
}

export interface LabSignalHookTarget {
  once(event: 'exit', listener: () => void): unknown
  prependOnceListener(event: ExitSignal, listener: () => void): unknown
  listenerCount(event: ExitSignal): number
  removeListener(event: 'exit' | ExitSignal, listener: () => void): unknown
}

export interface LabSignalHookOptions {
  reap?: () => void
  reraise?: (signal: ExitSignal) => void
  target?: LabSignalHookTarget
}

/** Bind the reaping pass to the exit signals and `exit`; the defaults are the registered reapers on `process`. */
export function bindLabSignalHooks(options: LabSignalHookOptions = {}): { dispose(): void } {
  const reap = options.reap ?? reapRegistered
  const reraise =
    options.reraise ?? ((signal: ExitSignal) => void process.kill(process.pid, signal))
  const target = options.target ?? process
  const signalHandlers = EXIT_SIGNALS.map(signal => {
    const handler = () => {
      reap()
      // Re-deliver only when no sibling graceful-shutdown listener remains, so HTTP server and SQLite WAL
      // handlers are never preempted; the process then dies by the signal itself (no `process.exit` code).
      if (target.listenerCount(signal) === 0) reraise(signal)
    }
    target.prependOnceListener(signal, handler)
    return { signal, handler }
  })
  target.once('exit', reap)
  return {
    dispose() {
      for (const { signal, handler } of signalHandlers) target.removeListener(signal, handler)
      target.removeListener('exit', reap)
    },
  }
}

/** Add `reaper` to the exit pass (idempotent), binding the process hooks on first use. */
export function registerExitReaper(reaper: ExitReaper): void {
  exitReapers.add(reaper)
  if (hooksBound) return
  hooksBound = true
  bindLabSignalHooks()
}

/** Split a full listing into argv-bounded batches; callers process EVERY batch (no truncation). */
export function dockerArgvBatches<T>(items: readonly T[]): T[][] {
  const batches: T[][] = []
  for (let i = 0; i < items.length; i += LAB_DOCKER_ARGV_BATCH_SIZE) {
    batches.push(items.slice(i, i + LAB_DOCKER_ARGV_BATCH_SIZE))
  }
  return batches
}

/**
 * The single `container rm` argv for every lab removal site: `--volumes` also drops the container's
 * anonymous volumes (a `VOLUME`-declaring DB image otherwise leaks one per run).
 */
export function labContainerRmArgs(...targets: string[]): string[] {
  return ['container', 'rm', '--force', '--volumes', ...targets]
}

/**
 * Docker refused a `container rm` because it is already removing that container (a `--rm` one that just
 * exited, or an earlier `rm` whose CLI timed out).
 */
export const isRemovalInProgress = (failure: string): boolean =>
  failure.toLowerCase().includes('is already in progress')

/**
 * Batched exit-time removal. `rm --force` alone waits the runtime's stop grace (Podman: 10s), so every batch is
 * killed first with an explicit zero-grace stop; a failed stop never blocks the `rm`, which alone may use the full
 * container-removal timeout (`engine` clamps every call to the pass deadline).
 */
export function removeContainersSync(
  targets: Iterable<string>,
  engine: (argv: string[], timeoutMs?: number) => string,
): void {
  for (const batch of dockerArgvBatches([...new Set(targets)])) {
    engine(['container', 'stop', '--time', '0', ...batch])
    engine(labContainerRmArgs(...batch), LAB_CONTAINER_RM_TIMEOUT_MS)
  }
}
