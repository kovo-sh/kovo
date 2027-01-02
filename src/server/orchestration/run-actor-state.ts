/**
 * C15 split of `src/server/run-actor.ts` — per-run supervision state:
 *  - the structured `TaskSupervisor` backed by `RunContext` (`trackTask` + chained `AbortController`s), whose
 *    per-task abort links are owned by a per-task `core/fx` scope that detaches them when the task settles;
 *  - the idempotent process-level `unhandledRejection` safety net for orphaned run aborts.
 * `run-actor.ts` re-exports every public symbol here unchanged.
 */
import { KillSwitchTrippedError } from '../kill-switch.ts'
import { redact } from '../redact.ts'
import { RunAbortError, RunContext } from '../run-context.ts'
import { RunScope as NativeRunScope } from '../core/fx/run-scope.ts'
import type {
  OrphanedRejectionLogEntry,
  SpawnTaskOptions,
  SupervisedTask,
  TaskDrainResult,
} from './run-actor-types.ts'

interface ActiveSupervisedTask {
  id: number
  label: string
  controller: AbortController
  settled: Promise<void>
}

export class TaskSupervisor {
  readonly context: RunContext
  private readonly tasks = new Map<number, ActiveSupervisedTask>()
  private nextTaskId = 1
  private draining = false

  constructor(context: RunContext) {
    this.context = context
  }

  get activeCount(): number {
    return this.tasks.size
  }

  activeLabels(): string[] {
    return [...this.tasks.values()].map(task => task.label)
  }

  get isDraining(): boolean {
    return this.draining || this.context.isDraining || this.context.isDisposed
  }

  /** Mark this supervisor as draining immediately so new spawns fail fast with `started: false`. */
  markDraining(): void {
    this.draining = true
  }

  /**
   * Spawn a structured async job bound to this run's `RunContext`.
   * The task's `AbortSignal` is automatically chained to `RunContext.signal` (which is chained
   * to `GlobalKillSwitch`) and tracked via `RunContext.trackTask()` so `drainAndDispose()` always
   * aborts and awaits its settlement. Rejections are caught cleanly (never unhandled).
   */
  spawn<T = void>(
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options: SpawnTaskOptions = {},
  ): SupervisedTask<T> {
    const cleanLabel = label.trim() || 'task'
    const id = this.nextTaskId++
    const controller = options.controller ?? new AbortController()
    const runSignal = this.context.signal

    const abortTask = (reason?: unknown) => {
      if (!controller.signal.aborted) {
        try {
          controller.abort(reason ?? new Error(`Task "${cleanLabel}" aborted.`))
        } catch {
          /* already aborted */
        }
      }
    }

    if (this.draining || this.context.isDisposed || this.context.isDraining || runSignal.aborted) {
      abortTask(runSignal.reason ?? new Error(`Run "${this.context.runId}" is stopping.`))
      return {
        id,
        label: cleanLabel,
        controller,
        signal: controller.signal,
        promise: Promise.resolve(undefined),
        started: false,
        abort: abortTask,
      }
    }

    // fx-5: per-task abort links (run signal + optional extra signal) are owned by a native
    // `RunScope` and detached in LIFO order when the task settles — no hand-rolled detach state.
    const links = new NativeRunScope()
    for (const source of options.signal ? [runSignal, options.signal] : [runSignal]) {
      if (source.aborted) {
        abortTask(source.reason)
        continue
      }
      const onAbort = () => abortTask(source.reason)
      source.addEventListener('abort', onAbort, { once: true })
      links.defer(() => source.removeEventListener('abort', onAbort))
    }

    let raw: Promise<T> | T
    try {
      raw = fn(controller.signal)
    } catch (syncError) {
      raw = Promise.reject(syncError)
    }

    const wrapped = Promise.resolve(raw)
      .catch(error => {
        if (!controller.signal.aborted && !runSignal.aborted) {
          try {
            options.onError?.(error)
          } catch {
            /* error observer must never throw */
          }
        }
        return undefined
      })
      .finally(() => {
        void links.dispose().catch(() => undefined)
        this.tasks.delete(id)
      })

    const settled = wrapped.then(
      () => undefined,
      () => undefined,
    )
    this.tasks.set(id, { id, label: cleanLabel, controller, settled })
    this.context.trackTask(cleanLabel, settled)

    return {
      id,
      label: cleanLabel,
      controller,
      signal: controller.signal,
      promise: wrapped,
      started: true,
      abort: abortTask,
    }
  }

  /**
   * Schedule a one-shot timer owned by this run's `RunContext`.
   * Automatically cleared if the run stops, aborts, or disposes before firing.
   */
  scheduleTimer(label: string, delayMs: number, fn: () => void): () => void {
    if (
      this.draining ||
      this.context.isDisposed ||
      this.context.isDraining ||
      this.context.isAborted
    ) {
      return () => {}
    }
    let released = false
    let unregister: () => void = () => {}
    const timer = setTimeout(
      () => {
        if (released) return
        released = true
        unregister()
        if (
          this.draining ||
          this.context.isDisposed ||
          this.context.isDraining ||
          this.context.isAborted
        )
          return
        fn()
      },
      Math.max(0, Math.floor(delayMs)),
    )
    timer.unref?.()
    unregister = this.context.registerTimer(label, timer)
    return () => {
      if (released) return
      released = true
      clearTimeout(timer)
      unregister()
    }
  }

  /** Abort all active child task controllers for this run. */
  abortAll(reason?: unknown): void {
    const abortReason =
      reason ?? new Error(`TaskSupervisor for run "${this.context.runId}" aborted.`)
    for (const task of this.tasks.values()) {
      if (!task.controller.signal.aborted) {
        try {
          task.controller.abort(abortReason)
        } catch {
          /* ignore */
        }
      }
    }
  }

  /** Abort all active tasks and await their settlement up to `timeoutMs`. */
  async drain(timeoutMs = 5_000, reason?: unknown): Promise<TaskDrainResult> {
    const startedAt = Date.now()
    this.draining = true
    this.abortAll(reason)

    const pending = [...this.tasks.values()]
    const total = pending.length
    let drained = 0

    if (total > 0) {
      const tracked = pending.map(entry =>
        entry.settled.then(() => {
          drained += 1
        }),
      )
      const allDone = Promise.allSettled(tracked).then(() => true)
      const capMs = Math.max(0, timeoutMs)
      if (capMs === 0) {
        await Promise.race([allDone, Promise.resolve(false)])
      } else {
        let timer: ReturnType<typeof setTimeout> | undefined
        const timedOut = new Promise<boolean>(resolve => {
          timer = setTimeout(() => resolve(false), capMs)
          timer.unref?.()
        })
        try {
          await Promise.race([allDone, timedOut])
        } finally {
          if (timer !== undefined) clearTimeout(timer)
        }
      }
    }

    return {
      total,
      drained,
      timedOut: Math.max(0, total - drained),
      durationMs: Math.max(0, Date.now() - startedAt),
    }
  }
}

const REJECTION_GUARD_SYMBOL = Symbol.for('kovo.runActorRejectionGuard')

/** Typed classification only: run-teardown error classes plus the platform `AbortError` name. */
export function isOrphanedRunAbortError(reason: unknown): boolean {
  if (reason instanceof KillSwitchTrippedError || reason instanceof RunAbortError) return true
  return (
    typeof reason === 'object' &&
    reason !== null &&
    (reason as { name?: unknown }).name === 'AbortError'
  )
}

/**
 * Install an idempotent `process.on('unhandledRejection')` safety net that records structured diagnostics without
 * crashing the host process. Having a listener turns off Node's own report, so every rejection is logged here: an
 * orphaned run abort as such, anything else as `host.unhandled_rejection`.
 * Calling multiple times is a safe no-op; returns an uninstall function.
 */
export function installRunActorRejectionGuard(
  logger: (entry: OrphanedRejectionLogEntry) => void = entry => {
    process.stderr.write(`${JSON.stringify(entry)}\n`)
  },
): () => void {
  const g = globalThis as Record<
    symbol,
    { listener: (reason: unknown) => void; refCount: number } | undefined
  >
  const existing = g[REJECTION_GUARD_SYMBOL]
  if (existing) {
    existing.refCount += 1
    let released = false
    return () => {
      if (released) return
      released = true
      existing.refCount -= 1
      if (existing.refCount <= 0 && g[REJECTION_GUARD_SYMBOL] === existing) {
        process.off('unhandledRejection', existing.listener)
        delete g[REJECTION_GUARD_SYMBOL]
      }
    }
  }

  const listener = (reason: unknown) => {
    try {
      const text: string = reason instanceof Error ? reason.message : String(reason)
      if (isOrphanedRunAbortError(reason)) {
        const message = text.slice(0, 240)
        logger({ kind: 'run_actor.orphaned_abort_rejection', message, isAbort: true })
        return
      }
      logger({
        kind: 'host.unhandled_rejection',
        name: reason instanceof Error ? reason.name : typeof reason,
        message: redact(text),
        stack: reason instanceof Error && reason.stack ? redact(reason.stack) : null,
        isAbort: false,
      })
    } catch {
      /* logging must never throw */
    }
  }

  const record = { listener, refCount: 1 }
  g[REJECTION_GUARD_SYMBOL] = record
  process.on('unhandledRejection', listener)

  let released = false
  return () => {
    if (released) return
    released = true
    record.refCount -= 1
    if (record.refCount <= 0 && g[REJECTION_GUARD_SYMBOL] === record) {
      process.off('unhandledRejection', record.listener)
      delete g[REJECTION_GUARD_SYMBOL]
    }
  }
}
