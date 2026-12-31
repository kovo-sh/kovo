/**
 * Per-store coordination of final reports that are still waiting on out-of-band callbacks.
 *
 * The `Store` owns one {@link OobDrainCoordinator}; the report finalizer (`orchestration/assignments/report-finalizer.ts`)
 * holds a lease on it while a run's report waits, and the delete paths read and cancel through the same instance
 * (`DeleteExecutionControl.oobDrain`, `Store.deleteRun`). Nothing registers itself at load time, so there is no
 * unregistered state in which a live drain could read as inactive.
 */
import { brandAcrossModuleCopies } from '../js/module-copy-brand.ts'

/** One in-flight finalization: `signal` aborts when the run is stopped or deleted; dispose it when it settles. */
export interface OobDrainLease extends Disposable {
  readonly signal: AbortSignal
}

export class OobDrainCoordinator {
  readonly #leases = new Map<string, Set<AbortController>>()

  /** Hold `runId` as finalizing until the lease is disposed. */
  begin(runId: string): OobDrainLease {
    const controller = new AbortController()
    const held = this.#leases.get(runId) ?? new Set<AbortController>()
    this.#leases.set(runId, held.add(controller))
    return {
      signal: controller.signal,
      [Symbol.dispose]: () => {
        held.delete(controller)
        if (held.size === 0 && this.#leases.get(runId) === held) this.#leases.delete(runId)
      },
    }
  }

  /** True while `runId`'s report waits on late callbacks. */
  isFinalizing(runId: string): boolean {
    return this.#leases.has(runId)
  }

  /** Abort `runId`'s in-flight finalization (run stopped or deleted): it settles without writing a report. */
  cancel(runId: string): void {
    for (const controller of [...(this.#leases.get(runId) ?? [])])
      controller.abort(new Error('Run stopped or deleted during OOB drain.'))
  }
}

/** Thrown by storage when a run row is gone (deleted concurrently); classified by type, never by message text. */
export class RunNotFoundError extends Error {
  static {
    brandAcrossModuleCopies(this, 'RunNotFoundError')
  }

  constructor() {
    super('Run not found.')
    this.name = 'RunNotFoundError'
  }
}

/** Thrown by storage when an assignment row is gone; classified by type, never by message text. */
export class AssignmentNotFoundError extends Error {
  static {
    brandAcrossModuleCopies(this, 'AssignmentNotFoundError')
  }

  constructor() {
    super('Assignment not found.')
    this.name = 'AssignmentNotFoundError'
  }
}

/** SQLite extended result code `SQLITE_CONSTRAINT_FOREIGNKEY` (node:sqlite surfaces it on `errcode`). */
const SQLITE_CONSTRAINT_FOREIGNKEY = 787

/**
 * Identify benign race errors raised when a run is deleted concurrently while async finalization
 * or OOB drain is completing: a typed {@link RunNotFoundError} or a SQLite foreign-key violation
 * (structured result code). Genuine unexpected storage failures (e.g. disk I/O, corruption)
 * return `false` so they are never silently swallowed.
 */
export function isDeletedRunRaceError(error: unknown): boolean {
  if (error instanceof RunNotFoundError) return true
  if (!error || typeof error !== 'object') return false
  const err = error as { code?: unknown; errcode?: unknown; cause?: unknown }
  if (err.errcode === SQLITE_CONSTRAINT_FOREIGNKEY || err.code === 'SQLITE_CONSTRAINT_FOREIGNKEY') return true
  if (err.cause && err.cause !== error) return isDeletedRunRaceError(err.cause)
  return false
}
