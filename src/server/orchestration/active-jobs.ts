/**
 * The one owner of an engine's active jobs. A job is in this list from the moment it is admitted until its scope ends
 * (also after an error or an abort), so run cleanup, the scheduler and the delete guard all see it. Only `admit` makes
 * an `ExecAdmittedJob`, and a broker grant is built only for one: work nobody registered cannot send anything.
 */
import type { ClaimHandle } from '../assignment-claim.ts'
import type { TeardownHost } from '../core/fx/run-scope.ts'
import type { AdmittedJob } from '../../shared/brands.ts'
import type { ExecActiveJob, ExecAdmittedJob } from './exec-exchange.ts'

export class ActiveJobs {
  readonly #jobs = new Map<string, ExecAdmittedJob>()
  /** Admitted jobs that left the list while a person decides; only these can `resume`. */
  readonly #parked = new Set<ExecAdmittedJob>()

  /** Register the claimed assignment's job now; it leaves the list when `scope` ends. */
  admit(
    scope: TeardownHost,
    claim: Pick<ClaimHandle, 'assignment'>,
    origins: Iterable<string>,
    options: Pick<ExecActiveJob, 'controller' | 'holdsWorkerSlot'>,
  ): ExecAdmittedJob {
    const active: ExecActiveJob = {
      assignment: claim.assignment,
      origins: new Set(origins),
      controller: options.controller,
      holdsWorkerSlot: options.holdsWorkerSlot,
    }
    const job = active as AdmittedJob<ExecActiveJob>
    // Teardown first: an already ended scope throws here, before anything is registered.
    scope.defer(() => this.#end(job))
    this.#jobs.set(job.assignment.id, job)
    return job
  }

  /** Take a job out of the list while it waits for a person's approval. A job that is not listed stays as it is. */
  park(job: ExecAdmittedJob): void {
    if (this.#jobs.get(job.assignment.id) !== job) return
    this.#jobs.delete(job.assignment.id)
    this.#parked.add(job)
  }

  /** Put a parked job back. A job whose scope ended, or that was removed while parked, never comes back. */
  resume(job: ExecAdmittedJob): void {
    if (this.#parked.delete(job)) this.#jobs.set(job.assignment.id, job)
  }

  /** Drop an assignment's job before its scope ends: it lost its authorization or its approval. */
  remove(assignmentId: string): void {
    this.#jobs.delete(assignmentId)
    for (const job of this.#parked) if (job.assignment.id === assignmentId) this.#parked.delete(job)
  }

  /** Abort and drop every job of a run whose state is being cleaned up. */
  disposeRun(runId: string): void {
    for (const job of this.#parked) if (job.assignment.runId === runId) this.#parked.delete(job)
    for (const [id, job] of this.#jobs) {
      if (job.assignment.runId !== runId) continue
      job.controller.abort(new Error('run state cleaned up'))
      this.#jobs.delete(id)
    }
  }

  has(assignmentId: string): boolean {
    return this.#jobs.has(assignmentId)
  }

  get(assignmentId: string): ExecAdmittedJob | undefined {
    return this.#jobs.get(assignmentId)
  }

  keys(): MapIterator<string> {
    return this.#jobs.keys()
  }

  values(): MapIterator<ExecAdmittedJob> {
    return this.#jobs.values()
  }

  get size(): number {
    return this.#jobs.size
  }

  /** Ends only this very job: a newer job of the same assignment keeps its place. */
  #end(job: ExecAdmittedJob): void {
    this.#parked.delete(job)
    if (this.#jobs.get(job.assignment.id) === job) this.#jobs.delete(job.assignment.id)
  }
}
