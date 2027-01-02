import { type CheckCoverage } from '../../../domain.ts'
import { ExecServiceModule, type ExecCoreServices } from '../exec-exchange.ts'
import type { PersonaSessionClone } from '../../boundary/auth/persona-auth.ts'
import type { HiddenText } from '../../core/redact/hidden-text.ts'
import { OnWorker } from '../../storage/assignment-machine.ts'
import type { Assignment, Run } from '../../store.ts'

export interface ExecWorkerHost extends ExecCoreServices {
  workerSessionClones: Map<string, Array<{ handle: string; clone: PersonaSessionClone }>>
}

/** Terminal assignment handoff (result artifact, status, persona-clone disposal, worker message + event). */
export class ExecWorkerRunner extends ExecServiceModule<ExecWorkerHost> {
  completeWorker(
    worker: Assignment,
    run: Run,
    outcome: HiddenText,
    artifactIds: string[],
    checks?: CheckCoverage[],
  ) {
    const result = this.storage.addArtifact(run, worker, 'handoff', 'result.md', [
      '# Result', '', outcome, '', 'Evidence: ' + artifactIds.join(', '),
    ].join('\n'), 'result')
    const finished = this.storage.sendWorker(worker.id, OnWorker.Finish(), { outcome, ...(checks ? { checks } : {}) })
    const trackedClones = this.host.workerSessionClones.get(worker.id)
    if (trackedClones) {
      for (const entry of trackedClones) entry.clone.dispose()
      this.host.workerSessionClones.delete(worker.id)
    }
    if (!finished.ok) return // it ended before its result came
    this.storage.message(run.id, worker.id, 'worker', outcome, undefined, [...artifactIds, result.id])
    this.storage.event(run.id, 'worker.complete', worker.title + ' completed.', {
      assignmentId: worker.id, artifactId: artifactIds[0] ?? result.id,
    })
  }
}
