/**
 * What a new worker may be given as its subject (type-only, never executed): a fix check names its finding, and a worker
 * of any other phase names none. Checked by `tsconfig.json` and `tsconfig.strict.json`.
 */
import type { RunsRepository } from '../../src/server/storage/repos/runs.ts'
import type { Run } from '../../src/server/store.ts'
import type { FindingSubject, FixPhase, WorkerSubject } from '../../src/shared/worker-subject.ts'

declare const runs: Pick<RunsRepository, 'makeWorker'>
declare const run: Run
declare const fixPhase: FixPhase
declare const finding: FindingSubject
declare const planStep: Extract<WorkerSubject, { kind: 'plan_step' }>
declare const text: string

runs.makeWorker(run, fixPhase, undefined, 'T', 'O', { subject: finding })
runs.makeWorker(run, 'investigation', undefined, 'T', 'O')
runs.makeWorker(run, 'verification', undefined, 'T', 'O', { sourceOrigins: [] })

// @ts-expect-error a fix check names its finding
runs.makeWorker(run, fixPhase, undefined, 'T', 'O', { sourceOrigins: [] })
// @ts-expect-error a fix check does not work on a plan step
runs.makeWorker(run, fixPhase, undefined, 'T', 'O', { subject: planStep })
// @ts-expect-error plain text does not say what it is the id of
runs.makeWorker(run, fixPhase, undefined, 'T', 'O', { subject: text })
// @ts-expect-error a worker of another phase has no subject
runs.makeWorker(run, 'investigation', undefined, 'T', 'O', { subject: finding })
