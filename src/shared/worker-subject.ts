/** What a worker works on. Its stored `stepId` holds the id of a plan step, a finding or a stored proof, by phase. */
import type { WorkerPhase } from '../domain.ts'
import { assertNever } from './run-status.ts'

export type WorkerSubject =
  | { readonly kind: 'plan_step'; readonly stepId: string }
  | { readonly kind: 'finding'; readonly findingId: string }
  | { readonly kind: 'stored_proof'; readonly replaySpecId: string }
  | { readonly kind: 'none' }

/** The one place that reads the column. */
export function workerSubjectOf(worker: {
  readonly phase: WorkerPhase
  readonly stepId: string | null
}): WorkerSubject {
  const { phase, stepId } = worker
  if (!stepId) return { kind: 'none' }
  switch (phase) {
    // Only an older Kovo made workers for a plan step. An inventory worker never had a subject.
    case 'discovery':
    case 'threat_model':
    case 'investigation':
      return { kind: 'plan_step', stepId }
    // Only an older Kovo queued the replay of a stored proof. A baseline check has no subject.
    case 'verification':
      return { kind: 'stored_proof', replaySpecId: stepId }
    case 'retest':
    case 'patch_trial':
      return { kind: 'finding', findingId: stepId }
    default:
      return assertNever(phase, 'Unhandled WorkerPhase')
  }
}
