/** Reads the records of "End the loop" (`loop-end.ts`) back as one group of four steps per attempt. */
import {
  cleanDetail,
  END_STEP_NAMES,
  type EndEndedRecord,
  type EndStartedRecord,
  type LoopEndDetail,
  type LoopEndStepKind,
  type LoopStopReason,
} from './loop-end.ts'
import { spanOf, type LoopSpan } from './loop-span.ts'
import { cleanTexts, type AtomicState } from './step-record.ts'

type Clean = (text: string) => string

/** What came of a step, for its row. */
export type LoopEndResult =
  | { readonly kind: 'stop_reason_recorded'; readonly reason: LoopStopReason }
  | { readonly kind: 'remaining_agents_stopped'; readonly agents: number }
  | {
      readonly kind: 'open_proofs_settled'
      readonly confirmed: number
      readonly rejected: number
      readonly failed: number
    }
  | {
      readonly kind: 'results_saved'
      /** Null: not recorded, or not saved. */
      readonly untested: number | null
      readonly unsettled: number | null
    }

export interface LoopEndStepRow {
  readonly stepId: string
  readonly kind: LoopEndStepKind
  readonly name: string
  readonly startedAt: number
  readonly state: AtomicState
  /** Null until it ended. */
  readonly result: LoopEndResult | null
}

/** "End the loop" of one attempt. */
export interface LoopEndRow {
  readonly key: string
  readonly name: string
  readonly state: LoopSpan
  readonly steps: readonly LoopEndStepRow[]
}

export type StoredEndStep =
  | { readonly kind: 'open'; readonly record: EndStartedRecord }
  | { readonly kind: 'ended'; readonly record: EndEndedRecord }

const ORDER = Object.keys(END_STEP_NAMES)
const kindOf = (step: StoredEndStep): LoopEndStepKind =>
  step.kind === 'open' ? step.record.kind : step.record.detail.kind

function resultOf(detail: LoopEndDetail): LoopEndResult {
  switch (detail.kind) {
    case 'stop_reason_recorded':
      return detail
    case 'remaining_agents_stopped':
      return { kind: detail.kind, agents: detail.agentIds.length }
    case 'open_proofs_settled': {
      const of = (kind: string) => detail.proofs.filter(({ verdict }) => verdict.kind === kind)
      return {
        kind: detail.kind,
        confirmed: of('confirmed').length,
        rejected: of('rejected').length,
        failed: of('failed').length,
      }
    }
    case 'results_saved': {
      const { kind, untestedCount, unsettled } = detail
      return { kind, untested: untestedCount, unsettled: unsettled?.length ?? null }
    }
  }
}

/** `live`: the run is executing, and in the attempt the step belongs to. */
export function endStepRow(step: StoredEndStep, live: boolean, clean: Clean): LoopEndStepRow {
  const { stepId, startedAt } = step.record
  const kind = kindOf(step)
  const row = { stepId, kind, name: END_STEP_NAMES[kind], startedAt }
  if (step.kind === 'open')
    return {
      ...row,
      state: live ? { kind: 'running' } : { kind: 'did_not_finish', label: 'did not finish' },
      result: null,
    }
  const { durationMs, error, detail } = step.record
  const state = error
    ? ({ kind: 'failed', durationMs, error: cleanTexts(error, clean) } as const)
    : ({ kind: 'succeeded', durationMs } as const)
  return { ...row, state, result: resultOf(detail) }
}

/** `attempts`: every attempt of the run, oldest first; only the last can be live. One that did not end has no row. */
export function endRows(
  steps: readonly StoredEndStep[],
  attempts: readonly string[],
  runIsExecuting: boolean,
  clean: Clean,
): LoopEndRow[] {
  const byAttempt = Map.groupBy(steps, ({ record }) => record.attemptId)
  return attempts.flatMap((attemptId, index) => {
    const own = byAttempt.get(attemptId)
    if (!own) return []
    const live = runIsExecuting && index === attempts.length - 1
    // The first three start together, so time alone does not order them.
    const rows = own
      .map(step => endStepRow(step, live, clean))
      .sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind))
    return {
      key: index === 0 ? 'end_the_loop' : `end_the_loop~${index + 1}`,
      name: attempts.length > 1 ? `End the loop (attempt ${index + 1})` : 'End the loop',
      state: spanOf(rows),
      steps: rows,
    }
  })
}

/** What a step recorded; null until it ended. */
export const endDetailOf = (step: StoredEndStep, clean: Clean): LoopEndDetail | null =>
  step.kind === 'ended' ? cleanDetail(step.record.detail, clean) : null
