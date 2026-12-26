/** Run timeline, post-loop review, reading: the page of one step of "Disconnect from the target" or "Prepare the review". */
import { findPassStep, type PassStep } from './post-loop-passes.ts'
import type { PostLoopResultPage } from './post-loop-results.ts'
import { cleanTexts, type Clean } from './post-loop-review.ts'
import type { RunTimelineEvent, StepError } from './step-record.ts'

const DISCONNECT = { key: 'disconnect', name: 'Disconnect from the target' } as const
const PREPARE = { key: 'prepare', name: 'Prepare the review' } as const

type PassStepDetail = NonNullable<ReturnType<typeof findPassStep>>['body']

export interface PostLoopPassStepPage {
  readonly phase: 'post_loop_review'
  readonly row: Pick<PassStep, 'name'> & {
    readonly stepId: string
    readonly attemptId: string
    readonly kind: PassStepDetail['kind']
    readonly startedAt: number
    readonly state: PostLoopResultPage['row']['state']
  }
  readonly parent: typeof DISCONNECT | typeof PREPARE
  /** The record itself: what was frozen, set up, built, decided or written. */
  readonly detail: PassStepDetail
}

/** `why` when the step failed without an error of its own. */
function errorOf(body: PassStepDetail, why: string): StepError {
  const outcome = 'outcome' in body ? body.outcome : null
  return outcome?.kind === 'failed' && 'error' in outcome
    ? outcome.error
    : { name: 'Failed', code: null, message: why }
}

export function buildPassStepPage(
  events: readonly RunTimelineEvent[],
  stepId: string,
  clean: Clean,
): PostLoopPassStepPage | null {
  const found = findPassStep(events, stepId)
  if (!found) return null
  const { attemptId, body } = found
  const { name, state, startedAt, durationMs } = found.row
  if (startedAt === null || durationMs === null) return null
  const page: PostLoopPassStepPage = {
    phase: 'post_loop_review',
    row: {
      ...{ stepId, attemptId, name, kind: body.kind, startedAt },
      state:
        state.kind === 'failed'
          ? { kind: 'failed', durationMs, error: errorOf(body, state.why) }
          : state.kind === 'not_run'
            ? { ...state, durationMs }
            : { kind: 'succeeded', durationMs },
    },
    parent: body.kind === 'disconnect_step' ? DISCONNECT : PREPARE,
    detail: body,
  }
  return cleanTexts(page, clean)
}
