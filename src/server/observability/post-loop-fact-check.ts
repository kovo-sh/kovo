/** Run timeline, post-loop review: records the second model's check of one reported flaw. It only observes. */
import type { CloseTrace, ReviewBody, ReviewPacket } from './post-loop-review.ts'
import {
  answerOf,
  type CitedLines,
  type FactCheck,
  type FactCheckAnswer,
  type FactCheckWatch,
} from './post-loop-verdict-records.ts'

/** The hooks of one fact check. */
export interface FactCheckTimeline {
  readonly watch: FactCheckWatch
  ended(finding: FactCheck): void
  /** The host error is reported to the review itself (`threw`) as well. */
  failed(error: unknown): void
}

/** What one check is recorded with. */
interface FactCheckSink {
  readonly timer: CloseTrace['timer']
  readonly failedBy: (error: unknown) => Extract<FactCheckAnswer, { kind: 'failed' }>
  readonly write: (bodyOf: () => ReviewBody) => void
  /** Told of the finding before it is written. */
  readonly found: (finding: FactCheck) => void
}

export function recordFactCheck(
  packet: ReviewPacket,
  citations: readonly CitedLines[],
  { timer, failedBy, write, found }: FactCheckSink,
): FactCheckTimeline {
  const took = timer()
  const { startedAt } = took()
  write(() => ({
    ...{ kind: 'fact_check_opened', ...packet, startedAt, citations: [...citations] },
  }))
  let asked: string | null = null
  const watch: FactCheckWatch = ({ system, user }, run) => {
    const answered = timer()
    const prompt = JSON.stringify([system, user])
    if (prompt !== asked) {
      const at = answered().startedAt
      write(() => ({ kind: 'fact_check_asked', ...packet, at, prompt: { system, user } }))
    }
    asked = prompt
    const answer = (answerFrom: () => FactCheckAnswer): void => {
      const times = answered()
      write(() => ({ kind: 'fact_check_answered', ...packet, ...times, answer: answerFrom() }))
    }
    return observed(run, {
      settled: reply => answer(() => answerOf(reply)),
      failed: error => answer(() => failedBy(error)),
    })
  }
  return {
    watch,
    ended: finding => {
      found(finding)
      const times = took()
      write(() => ({ kind: 'fact_check_ended', ...packet, ...times, outcome: finding }))
    },
    failed: error => {
      const times = took()
      write(() => ({ kind: 'fact_check_ended', ...packet, ...times, outcome: failedBy(error) }))
    },
  }
}

/** Watches the promise on the side: the caller keeps the original, so its rejection stays the caller's to handle. */
export function observed<T>(
  run: () => Promise<T>,
  on: { readonly settled: (value: T) => void; readonly failed: (error: unknown) => void },
): Promise<T> {
  const result = run()
  void result.then(on.settled, on.failed)
  return result
}
