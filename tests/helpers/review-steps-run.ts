/** One close's reviews on a hand-moved clock, through the real recorders, for the tests of a review's sub-steps. */
import { randomUUID } from 'node:crypto'
import { LoopEndRecorder } from '../../src/server/observability/loop-end.ts'
import { PostLoopStepAttempt } from '../../src/server/observability/post-loop-timeline.ts'
import type { PlannedLead } from '../../src/server/observability/post-loop-review.ts'
import type { RunTimelineSink } from '../../src/server/observability/step-record.ts'

const SERVED = {
  kind: 'served' as const,
  ...{ model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 1 },
  ...{ inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
}
export const LINES = { path: 'src/keys.js', startLine: 1, endLine: 4, role: 'unguarded_path' }

export const reviewed = (leadId: string): PlannedLead => ({
  ...{ leadId, source: 'stored_lead', operation: `POST /${leadId}`, origin: null, vulnClass: null },
  decision: { kind: 'reviewed', review: 'source_only', packetSha256: `sha-${leadId}` },
})

export function openReviewRun(sink: RunTimelineSink, runId: string, startAt: number) {
  let now = startAt
  const clock = { wallNow: () => now, monotonicNow: () => now }
  /** One loop attempt whose end finishes `at`. */
  const endLoop = (at: number) => {
    const attemptId = randomUUID()
    const back = now
    const loop = new LoopEndRecorder(
      {
        ...{ attemptId, lost: 0, noteLost: () => {} },
        now: () => ({ wall: now, monotonic: now }),
        write: record => (sink.event(runId, ...record()), true),
      },
      () => [],
    )
    loop.began({ scrub: String, openProofs: () => [] })
    loop.results(() => {
      now = startAt + at
      return { kind: 'saved', untestedCount: 0 }
    })
    now = back
  }
  const openClose = () => {
    const attempt = new PostLoopStepAttempt(sink, runId, clock, String)
    const review = attempt.review(() => 'interrupted')
    const file = review.transcriptFile
    const turnsOf = new Map<string, number>()
    return {
      review,
      packet: (leadId: string) => ({ leadId, packetSha256: `sha-${leadId}` }),
      plan: (...leads: PlannedLead[]) =>
        review.planning(
          () => leads,
          () => ({
            leads,
            cases: leads.flatMap(({ leadId, decision }) =>
              decision.kind === 'reviewed'
                ? [
                    {
                      ...{ leadId, packetSha256: decision.packetSha256, system: 'Review.' },
                      caseFile: `CASE FILE of ${leadId}\n${'one line\n'.repeat(30)}`,
                    },
                  ]
                : [],
            ),
          }),
        ),
      /** A turn from `from` to `to`. */
      turn: (
        packet: { readonly leadId: string; readonly packetSha256: string },
        from: number,
        to: number,
        error: Error | null = null,
      ) => {
        const index = turnsOf.get(packet.packetSha256) ?? 0
        turnsOf.set(packet.packetSha256, index + 1)
        now = startAt + to
        review.turn({
          ...{ ...packet, startedAt: startAt + from, durationMs: to - from },
          ...{ transcript: { file, branch: packet.packetSha256, index }, hostMessages: ['Go on.'] },
          outcome: error ? { kind: 'threw', error } : SERVED,
        })
      },
      verdict: (packet: { readonly leadId: string; readonly packetSha256: string }) =>
        review.verdictGiven(packet, () => ({
          ...{ label: 'EXPLICIT_RESTRICTION_VIOLATED', violationCase: 'Nothing checks the role.' },
          ...{ steelmanDefense: 'It may be open.', facts: {}, citations: [] },
        })),
    }
  }
  return {
    ...{ endLoop, openClose },
    /** Moves the clock to `ms` after the start. */
    at: (ms: number) => void (now = startAt + ms),
  }
}
