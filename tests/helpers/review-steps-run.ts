/** One close's reviews on a hand-moved clock, through the real recorders, for the tests of a review's sub-steps. */
import {
  statedVerdictOf,
  type VerdictConfidence,
} from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { randomUUID } from 'node:crypto'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import { LoopEndRecorder } from '../../src/server/observability/loop-end.ts'
import { PostLoopStepAttempt } from '../../src/server/observability/post-loop-timeline.ts'
import type { PlannedLead } from '../../src/server/observability/post-loop-review.ts'
import type {
  RecordedVerdict,
  TranscriptRow,
  VerdictCard,
} from '../../src/server/observability/post-loop-verdict-records.ts'
import type { RunTimelineSink } from '../../src/server/observability/step-record.ts'
import { reviewTranscriptDir } from '../../src/server/orchestration/reviewer-conversation.ts'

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
      /** A turn from `from` to `to`. Returns where its transcript would be saved. */
      turn: (
        packet: { readonly leadId: string; readonly packetSha256: string },
        from: number,
        to: number,
        error: Error | null = null,
      ): TranscriptRow => {
        const index = turnsOf.get(packet.packetSha256) ?? 0
        turnsOf.set(packet.packetSha256, index + 1)
        now = startAt + to
        const transcript = { file, branch: packet.packetSha256, index }
        review.turn({
          ...{ ...packet, startedAt: startAt + from, durationMs: to - from },
          ...{ transcript, hostMessages: ['Go on.'] },
          outcome: error ? { kind: 'threw', error } : SERVED,
        })
        return transcript
      },
      verdict: (
        packet: { readonly leadId: string; readonly packetSha256: string },
        confidence: VerdictConfidence = 'high',
      ) =>
        review.verdictGiven(packet, () => ({
          ...statedVerdictOf(confidence),
          ...{ reasoning: 'Nothing checks the role.', citations: [] },
        })),
      /** A verdict as a run from before confidence levels recorded it. */
      olderVerdict: (
        packet: { readonly leadId: string; readonly packetSha256: string },
        label: string,
      ) => {
        const older: RecordedVerdict = {
          ...{ label, violationCase: 'Nothing checks the role.' },
          ...{ steelmanDefense: 'It may be open.', facts: {}, citations: [] },
        }
        review.verdictGiven(packet, () => older as unknown as VerdictCard)
      },
    }
  }
  return {
    ...{ endLoop, openClose },
    /** Moves the clock to `ms` after the start. */
    at: (ms: number) => void (now = startAt + ms),
  }
}

/** One tool call of a saved turn. A string is a `bash` command line. */
export type SavedCall =
  | string
  | { readonly tool: string; readonly arguments: Record<string, unknown> }

/** Saves turns of one close where its reviewers' conversations are saved, with the writer they are saved with. */
export async function saveTurns(
  dataDir: string,
  runId: string,
  turns: readonly { readonly at: TranscriptRow; readonly calls: readonly SavedCall[] }[],
): Promise<void> {
  const writer = createV9DurableTranscriptWriter({
    ...{ directory: reviewTranscriptDir(dataDir, runId), sessionId: turns[0]!.at.file },
  })
  for (const [place, { at, calls }] of turns.entries())
    writer.recordTurn({
      ...{ assetId: 'reviewer', branchId: at.branch, turn: at.index, turnsExecuted: place + 1 },
      text: 'I will look.',
      entries: calls.map((call, index) => ({
        ...{ callId: `call-${place}-${index}`, result: 'done' },
        ...(typeof call === 'string'
          ? { tool: 'bash', arguments: { command: call } }
          : { tool: call.tool, arguments: call.arguments }),
      })),
    })
  await writer.close()
}
