/**
 * Every step the side chat of a post-loop reviewer links to opens its own page, wherever its turn is in the transcript
 * file that all reviewers of one close share (<5s, no Docker, no LLM).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AgentChat, LoopStepPage } from '../src/actions/run-timeline.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf } from '../src/server/orchestration/review-failure.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import { closeScan } from './helpers/close-scan.ts'
import { served, type Scan } from './helpers/post-loop-close.ts'
import { withEnv } from './helpers/with-env.ts'

async function get<T>(
  { storage, runId }: Scan,
  ask:
    | { readonly kind: 'step'; readonly stepId: string }
    | { readonly kind: 'agent'; readonly agentId: string; readonly start: string | null },
): Promise<T> {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const response = runTimelineResponse(
    () => storage,
    ask.kind === 'step' ? { ...ask, runId } : { ...ask, runId, end: null },
  )
  assert.equal(response.status, 200, JSON.stringify(ask))
  return (await response.json()) as T
}

/** Two reviews whose turns alternate in the one transcript file of their close. */
async function interleavedReviews(s: Scan): Promise<void> {
  const review = new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, String).review(
    reviewFailureOf,
  )
  const packets = ['a', 'b'].map(leadId => ({ leadId, packetSha256: `sha-${leadId}` }))
  review.planning(
    () => packets,
    cases => ({
      leads: cases.map(({ leadId, packetSha256 }) => ({
        ...{ leadId, source: 'stored_lead', operation: `POST /${leadId}`, origin: null },
        ...{
          vulnClass: null,
          decision: { kind: 'reviewed', review: 'source_only', packetSha256 },
        },
      })),
      cases: cases.map(packet => ({ ...packet, system: 'Review.', caseFile: 'A case.' })),
    }),
  )
  for (const packet of packets) review.opened(packet)
  const file = review.transcriptFile
  const transcript = createV9DurableTranscriptWriter({
    ...{ directory: reviewTranscriptDir(s.storage.directory, s.runId), sessionId: file },
  })
  let saved = 0
  for (const index of [0, 1, 2])
    for (const packet of packets) {
      const branch = `reviewer.${packet.packetSha256}`
      review.turn({
        ...{ ...packet, startedAt: 1_000 + saved, durationMs: 1, hostMessages: [] },
        transcript: { file, branch, index },
        outcome: {
          ...{ kind: 'served', model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 2 },
          ...{ inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        },
      })
      transcript.recordTurn({
        ...{ assetId: 'reviewer', branchId: branch, turn: index, turnsExecuted: ++saved },
        text: `reply ${packet.leadId}${index}`,
        entries: [0, 1].map(call => ({
          ...{ callId: `call-${index}-${call}`, tool: 'bash' },
          arguments: { command: `cat ${packet.leadId}${index}${call}` },
          result: `output ${packet.leadId}${index}${call}`,
        })),
      })
    }
  await transcript.close()
  for (const packet of packets)
    review.settled(packet, { kind: 'settled', result: { kind: 'no_violation' } })
  review.ended(null)
}

test('every saved step of every reviewer turn opens its own page', async t => {
  const s = await closeScan(t)
  await interleavedReviews(s)
  const reviews = (await served(s)).last.leads
  assert.equal(reviews.length, 2)
  const opened = new Set<string>()
  for (const [place, { reviewId }] of reviews.entries()) {
    assert.ok(reviewId)
    const chat = await get<AgentChat>(s, { kind: 'agent', agentId: reviewId, start: null })
    assert.equal(chat.turns.length, 3)
    for (const [index, { steps }] of chat.turns.entries()) {
      const own = `${'ab'[place]}${index}`
      assert.deepEqual(
        steps.map(({ row }) => row.kind),
        ['model_asked', 'tool_called', 'tool_called'],
      )
      for (const [at, { row }] of steps.entries()) {
        const page = await get<LoopStepPage>(s, { kind: 'step', stepId: row.stepId })
        assert.equal(page.agent.id, reviewId)
        assert.equal(page.turn?.name, `Turn ${index + 1}`)
        const said = at === 0 ? `reply ${own}` : `output ${own}${at - 1}`
        assert.ok(JSON.stringify(page.detail).includes(said), said)
        opened.add(row.stepId)
      }
    }
    // A chat opened part way hands out the same IDs.
    const later = await get<AgentChat>(s, { kind: 'agent', agentId: reviewId, start: '1' })
    assert.equal(later.turns.length, 2)
    for (const { steps } of later.turns)
      for (const { row } of steps) assert.ok(opened.has(row.stepId))
  }
  assert.equal(opened.size, 2 * 3 * 3)
})
