/**
 * Saves each post-loop reviewer's conversation once, in the store and format of the loop's chats
 * (`createV9DurableTranscriptWriter`). The file lives in the run's own folder of `agent-sessions/`, not beside the loop's
 * transcripts: it is deleted with the run, and no count of the loop's turns ever reads it.
 *
 * It only observes: it returns the model call's own promise, and nothing it holds reaches a message.
 */
import { join } from 'node:path'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { SwarmLlmResponse, SwarmLlmToolCall } from '../engine/coding-swarm/swarm-llm-types.ts'
import { readTranscriptToolCalls } from '../engine/coding-swarm/transcript-tool-calls.ts'
import {
  createV9DurableTranscriptWriter,
  turnUsageMetadata,
  type V9DurableTranscriptWriter,
} from '../engine/live-transcript-writer.ts'
import type { ReviewPacket, ReviewTimeline } from '../observability/post-loop-review.ts'
import type { NamedSecret } from '../redact.ts'

/** What the transcript shows as the result of the call that ended the review; the model never sees it. */
const VERDICT_ACCEPTED = '[host] Verdict accepted. The review ended here.'

/** The data directory a run's reviewer transcripts are read from, as `createSessionQuery` takes it. */
export const reviewTranscriptDir = (dataDir: string, runId: string): string =>
  join(dataDir, 'agent-sessions', runId)

interface ReviewerConversation {
  /** Text Kovo appended after the case file. */
  hostMessage(text: string): void
  ask(run: () => Promise<SwarmLlmResponse>): Promise<SwarmLlmResponse>
  toolResult(call: SwarmLlmToolCall, content: string): void
  accepted(call: SwarmLlmToolCall): void
  /** A verdict to correct: `reason` is its tool result. */
  sentBack(call: SwarmLlmToolCall, reason: string): void
  /** Saves the last turn. */
  end(): void
}

export interface ReviewerConversations {
  /** `draw` tells a packet's second conversation apart (empty for its first). */
  open(packet: ReviewPacket, draw: string): ReviewerConversation
  /** Saves what is open and closes the transcript (never rejects). */
  close(): Promise<void>
}

const UNSAVED: ReviewerConversations = {
  open: () => ({
    hostMessage: () => {},
    ask: run => run(),
    toolResult: () => {},
    accepted: () => {},
    sentBack: () => {},
    end: () => {},
  }),
  close: async () => {},
}

export function openReviewerConversations(input: {
  readonly dataDir: string
  readonly runId: string
  readonly reviewerId: string
  readonly secrets: readonly NamedSecret[]
  readonly runtime: HostRuntime
  readonly timeline: ReviewTimeline
}): ReviewerConversations {
  const { dataDir, runId, reviewerId, secrets, runtime, timeline } = input
  const file = timeline.transcriptFile
  if (file === null) return UNSAVED
  let writer: V9DurableTranscriptWriter | null = null // opened by the first reply: a refused review leaves no file
  let saved = 0
  const live = new Set<ReviewerConversation>()
  const save = (record: Parameters<V9DurableTranscriptWriter['recordTurn']>[0]): void => {
    writer ??= createV9DurableTranscriptWriter({
      directory: reviewTranscriptDir(dataDir, runId),
      sessionId: file,
      secrets,
      runtime,
      onError: () => timeline.lostWrite(),
    })
    writer.recordTurn(record)
  }

  const open = (packet: ReviewPacket, draw: string): ReviewerConversation => {
    const { packetSha256, leadId } = packet
    const branch = `${reviewerId}.${packetSha256}${draw}`
    let unread: string[] = []
    let index = 0
    let held: {
      readonly res: SwarmLlmResponse
      readonly index: number
      readonly durationMs: number
      readonly calls: ReturnType<typeof readTranscriptToolCalls>
    } | null = null

    const commit = (): void => {
      if (held === null) return
      const { res, index: turn, durationMs, calls } = held
      held = null
      try {
        const entries = calls.finish()
        const bare = !res.text.trim() && !res.thinking?.trim() && entries.length === 0
        save({
          ...{ assetId: reviewerId, branchId: branch, turn, turnsExecuted: ++saved, entries },
          text: bare ? '(no assistant text)' : res.text,
          ...(res.thinking ? { thinking: res.thinking } : {}),
          usage: turnUsageMetadata(res, durationMs).usage,
        })
      } catch {
        timeline.lostWrite()
      }
    }

    const conversation: ReviewerConversation = {
      hostMessage: text => void unread.push(text),
      ask: run => {
        commit()
        const turn = index++
        const hostMessages = unread
        unread = []
        const startedAt = runtime.wallNow()
        const from = runtime.monotonicNow()
        const record = (
          outcome: Parameters<ReviewTimeline['turn']>[0]['outcome'],
          durationMs: number,
        ): void =>
          timeline.turn({
            ...{ packetSha256, leadId, startedAt, durationMs, hostMessages, outcome },
            transcript: { file, branch, index: turn },
          })
        const took = () => Math.max(0, runtime.monotonicNow() - from)
        const reply = run()
        // Attached before the caller awaits, so the turn is held before its first tool result arrives.
        void reply.then(
          res => {
            const durationMs = took()
            const toolCalls = res.toolCalls.map(({ id, function: { name, arguments: args } }) => ({
              ...{ id, name, arguments: args },
            }))
            const calls = readTranscriptToolCalls({ toolCalls }, `${branch}:${turn}`)
            held = { res, index: turn, durationMs, calls }
            const { inputTokens, cachedInputTokens, outputTokens, costUsd } = res.usage
            record(
              {
                ...{ kind: 'served', model: res.model, finishReason: res.finishReason },
                ...{ toolCallCount: toolCalls.length, inputTokens, cachedInputTokens },
                ...{ outputTokens, costUsd },
              },
              durationMs,
            )
          },
          (error: unknown) => record({ kind: 'threw', error }, took()),
        )
        return reply
      },
      toolResult: (call, content) =>
        held?.calls.addResult({
          ...{ toolCallId: call.id, toolName: call.function.name, content, isError: false },
        }),
      accepted: call => conversation.toolResult(call, VERDICT_ACCEPTED),
      sentBack: (call, reason) => {
        conversation.toolResult(call, reason)
        const transcript = { file, branch, index: index - 1 } // the turn asked last
        timeline.sentBack(packet, { transcript, callId: call.id, reason })
      },
      end: () => {
        commit()
        live.delete(conversation)
      },
    }
    live.add(conversation)
    return conversation
  }
  return {
    open,
    close: async () => {
      for (const conversation of live) conversation.end()
      await writer?.close()
    },
  }
}
