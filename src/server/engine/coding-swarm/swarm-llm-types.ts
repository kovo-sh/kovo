/**
 * Structural LLM port of the shared coding worker (mirrors the hosted adapter's `RuntimeLlmPort`; no `app/` import).
 * Re-exported by `worker-loop.ts`, its historical home.
 */
import type { UsageCostSource } from '../../core/ports/llm-judge.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import type { TurnToolChoice } from '../../runtime/llm/provider-wire-capabilities.ts'
import type { AssistantReasoning } from '../engine-contracts.ts'

/**
 * `true` when this conversation's own prompt is too large: the provider rejected its length (`context_overflow`) or Kovo
 * refused to send it (`request_size_limit`). Typed kinds only, never message matching.
 */
export function isPromptTooLarge(err: unknown): boolean {
  return (
    err instanceof ProviderFailureError &&
    (err.kind === 'context_overflow' || err.kind === 'request_size_limit')
  )
}

export interface SwarmLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: { readonly name: string; readonly arguments: string }
}

export interface SwarmLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly tool_call_id?: string
  readonly tool_calls?: readonly SwarmLlmToolCall[]
  /**
   * An assistant turn's verbatim provider reasoning (`SwarmLlmResponse.reasoning`), appended once with the turn and
   * replayed byte-identical on every later request (Harness Law 1: never stripped, rewritten or summarized).
   */
  readonly reasoning?: AssistantReasoning
}

export interface SwarmLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface SwarmLlmRequest {
  readonly messages: readonly SwarmLlmMessage[]
  readonly tools?: readonly SwarmLlmToolDef[]
  readonly toolChoice?: TurnToolChoice
  /**
   * The append-only conversation this request extends (`id` changes on every checkpoint reset) and its 0-based turn:
   * the seam port keys provider sessions, KV-prefix guarding and failover stickiness on it. `forkedFrom`: the conversation
   * whose messages this one opens with, byte for byte, and whose provider cache it reads.
   */
  readonly conversation?: {
    readonly id: string
    readonly turn: number
    readonly forkedFrom?: string
  }
  /** The caller's stop signal: the port cancels the in-flight provider call on abort (one-shot callers may omit). */
  readonly signal?: AbortSignal
}

export interface SwarmLlmResponse {
  readonly text: string
  /** Provider reasoning / thinking of the served turn as clipped prose (durable transcript metadata). */
  readonly thinking?: string
  /** The served turn's verbatim reasoning blocks + serving wire (absent when the provider returned none). */
  readonly reasoning?: AssistantReasoning
  readonly toolCalls: readonly SwarmLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
    /** Provider-reported reasoning tokens (part of `outputTokens`); present only when > 0. */
    readonly reasoningTokens?: number
    readonly costUsd: number
    /** Where `costUsd` came from; of several requests, the least certain one. */
    readonly costSource?: UsageCostSource
    /** The upstream a router's response stream named. */
    readonly upstreamProvider?: string
  }
  readonly model: string
}

export interface SwarmLlmPort {
  readonly model: string
  /** Effective context window of the serving profile pool (tokens); else resolved from `model`. */
  readonly contextWindow?: number
  complete(req: SwarmLlmRequest): Promise<SwarmLlmResponse>
  calls(): number
  spendUsd(): number
}
