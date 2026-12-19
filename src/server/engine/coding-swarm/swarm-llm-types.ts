/**
 * Structural LLM port of the shared coding worker (mirrors the hosted adapter's `RuntimeLlmPort`; no `app/` import).
 * Re-exported by `worker-loop.ts`, its historical home.
 */
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import type { AssistantReasoning } from '../engine-contracts.ts'

/** `true` for a typed provider context-length rejection (`context_overflow`, HTTP 400); never message matching. */
export function isContextLengthRejection(err: unknown): boolean {
  return err instanceof ProviderFailureError && err.kind === 'context_overflow'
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

/**
 * The immutable serving role of one worker conversation (`modelRoleOf` in `swarm-prompt-doctrine.ts`): `reasoning`
 * rides the run's distinct reasoning pool when the operator bound one, `default` the tactical pool. Bound once per
 * worker, never flipped mid-conversation, so one provider pool serves (and KV-caches) the whole append-only prefix.
 */
export type SwarmModelRole = 'reasoning' | 'default'

export interface SwarmLlmRequest {
  readonly messages: readonly SwarmLlmMessage[]
  /** The conversation's immutable model role; one-shot callers without a worker conversation omit it (`default`). */
  readonly modelRole?: SwarmModelRole
  readonly tools?: readonly SwarmLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  /**
   * The append-only conversation this request extends (`id` changes on every checkpoint reset) and its 0-based turn:
   * the seam port keys provider sessions, KV-prefix guarding and failover stickiness on it.
   */
  readonly conversation?: { readonly id: string; readonly turn: number }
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
    readonly costUsd: number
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
