/**
 * Experiment `coding-swarm-high-coord` — structural LLM / persona port.
 *
 * Mirrors the hosted adapter's `RuntimeLlmPort` shapes structurally (same convention as `coding-swarm-minimal` and
 * `coding-swarm-accelerated`) so this directory imports only `core/` ports and can be promoted into
 * `src/server/engine/` with zero `engine -> app` layer edges. The hosted runtime satisfies these by structure.
 */

export type RuntimeReasoningEffort = 'low' | 'medium' | 'high'

export interface RuntimeLlmToolCall {
  readonly id: string
  readonly type: 'function'
  readonly function: {
    readonly name: string
    /** Strictly single-stringified JSON object string. */
    readonly arguments: string
  }
}

export interface RuntimeLlmMessage {
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string | null
  readonly name?: string
  readonly tool_call_id?: string
  readonly tool_calls?: readonly RuntimeLlmToolCall[]
}

export interface RuntimeLlmToolDef {
  readonly type: 'function'
  readonly function: {
    readonly name: string
    readonly description: string
    readonly parameters: Readonly<Record<string, unknown>>
  }
}

export interface RuntimeLlmRequest {
  readonly messages: readonly RuntimeLlmMessage[]
  readonly tools?: readonly RuntimeLlmToolDef[]
  readonly toolChoice?: 'auto' | 'none' | 'required'
  readonly reasoningEffort?: RuntimeReasoningEffort
}

export interface RuntimeLlmResponse {
  readonly text: string
  readonly toolCalls: readonly RuntimeLlmToolCall[]
  readonly finishReason: string | null
  readonly usage: {
    readonly inputTokens: number
    readonly cachedInputTokens: number
    readonly outputTokens: number
    readonly costUsd: number
  }
  readonly model: string
}

export interface RuntimeLlmPort {
  readonly model: string
  complete(req: RuntimeLlmRequest): Promise<RuntimeLlmResponse>
  calls(): number
  spendUsd(): number
}

/** Secret-free persona descriptor the hosted runtime exposes on `rt.personas`. */
export interface RuntimePersonaSummary {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
}
