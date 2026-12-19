/**
 * Lossless assistant-turn codec: one served provider reply as ordered `AssistantPart`s, and the tool-argument ADT every
 * history hop (served turn -> worker tool call -> grouped `ContextMessage` -> replayed pi-ai `toolCall`) carries.
 *
 * A tool call's arguments are either a JSON object (`object`) or the provider's malformed-arguments report
 * (`malformed`: pi-ai `argumentsError`, which quotes the text the model sent). A malformed call never becomes a
 * fabricated `{ malformedArguments }` object: it rides the history as `argumentsError`, and on wire replay it is coerced
 * to `{}` (pi-ai's `ToolCall.arguments` is a `JsonObject` that every wire codec serializes itself, so a raw string would
 * be double-encoded), counted under `LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER`. The worker's structured malformed-args
 * tool result that follows the call keeps the model informed.
 */
import type { JsonObject } from '@earendil-works/pi-ai'
import type { AssistantReasoningBlock } from './engine-contracts.ts'

/** Turn counter key: replayed tool calls whose malformed arguments were sent on the wire as `{}`. */
export const LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER = 'llm.replay.args_wire_coerced'
/** Turn counter key: replayed assistant turns sent with every recorded part (prose, reasoning, tool calls) intact. */
export const LLM_REPLAY_PARTS_PRESERVED_COUNTER = 'llm.replay.parts_preserved'

/** One tool call's arguments: a parsed JSON object, or the provider's report of the malformed text it received. */
export type ToolArguments =
  | { readonly kind: 'object'; readonly value: Readonly<Record<string, unknown>> }
  | { readonly kind: 'malformed'; readonly error: string }

/** One ordered part of a served assistant reply (never clipped: verbatim working memory, Harness Law 1). */
export type AssistantPart =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'thinking'; readonly block: AssistantReasoningBlock }
  | {
      readonly kind: 'tool_call'
      readonly id: string | undefined
      readonly tool: string
      readonly args: ToolArguments
    }

/** The pi-ai assistant content fields the codec reads (structural: `TextContent | ThinkingContent | ToolCall`). */
export interface ServedContentPart {
  readonly type: string
  readonly name?: string
  readonly id?: string
  readonly arguments?: unknown
  readonly argumentsError?: string
  readonly text?: string
  readonly thinking?: string
  readonly thinkingSignature?: string
  readonly redacted?: boolean
}

/** Prefix of a malformed call's worker-facing `function.arguments` text (never valid JSON). */
const MALFORMED_ARGUMENTS_PREFIX = 'malformed tool arguments: '

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function assertNever(v: never): never {
  throw new Error(`unhandled assistant part: ${JSON.stringify(v)}`)
}

/** pi-ai tool-call arguments -> ADT: a non-empty `argumentsError` wins (pi-ai then leaves `arguments` as `{}`). */
export function servedToolArguments(
  part: Pick<ServedContentPart, 'arguments' | 'argumentsError'>,
): ToolArguments {
  const error = typeof part.argumentsError === 'string' ? part.argumentsError.trim() : ''
  if (error) return { kind: 'malformed', error }
  return { kind: 'object', value: isRecord(part.arguments) ? part.arguments : {} }
}

/** A provider reply's content in served order; unknown part types and empty prose carry no information and are skipped. */
export function decodeServedParts(content: ReadonlyArray<ServedContentPart>): AssistantPart[] {
  const parts: AssistantPart[] = []
  for (const part of content) {
    if (part.type === 'thinking' && typeof part.thinking === 'string') {
      const signature = typeof part.thinkingSignature === 'string' ? part.thinkingSignature : null
      parts.push({
        kind: 'thinking',
        block: { thinking: part.thinking, signature, redacted: part.redacted === true },
      })
    } else if (part.type === 'toolCall' && typeof part.name === 'string') {
      const id = typeof part.id === 'string' && part.id ? part.id : undefined
      parts.push({ kind: 'tool_call', id, tool: part.name, args: servedToolArguments(part) })
    } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
      parts.push({ kind: 'text', text: part.text })
    }
  }
  return parts
}

/** Exhaustive fold of ordered parts into the grouped-turn projection (prose joined in order, reasoning, calls). */
export function projectParts(parts: readonly AssistantPart[]): {
  readonly text: string
  readonly reasoning: readonly AssistantReasoningBlock[]
  readonly calls: ReadonlyArray<Extract<AssistantPart, { kind: 'tool_call' }>>
} {
  const text: string[] = []
  const reasoning: AssistantReasoningBlock[] = []
  const calls: Array<Extract<AssistantPart, { kind: 'tool_call' }>> = []
  for (const part of parts) {
    switch (part.kind) {
      case 'text':
        text.push(part.text.trim())
        break
      case 'thinking':
        reasoning.push(part.block)
        break
      case 'tool_call':
        calls.push(part)
        break
      default:
        assertNever(part)
    }
  }
  return { text: text.join('\n'), reasoning, calls }
}

/**
 * History arguments of one worker tool call (OpenAI-shaped `function.arguments` text): a JSON object, else the text is
 * the malformed-arguments report the worker already answered with its structured `TOOL_ARGS_MALFORMED` result.
 */
export function historyToolArguments(raw: string): ToolArguments {
  const malformed = (): ToolArguments => ({
    kind: 'malformed',
    error: raw.startsWith(MALFORMED_ARGUMENTS_PREFIX)
      ? raw.slice(MALFORMED_ARGUMENTS_PREFIX.length)
      : raw,
  })
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return malformed() // the non-JSON text IS the report (see `toolArgumentsText`)
  }
  return isRecord(parsed) ? { kind: 'object', value: parsed } : malformed()
}

/** Worker-facing `function.arguments` text of a served call (malformed calls keep the non-JSON provider report). */
export function toolArgumentsText(args: ToolArguments): string {
  switch (args.kind) {
    case 'object':
      return JSON.stringify(args.value)
    case 'malformed':
      return `${MALFORMED_ARGUMENTS_PREFIX}${args.error}`
    default:
      return assertNever(args)
  }
}

/** Grouped-turn JSON fields of one call's arguments (`arguments` object, or `argumentsError` text; never both). */
export function encodeHistoryArguments(
  args: ToolArguments,
): { arguments: Readonly<Record<string, unknown>> } | { argumentsError: string } {
  switch (args.kind) {
    case 'object':
      return { arguments: args.value }
    case 'malformed':
      return { argumentsError: args.error }
    default:
      return assertNever(args)
  }
}

/** Inverse of `encodeHistoryArguments` over a decoded grouped-turn call record. */
export function decodeHistoryArguments(call: Readonly<Record<string, unknown>>): ToolArguments {
  if (typeof call.argumentsError === 'string' && call.argumentsError)
    return { kind: 'malformed', error: call.argumentsError }
  return { kind: 'object', value: isRecord(call.arguments) ? call.arguments : {} }
}

/** Wire arguments of a replayed call: objects verbatim; malformed -> `{}` with `coerced` set (caller bumps the counter). */
export function replayToolArguments(args: ToolArguments): {
  readonly arguments: JsonObject
  readonly coerced: boolean
} {
  switch (args.kind) {
    case 'object':
      return { arguments: args.value as JsonObject, coerced: false }
    case 'malformed':
      return { arguments: {}, coerced: true }
    default:
      return assertNever(args)
  }
}
