/**
 * SSE tool-call argument integrity: tracks raw streamed tool-call JSON, annotates truncated or
 * malformed arguments with `argumentsError` instead of silently erasing them to `{}`.
 */
import type { ProviderStreams } from '@earendil-works/pi-ai'
import { fields, type Fields } from './provider-stream-scrub.ts'

/** Factual prefix of every `toolCall.argumentsError` this module stamps (instead of silently erasing args to `{}`). */
export const TOOL_CALL_ARGS_ERROR_PREFIX = 'Tool call arguments are not a valid JSON object'

export interface ToolCallArgParseDiagnostic {
  callId?: string
  itemId?: string
  name?: string
  outputIndex?: number
  kind: 'truncated_json' | 'malformed_json'
  rawBytes: number
  parseError: string
  errorMessage: string
}

interface TrackedToolCallSlot {
  ordinal: number
  outputIndex?: number
  callId?: string
  itemId?: string
  name?: string
  deltaText: string
  doneText?: string
  itemDoneText?: string
}

const nonEmptyText = (value: unknown): string | undefined =>
  typeof value === 'string' && value ? value : undefined
const numeric = (value: unknown): number | undefined =>
  typeof value === 'number' ? value : undefined

function sanitizeJsonParseErrorMessage(rawMessage: string): string {
  // Strip any quoted token echo from V8 SyntaxError messages (e.g. `"..." is not valid JSON`)
  // so truncated tool-call bodies containing secrets are never echoed into diagnostics.
  const withoutQuotedSnippets = rawMessage
    .replace(/"[^"]*"/g, '"<snippet>"')
    .replace(/'[^']*'/g, "'<snippet>'")
    .trim()
  return (withoutQuotedSnippets || 'invalid JSON').slice(0, 160)
}

/**
 * Observes raw upstream SSE frames (before `sanitizeProviderStream` collapses unparseable JSON
 * tool-call arguments to `'{}'`) and preserves structured parse-error diagnostics per tool call.
 *
 * When a model emits truncated (`max_tokens` / `response.incomplete`) or malformed JSON arguments,
 * `annotateToolCall` stamps `toolCall.argumentsError` with `TOOL_CALL_ARGS_ERROR_PREFIX` so tool
 * validation returns the real parse error instead of blaming missing schema fields.
 */
export class SseToolCallArgTracker {
  private readonly slotsByIndex = new Map<number, TrackedToolCallSlot>()
  private readonly slotsByKey = new Map<string, TrackedToolCallSlot>()
  private readonly orderedSlots: TrackedToolCallSlot[] = []
  private truncatedByMaxTokens = false
  /** The call the model was still writing: only this one can be cut off before its first argument byte. */
  private openCall: TrackedToolCallSlot | undefined

  reset(): void {
    this.slotsByIndex.clear()
    this.slotsByKey.clear()
    this.orderedSlots.length = 0
    this.truncatedByMaxTokens = false
    this.openCall = undefined
  }

  /** The slot of the call a frame extends, which becomes the open call. */
  private touchSlot(
    index: number | undefined,
    keys: readonly (string | undefined)[],
  ): TrackedToolCallSlot {
    this.openCall = this.getOrCreateSlot(index, keys)
    return this.openCall
  }

  private getOrCreateSlot(
    index: number | undefined,
    keys: readonly (string | undefined)[],
  ): TrackedToolCallSlot {
    if (index !== undefined) {
      const existing = this.slotsByIndex.get(index)
      if (existing) {
        this.registerKeys(existing, keys)
        return existing
      }
    }
    for (const key of keys) {
      if (!key) continue
      const existing = this.slotsByKey.get(key)
      if (existing) {
        if (index !== undefined && existing.outputIndex === undefined) {
          existing.outputIndex = index
          this.slotsByIndex.set(index, existing)
        }
        this.registerKeys(existing, keys)
        return existing
      }
    }
    const slot: TrackedToolCallSlot = {
      ordinal: this.orderedSlots.length,
      ...(index !== undefined ? { outputIndex: index } : {}),
      deltaText: '',
    }
    this.orderedSlots.push(slot)
    if (index !== undefined) this.slotsByIndex.set(index, slot)
    this.registerKeys(slot, keys)
    return slot
  }

  private registerKeys(slot: TrackedToolCallSlot, keys: readonly (string | undefined)[]): void {
    for (const key of keys) {
      if (key) this.slotsByKey.set(key, slot)
    }
    if (slot.callId && slot.itemId) {
      this.slotsByKey.set(`${slot.callId}|${slot.itemId}`, slot)
    }
  }

  /** A Responses output item: a function call, or other output that proves the previous call was complete. */
  private recordOutputItem(index: number | undefined, item: Fields | undefined, isDone: boolean) {
    if (item?.type !== 'function_call') {
      this.openCall = undefined
      return
    }
    const callId = nonEmptyText(item.call_id)
    const itemId = nonEmptyText(item.id)
    const slot = this.touchSlot(index, [callId, itemId])
    if (callId) slot.callId = callId
    if (itemId) slot.itemId = itemId
    slot.name = nonEmptyText(item.name) ?? slot.name
    this.registerKeys(slot, [callId, itemId])
    const args = nonEmptyText(item.arguments)
    if (args && isDone) slot.itemDoneText = args
    else if (args && !slot.deltaText) slot.deltaText = args
    if (isDone && item.status === 'completed') this.openCall = undefined
  }

  private recordChatChoice(choice: Fields | undefined): void {
    if (choice?.finish_reason === 'length') this.truncatedByMaxTokens = true
    const toolCalls = fields(choice?.delta)?.tool_calls
    if (!Array.isArray(toolCalls)) return
    for (const raw of toolCalls) {
      const call = fields(raw)
      if (!call) continue
      const fn = fields(call.function)
      const callId = nonEmptyText(call.id)
      const slot = this.touchSlot(numeric(call.index), [callId])
      if (callId) slot.callId = callId
      slot.name = nonEmptyText(fn?.name) ?? slot.name
      slot.deltaText += nonEmptyText(fn?.arguments) ?? ''
    }
  }

  feedData(data: Fields | '[DONE]' | undefined): void {
    if (!data || data === '[DONE]') return
    if (Array.isArray(data.choices)) {
      this.recordChatChoice(fields(data.choices[0]))
      return
    }
    switch (data.type) {
      // OpenAI Responses API events
      case 'response.output_item.added':
      case 'response.output_item.done': {
        const isDone = data.type === 'response.output_item.done'
        this.recordOutputItem(numeric(data.output_index), fields(data.item), isDone)
        return
      }
      case 'response.function_call_arguments.delta':
      case 'response.function_call_arguments.done': {
        const itemId = nonEmptyText(data.item_id)
        const slot = this.touchSlot(numeric(data.output_index), [itemId])
        if (itemId) slot.itemId = itemId
        slot.name = nonEmptyText(data.name) ?? slot.name
        if (typeof data.delta === 'string') slot.deltaText += data.delta
        if (typeof data.arguments === 'string') slot.doneText = data.arguments
        return
      }
      case 'response.completed':
      case 'response.incomplete': {
        const response = fields(data.response)
        if (
          data.type === 'response.incomplete' ||
          response?.status === 'incomplete' ||
          fields(response?.incomplete_details)?.reason === 'max_output_tokens'
        )
          this.truncatedByMaxTokens = true
        if (!Array.isArray(response?.output)) return
        for (const [i, item] of response.output.entries())
          this.recordOutputItem(i, fields(item), true)
        return
      }
      // Anthropic Messages API events
      case 'content_block_start': {
        const block = fields(data.content_block)
        if (block?.type !== 'tool_use') {
          this.openCall = undefined
          return
        }
        const callId = nonEmptyText(block.id)
        const slot = this.touchSlot(numeric(data.index), [callId])
        if (callId) slot.callId = callId
        slot.name = nonEmptyText(block.name) ?? slot.name
        return
      }
      case 'content_block_delta': {
        const delta = fields(data.delta)
        if (delta?.type === 'input_json_delta' && typeof delta.partial_json === 'string')
          this.touchSlot(numeric(data.index), []).deltaText += delta.partial_json
        return
      }
      case 'message_delta':
        if (fields(data.delta)?.stop_reason === 'max_tokens') this.truncatedByMaxTokens = true
        return
      default:
        return
    }
  }

  private resolveSlot(
    toolCall: { id?: string; name?: string },
    ordinal?: number,
  ): TrackedToolCallSlot | undefined {
    const id = typeof toolCall.id === 'string' ? toolCall.id : ''
    if (id) {
      const direct = this.slotsByKey.get(id)
      if (direct) return direct
      if (id.includes('|')) {
        const [callPart, itemPart] = id.split('|')
        const byCall = callPart ? this.slotsByKey.get(callPart) : undefined
        if (byCall) return byCall
        const byItem = itemPart ? this.slotsByKey.get(itemPart) : undefined
        if (byItem) return byItem
      }
    }
    if (ordinal !== undefined && this.orderedSlots[ordinal]) {
      const candidate = this.orderedSlots[ordinal]
      if (!toolCall.name || !candidate.name || candidate.name === toolCall.name) {
        return candidate
      }
    }
    if (toolCall.name) {
      const matching = this.orderedSlots.filter(s => s.name === toolCall.name)
      if (matching.length === 1) return matching[0]
    }
    return undefined
  }

  private evaluateSlot(
    slot: TrackedToolCallSlot,
    redactError?: (text: string) => string,
  ): ToolCallArgParseDiagnostic | undefined {
    const deltaTrimmed = slot.deltaText.trim()
    let raw = ''
    if (slot.doneText !== undefined && slot.doneText.trim()) {
      raw =
        slot.doneText.trim() === '{}' && deltaTrimmed.length > 2 ? slot.deltaText : slot.doneText
    } else if (slot.itemDoneText !== undefined && slot.itemDoneText.trim()) {
      raw =
        slot.itemDoneText.trim() === '{}' && deltaTrimmed.length > 2
          ? slot.deltaText
          : slot.itemDoneText
    } else {
      raw = slot.deltaText
    }
    // No argument bytes is a genuine no-argument call, unless the token limit cut the call off before its first byte.
    if (!raw.trim() && !(this.truncatedByMaxTokens && slot === this.openCall)) return undefined

    let parseFailure: string | undefined
    try {
      const parsed: unknown = JSON.parse(raw)
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        parseFailure = 'Tool arguments must be a JSON object'
      }
    } catch (error) {
      parseFailure = error instanceof Error ? error.message : String(error)
    }
    if (!parseFailure) return undefined

    const rawBytes = Buffer.byteLength(raw, 'utf8')
    const kind: 'truncated_json' | 'malformed_json' = this.truncatedByMaxTokens
      ? 'truncated_json'
      : 'malformed_json'
    const sanitized = sanitizeJsonParseErrorMessage(parseFailure)
    const safeParseError = redactError ? redactError(sanitized) : sanitized
    const errorMessage = `${TOOL_CALL_ARGS_ERROR_PREFIX} (${kind}, ${rawBytes} bytes: ${safeParseError}).`
    return {
      ...(slot.callId ? { callId: slot.callId } : {}),
      ...(slot.itemId ? { itemId: slot.itemId } : {}),
      ...(slot.name ? { name: slot.name } : {}),
      ...(slot.outputIndex !== undefined ? { outputIndex: slot.outputIndex } : {}),
      kind,
      rawBytes,
      parseError: safeParseError,
      errorMessage,
    }
  }

  diagnosticForToolCall(
    toolCall: { id?: string; name?: string },
    ordinal?: number,
    redactError?: (text: string) => string,
  ): ToolCallArgParseDiagnostic | undefined {
    const slot = this.resolveSlot(toolCall, ordinal)
    if (!slot) return undefined
    return this.evaluateSlot(slot, redactError)
  }

  allDiagnostics(redactError?: (text: string) => string): ToolCallArgParseDiagnostic[] {
    const out: ToolCallArgParseDiagnostic[] = []
    for (const slot of this.orderedSlots) {
      const diag = this.evaluateSlot(slot, redactError)
      if (diag) out.push(diag)
    }
    return out
  }
}

type ToolCallLike = {
  type?: unknown
  id?: string
  name?: string
  arguments?: unknown
  argumentsError?: string
}

function annotateToolCallPart(
  part: ToolCallLike | undefined,
  tracker: SseToolCallArgTracker,
  ordinal: number | undefined,
  redactError: (text: string) => string,
): void {
  if (!part || part.type !== 'toolCall') return
  if (typeof part.argumentsError === 'string' && part.argumentsError.trim()) {
    if (!part.argumentsError.includes(TOOL_CALL_ARGS_ERROR_PREFIX)) {
      const diag = tracker.diagnosticForToolCall(part, ordinal, redactError)
      part.argumentsError = diag
        ? diag.errorMessage
        : `${TOOL_CALL_ARGS_ERROR_PREFIX} (${redactError(sanitizeJsonParseErrorMessage(part.argumentsError))}).`
    }
    return
  }
  const diag = tracker.diagnosticForToolCall(part, ordinal, redactError)
  if (diag) {
    part.argumentsError = diag.errorMessage
  }
}

function annotateAssistantMessageToolCalls(
  message: { content?: unknown } | undefined,
  tracker: SseToolCallArgTracker,
  redactError: (text: string) => string,
): void {
  if (!message || !Array.isArray(message.content)) return
  let toolOrdinal = 0
  for (const part of message.content) {
    if (part && typeof part === 'object' && (part as ToolCallLike).type === 'toolCall') {
      annotateToolCallPart(part as ToolCallLike, tracker, toolOrdinal, redactError)
      toolOrdinal += 1
    }
  }
}

export function wrapStreamWithToolCallIntegrity<
  TStream extends ReturnType<ProviderStreams['stream']>,
>(
  rawStream: TStream,
  tracker: SseToolCallArgTracker,
  redactError: (text: string) => string,
): TStream {
  let seenToolEnds = 0
  const annotateEvent = (event: unknown) => {
    if (!event || typeof event !== 'object') return
    const rec = event as {
      type?: unknown
      toolCall?: ToolCallLike
      message?: { content?: unknown }
    }
    if (rec.type === 'toolcall_end' && rec.toolCall) {
      annotateToolCallPart(rec.toolCall, tracker, seenToolEnds, redactError)
      seenToolEnds += 1
    } else if (rec.type === 'done' && rec.message) {
      annotateAssistantMessageToolCalls(rec.message, tracker, redactError)
    }
  }
  const wrapped = {
    async *[Symbol.asyncIterator]() {
      for await (const event of rawStream) {
        annotateEvent(event)
        yield event
      }
    },
    async result() {
      const res = await rawStream.result()
      annotateAssistantMessageToolCalls(res as { content?: unknown }, tracker, redactError)
      return res
    },
  }
  return wrapped as unknown as TStream
}
