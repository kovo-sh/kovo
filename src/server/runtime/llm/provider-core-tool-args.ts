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
  /** `null`: no frame named the call's tool yet. */
  name: string | null
  deltaText: string
  doneText?: string
  itemDoneText?: string
}

const nonEmptyText = (value: unknown): string | undefined =>
  typeof value === 'string' && value ? value : undefined

declare const wireIndex: unique symbol
/** An `index` / `output_index` the wire itself sent, never a position in a local walk. */
type WireSlotIndex = number & { readonly [wireIndex]: true }
const wireSlotIndex = (raw: unknown): WireSlotIndex | null =>
  typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0 ? (raw as WireSlotIndex) : null

/** The ids a frame names its call by (`undefined` = the frame does not carry that id). */
interface ToolCallSlotKey {
  readonly callId: string | undefined
  readonly itemId: string | undefined
}
const NO_SLOT_KEY: ToolCallSlotKey = { callId: undefined, itemId: undefined }

/** What a frame does to its call: `item` carries the whole call's identity, `fragment` only adds argument bytes. */
type ToolCallFrameRole = 'item' | 'fragment'

/** The frame carries another id than the slot: a parallel call reusing the index, or one call whose id drifted. */
const namesAnotherCall = (slot: TrackedToolCallSlot, key: ToolCallSlotKey): boolean =>
  key.callId !== undefined && slot.callId !== undefined
    ? key.callId !== slot.callId
    : key.itemId !== undefined && slot.itemId !== undefined && key.itemId !== slot.itemId

/** The argument text a slot settled on: the final text the wire sent, else its accumulated deltas. */
function slotArgumentText({ doneText, itemDoneText, deltaText }: TrackedToolCallSlot): string {
  const final = [doneText, itemDoneText].find(text => text?.trim())
  if (final === undefined) return deltaText
  return final.trim() === '{}' && deltaText.trim().length > 2 ? deltaText : final
}

/** Why `raw` is not a JSON object (`undefined` = it is one). */
function jsonObjectParseFailure(raw: string): string | undefined {
  try {
    return fields(JSON.parse(raw)) ? undefined : 'Tool arguments must be a JSON object'
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

/** No proper prefix of a JSON object is itself one, so a call whose arguments already parse cannot be extended. */
function hasCompleteArguments(slot: TrackedToolCallSlot): boolean {
  const raw = slotArgumentText(slot).trimEnd()
  return raw.endsWith('}') && jsonObjectParseFailure(raw) === undefined
}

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
  /** The call each wire index currently extends (the latest one, when a gateway reuses the index). */
  private readonly slotsByIndex = new Map<WireSlotIndex, TrackedToolCallSlot>()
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
    index: WireSlotIndex | null,
    key: ToolCallSlotKey,
    role: ToolCallFrameRole,
  ): TrackedToolCallSlot {
    const slot = this.findSlot(index, key, role) ?? this.openSlot()
    if (index !== null) {
      slot.outputIndex ??= index
      this.slotsByIndex.set(index, slot)
    }
    this.registerKey(slot, key)
    this.openCall = slot
    return slot
  }

  /**
   * The call a frame names by id, else the one at its wire index. A fragment with another id still extends the
   * indexed call while that call's arguments are incomplete: some gateways mint a new id for every chunk.
   */
  private findSlot(
    index: WireSlotIndex | null,
    key: ToolCallSlotKey,
    role: ToolCallFrameRole,
  ): TrackedToolCallSlot | undefined {
    for (const id of [key.callId, key.itemId]) {
      const named = id === undefined ? undefined : this.slotsByKey.get(id)
      if (named && !namesAnotherCall(named, key)) return named
    }
    const indexed = index === null ? undefined : this.slotsByIndex.get(index)
    if (!indexed || !namesAnotherCall(indexed, key)) return indexed
    return role === 'fragment' && !hasCompleteArguments(indexed) ? indexed : undefined
  }

  private openSlot(): TrackedToolCallSlot {
    const slot: TrackedToolCallSlot = {
      ordinal: this.orderedSlots.length,
      name: null,
      deltaText: '',
    }
    this.orderedSlots.push(slot)
    return slot
  }

  /** A slot keeps its first ids (the ones pi-ai emits the call under); every later id still resolves to it. */
  private registerKey(slot: TrackedToolCallSlot, { callId, itemId }: ToolCallSlotKey): void {
    if (callId !== undefined) {
      slot.callId ??= callId
      this.slotsByKey.set(callId, slot)
    }
    if (itemId !== undefined) {
      slot.itemId ??= itemId
      this.slotsByKey.set(itemId, slot)
    }
    if (slot.callId && slot.itemId) this.slotsByKey.set(`${slot.callId}|${slot.itemId}`, slot)
  }

  /** A Responses output item: a function call, or other output that proves the previous call was complete. */
  private recordOutputItem(index: WireSlotIndex | null, item: Fields | undefined, isDone: boolean) {
    if (item?.type !== 'function_call') {
      this.openCall = undefined
      return
    }
    const callId = nonEmptyText(item.call_id)
    const itemId = nonEmptyText(item.id)
    const slot = this.touchSlot(index, { callId, itemId }, 'item')
    slot.name = nonEmptyText(item.name) ?? slot.name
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
      const key = { callId, itemId: undefined }
      const slot = this.touchSlot(wireSlotIndex(call.index), key, 'fragment')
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
        this.recordOutputItem(wireSlotIndex(data.output_index), fields(data.item), isDone)
        return
      }
      case 'response.function_call_arguments.delta':
      case 'response.function_call_arguments.done': {
        const itemId = nonEmptyText(data.item_id)
        const index = wireSlotIndex(data.output_index)
        const slot = this.touchSlot(index, { callId: undefined, itemId }, 'fragment')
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
        // An array position is not an `output_index`: these items correlate by `call_id` / `id` only.
        for (const item of response.output) this.recordOutputItem(null, fields(item), true)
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
        const key = { callId, itemId: undefined }
        const slot = this.touchSlot(wireSlotIndex(data.index), key, 'item')
        slot.name = nonEmptyText(block.name) ?? slot.name
        return
      }
      case 'content_block_delta': {
        const delta = fields(data.delta)
        if (delta?.type === 'input_json_delta' && typeof delta.partial_json === 'string')
          this.touchSlot(wireSlotIndex(data.index), NO_SLOT_KEY, 'fragment').deltaText +=
            delta.partial_json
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
    const raw = slotArgumentText(slot)
    // No argument bytes is a genuine no-argument call, unless the token limit cut the call off before its first byte.
    if (!raw.trim() && !(this.truncatedByMaxTokens && slot === this.openCall)) return undefined

    const parseFailure = jsonObjectParseFailure(raw)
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
