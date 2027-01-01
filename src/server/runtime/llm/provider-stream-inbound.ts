/**
 * Inbound provider stream helpers: the single SSE frame codec (`DecodedSseFrame`), the named faults of a
 * broken answer (`StreamFault`), cross-frame delta fragment preparation, and
 * the content-only delta / response / error sanitizers behind `sanitizeProviderValue` (R4-H-17, H-25).
 */
import type { ProviderSettings } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { redactSecrets } from '../../boundary/egress/sanitizer.ts'
import { err, ok, type Result } from '../../core/fx/result.ts'
import {
  chatCompletionsFinishReason,
  classifyLlmResponseSignals,
  messagesFinishReason,
  responsesFinishReason,
  type LlmFinishReason,
  type LlmResponseSignals,
} from '../../core/ports/llm-telemetry.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  fields,
  fragment,
  ownValue,
  patchRecord,
  redactExactSecrets,
  redactProviderText,
  scrubStructuredItem,
  setOwnProperty,
  type Fields,
  type Fragment,
  type Prepared,
  type ProviderScrubHooks,
} from './provider-stream-scrub.ts'

/** What a streamed content delta carries, independent of the wire protocol that framed it. */
export type SseDeltaChannel =
  | 'text'
  | 'refusal'
  | 'reasoning'
  | 'signature'
  | 'tool_args'
  | 'tool_input'

/** One content-bearing string leaf of a frame. */
export interface SseDelta {
  readonly channel: SseDeltaChannel
  /** Identity of the independently reassembled stream this leaf extends (cross-frame redaction joins on it). */
  readonly stream: readonly unknown[]
  /** The same reasoning text repeated under a second field name of one Chat Completions chunk. */
  readonly mirrored: boolean
  readonly part: Fragment
}

/** One upstream SSE frame, decoded once: a data-less control / comment frame, `[DONE]`, or a JSON event. */
export type DecodedSseFrame =
  | { readonly kind: 'control'; readonly lines: readonly string[] }
  | { readonly kind: 'done'; readonly lines: readonly string[] }
  | {
      readonly kind: 'event'
      readonly lines: readonly string[]
      readonly data: Fields
      readonly deltas: readonly SseDelta[]
      /** The turn carries no further output after this event. */
      readonly terminal: boolean
    }

/** Why one SSE frame cannot be read. */
export interface FrameFault {
  readonly kind: 'invalid_frame' | 'event_mismatch'
  readonly message: string
}

/**
 * Why Kovo itself refused a stream (an undecodable frame, size limit, sanitizer integrity, a frame its observer threw on).
 * It is not a transport drop: re-sending the same request would pay for the same refusal, so it is never retried.
 */
export type StreamFault =
  | FrameFault
  | {
      readonly kind: 'response_limit' | 'integrity_violation' | 'frame_observer_failed'
      readonly message: string
    }

export const replacement = '[redacted]'
const rawCookieField = /^(?:cookie|set-cookie)$/i
/** Probe tool-argument fields whose value is an HTTP header map (explicit probe cookies inside stay intact). */
const isToolArgHeaderMapKey = (key: string): boolean =>
  key === 'headers' || key === 'reqHeaders' || key === 'requestHeaders' || key === 'upgradeHeaders'
type FragmentMode = 'text' | 'json_args' | 'raw_args'

/** Anthropic Messages SSE event names whose `event:` line must match the payload `type`. */
type MessagesEvent =
  | 'message_start'
  | 'message_delta'
  | 'message_stop'
  | 'content_block_start'
  | 'content_block_delta'
  | 'content_block_stop'
const MESSAGES_EVENT: Readonly<Record<MessagesEvent, true>> = {
  message_start: true,
  message_delta: true,
  message_stop: true,
  content_block_start: true,
  content_block_delta: true,
  content_block_stop: true,
}
const isMessagesEvent = (name: string): name is MessagesEvent => Object.hasOwn(MESSAGES_EVENT, name)
/**
 * Responses delta event → the independently reassembled stream it extends. A stream is keyed by
 * `output_index` plus the part-index field (`content_index` / `summary_index`) and channel, so
 * consumers that rebuild each content / summary part separately never receive another part's text
 * when cross-frame redaction changes lengths. Argument / input streams have one stream per item.
 */
type ResponseStream = {
  group: string
  channel: SseDeltaChannel
  part: 'content_index' | 'summary_index' | null
}
const responseChannels = new Map<string, ResponseStream>([
  ['response.output_text.delta', { group: 'text', channel: 'text', part: 'content_index' }],
  ['response.refusal.delta', { group: 'text', channel: 'refusal', part: 'content_index' }],
  [
    'response.reasoning_text.delta',
    { group: 'thinking', channel: 'reasoning', part: 'content_index' },
  ],
  [
    'response.reasoning_summary_text.delta',
    { group: 'summary', channel: 'reasoning', part: 'summary_index' },
  ],
  [
    'response.function_call_arguments.delta',
    { group: 'arguments', channel: 'tool_args', part: null },
  ],
  ['response.custom_tool_call_input.delta', { group: 'input', channel: 'tool_input', part: null }],
])
type MessagesDeltaField = { field: string; channel: SseDeltaChannel }
const messageDeltaFields = new Map<string, MessagesDeltaField>([
  ['text_delta', { field: 'text', channel: 'text' }],
  ['thinking_delta', { field: 'thinking', channel: 'reasoning' }],
  ['signature_delta', { field: 'signature', channel: 'signature' }],
  ['input_json_delta', { field: 'partial_json', channel: 'tool_args' }],
])
const messageStartFields: readonly MessagesDeltaField[] = [
  { field: 'text', channel: 'text' },
  { field: 'thinking', channel: 'reasoning' },
  { field: 'signature', channel: 'signature' },
]
const chatDeltaFields: readonly { field: string; channel: SseDeltaChannel }[] = [
  { field: 'content', channel: 'text' },
  { field: 'refusal', channel: 'refusal' },
  { field: 'reasoning_content', channel: 'reasoning' },
  { field: 'reasoning', channel: 'reasoning' },
  { field: 'reasoning_text', channel: 'reasoning' },
]

/** Responses / Messages events after which the stream carries no further output. */
function isTerminalEventType(type: unknown): boolean {
  switch (type) {
    case 'response.completed':
    case 'response.incomplete':
    case 'response.failed':
    case 'message_stop':
    case 'error':
      return true
    default:
      return false
  }
}

const isPresent = (value: unknown): boolean => value !== undefined && value !== null

function isNonEmpty(value: unknown): boolean {
  if (typeof value === 'string' || Array.isArray(value)) return value.length > 0
  if (value && typeof value === 'object') return Object.keys(value).length > 0
  return typeof value === 'number' || typeof value === 'boolean'
}

/**
 * What one parsed event proves about its turn: `error` (a provider error frame ended it), `output` (model output or
 * the completion arrived), or `idle` (`response.created` / `message_start` / `ping` / role-only and empty deltas).
 */
export type SseFrameProgress = 'idle' | 'output' | 'error'

/**
 * The stream watchdogs and the pool's safe window read this one decision: an `idle` frame never disarms the
 * first-token timer, so a provider that only keeps the connection alive stalls into a failover.
 */
export function sseFrameProgress(data: Fields | '[DONE]'): SseFrameProgress {
  if (data === '[DONE]') return 'output'
  const { type } = data
  if (typeof type !== 'string') {
    // Chat Completions chunks carry no `type`; OpenRouter / vLLM report an in-stream failure as a top-level `error`.
    if (isPresent(data.error)) return 'error'
    return isChatOutputChunk(data) ? 'output' : 'idle'
  }
  if (type === 'error' || type === 'response.failed') return 'error'
  if (isTerminalEventType(type)) return 'output'
  if (type === 'content_block_delta' || type === 'content_block_stop' || type === 'message_delta')
    return 'output'
  if (type.endsWith('.delta')) return isNonEmpty(data.delta) ? 'output' : 'idle'
  // Some gateways close a streamed part with `response.*.done` only and never send its deltas.
  return type.startsWith('response.') && type.endsWith('.done') ? 'output' : 'idle'
}

/** A choice with a finish reason or any non-empty delta field beyond `role`. */
function isChatOutputChunk(data: Fields): boolean {
  const choices: unknown[] = Array.isArray(data.choices) ? data.choices : []
  // A usage-only chunk (`choices: []`) closes a stream whose finish chunk already arrived.
  if (choices.length === 0) return isPresent(data.usage)
  return choices.some(raw => {
    const choice = fields(raw)
    if (isPresent(choice?.finish_reason)) return true
    const delta = Object.entries(fields(choice?.delta) ?? {})
    return delta.some(([field, value]) => field !== 'role' && isNonEmpty(value))
  })
}

/**
 * Sanitizes model tool-call argument values (`llm_tool_args` channel, H-25):
 * - Exact-known-secret scrubbing ONLY (zero heuristic keyword regexes on code, scripts, tokens,
 *   or auth probes).
 * - Preserves `headers.Cookie` (and `reqHeaders`/`requestHeaders`/`upgradeHeaders`) so HTTP probe
 *   tool calls can supply explicit probe cookies without clobbering, while still redacting any
 *   exact registered vault/session/provider secrets inside them.
 */
function sanitizeToolArgumentValue(
  value: unknown,
  key: string,
  secrets: readonly NamedSecret[] = [],
  inHeadersMap = false,
): unknown {
  if (typeof value === 'string') return redactSecrets(value, secrets, { providerKey: key })
  if (Array.isArray(value))
    return value.map(item => sanitizeToolArgumentValue(item, key, secrets, inHeadersMap))
  const rec = fields(value)
  if (!rec) return value
  const out: Record<string, unknown> = {}
  for (const fieldKey of Object.keys(rec)) {
    const item = rec[fieldKey]
    if (!inHeadersMap && rawCookieField.test(fieldKey) && typeof item === 'string') {
      setOwnProperty(out, fieldKey, replacement)
      continue
    }
    const childInHeaders = inHeadersMap || isToolArgHeaderMapKey(fieldKey)
    setOwnProperty(out, fieldKey, sanitizeToolArgumentValue(item, key, secrets, childInHeaders))
  }
  return out
}

/**
 * Unparseable (malformed / truncated) argument bytes keep their exact shape with only exact-known
 * secrets scrubbed, so the downstream tool-args parser surfaces a typed `argumentsError` instead of
 * the model's call silently becoming an empty-object `{}` call.
 */
function redactArguments(value: string, key: string, secrets: readonly NamedSecret[]): string {
  if (!value.trim()) return value
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    return redactExactSecrets(value, key, secrets)
  }
  const safe = JSON.stringify(sanitizeToolArgumentValue(parsed, key, secrets))
  return safe === JSON.stringify(parsed) ? value : safe
}

/** Responses / Messages structured item `type` discriminants the scrubber walks as one item. */
export type StructuredItemType =
  | 'message'
  | 'function_call'
  | 'custom_tool_call'
  | 'function_call_output'
  | 'custom_tool_call_output'
  | 'reasoning'
  | 'additional_tools'
  | 'configuration_update'
  | 'tool_search_call'
  | 'tool_search_output'
  | 'tool_addition'
  | 'tool_removal'
const STRUCTURED_ITEM_TYPE: Readonly<Record<StructuredItemType, true>> = {
  message: true,
  function_call: true,
  custom_tool_call: true,
  function_call_output: true,
  custom_tool_call_output: true,
  reasoning: true,
  additional_tools: true,
  configuration_update: true,
  tool_search_call: true,
  tool_search_output: true,
  tool_addition: true,
  tool_removal: true,
}
export const isStructuredItemType = (type: string): type is StructuredItemType =>
  Object.hasOwn(STRUCTURED_ITEM_TYPE, type)

/** Content block / part `type` discriminants the scrubber walks as one block. */
export type ContentBlockType =
  | 'text'
  | 'input_text'
  | 'output_text'
  | 'summary_text'
  | 'refusal'
  | 'thinking'
  | 'redacted_thinking'
  | 'tool_use'
  | 'tool_result'
  | 'document'
  | 'image'
  | 'input_image'
const CONTENT_BLOCK_TYPE: Readonly<Record<ContentBlockType, true>> = {
  text: true,
  input_text: true,
  output_text: true,
  summary_text: true,
  refusal: true,
  thinking: true,
  redacted_thinking: true,
  tool_use: true,
  tool_result: true,
  document: true,
  image: true,
  input_image: true,
}
export const isContentBlockType = (type: string): type is ContentBlockType =>
  Object.hasOwn(CONTENT_BLOCK_TYPE, type)

function prepareFragments(
  items: Fragment[],
  key: string,
  prepared: Prepared,
  secrets: readonly NamedSecret[],
  mode: FragmentMode = 'text',
) {
  if (!items.length) return
  const joined = items.map(item => item.text).join('')
  const safe =
    mode === 'json_args'
      ? redactArguments(joined, key, secrets)
      : mode === 'raw_args'
        ? redactExactSecrets(joined, key, secrets)
        : redactProviderText(joined, key, secrets)
  let offset = 0
  for (const [index, item] of items.entries()) {
    const end = index === items.length - 1 ? undefined : offset + item.text.length
    let ownerMap = prepared.get(item.owner)
    if (!ownerMap) {
      ownerMap = new Map<string, string>()
      prepared.set(item.owner, ownerMap)
    }
    ownerMap.set(item.field, safe.slice(offset, end))
    offset += item.text.length
  }
}

export function createInboundScrubHooks(
  key: string,
  resolved: readonly NamedSecret[],
  prepared: Prepared,
): ProviderScrubHooks {
  return {
    scrubText: text => redactProviderText(text, key, resolved),
    scrubExact: text => redactExactSecrets(text, key, resolved),
    scrubJsonArgs: raw => redactArguments(raw, key, resolved),
    scrubToolInput: value => sanitizeToolArgumentValue(value, key, resolved),
    scrubSignature: true,
    joinMessageContent: true,
    prepared,
  }
}

function sanitizeChatCompletionDeltaToolCalls(
  toolCalls: unknown[],
  hooks: ProviderScrubHooks,
): unknown[] {
  let changed = false
  const mapped = toolCalls.map(entry => {
    const tc = fields(entry)
    if (!tc) return entry
    const tcPatches = new Map<string, unknown>()
    const fn = fields(ownValue(tc, 'function'))
    if (fn) {
      const args = ownValue(fn, 'arguments')
      if (typeof args === 'string') {
        const preparedFn = hooks.prepared?.get(fn)
        const nextArgs = preparedFn?.has('arguments')
          ? preparedFn.get('arguments')!
          : hooks.scrubJsonArgs(args)
        if (nextArgs !== args)
          tcPatches.set('function', patchRecord(fn, new Map([['arguments', nextArgs]])))
      }
    }
    const custom = fields(ownValue(tc, 'custom'))
    if (custom) {
      const input = ownValue(custom, 'input')
      if (typeof input === 'string') {
        const preparedCustom = hooks.prepared?.get(custom)
        const nextInput = preparedCustom?.has('input')
          ? preparedCustom.get('input')!
          : hooks.scrubExact(input)
        if (nextInput !== input)
          tcPatches.set('custom', patchRecord(custom, new Map([['input', nextInput]])))
      }
    }
    if (tcPatches.size === 0) return entry
    changed = true
    return patchRecord(tc, tcPatches)
  })
  return changed ? mapped : toolCalls
}

export function sanitizeInboundDelta(delta: Fields, hooks: ProviderScrubHooks): Fields {
  const deltaType =
    typeof ownValue(delta, 'type') === 'string' ? String(ownValue(delta, 'type')) : ''
  const preparedForDelta = hooks.prepared?.get(delta)
  const patches = new Map<string, unknown>()

  if (deltaType === 'text_delta') {
    const text = ownValue(delta, 'text')
    if (typeof text === 'string') {
      const next = preparedForDelta?.has('text')
        ? preparedForDelta.get('text')!
        : hooks.scrubText(text)
      if (next !== text) patches.set('text', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'thinking_delta') {
    const thinking = ownValue(delta, 'thinking')
    if (typeof thinking === 'string') {
      const next = preparedForDelta?.has('thinking')
        ? preparedForDelta.get('thinking')!
        : hooks.scrubText(thinking)
      if (next !== thinking) patches.set('thinking', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'signature_delta') {
    const sig = ownValue(delta, 'signature')
    if (typeof sig === 'string') {
      const next = preparedForDelta?.has('signature')
        ? preparedForDelta.get('signature')!
        : hooks.scrubExact(sig)
      if (next !== sig) patches.set('signature', next)
    }
    return patchRecord(delta, patches)
  }
  if (deltaType === 'input_json_delta') {
    const partial = ownValue(delta, 'partial_json')
    if (typeof partial === 'string') {
      const next = preparedForDelta?.has('partial_json')
        ? preparedForDelta.get('partial_json')!
        : hooks.scrubJsonArgs(partial)
      if (next !== partial) patches.set('partial_json', next)
    }
    return patchRecord(delta, patches)
  }
  if (!deltaType) {
    for (const fieldName of [
      'content',
      'refusal',
      'reasoning_content',
      'reasoning',
      'reasoning_text',
    ] as const) {
      const val = ownValue(delta, fieldName)
      if (typeof val === 'string') {
        const next = preparedForDelta?.has(fieldName)
          ? preparedForDelta.get(fieldName)!
          : hooks.scrubText(val)
        if (next !== val) patches.set(fieldName, next)
      }
    }
    const toolCalls = ownValue(delta, 'tool_calls')
    if (Array.isArray(toolCalls)) {
      const nextToolCalls = sanitizeChatCompletionDeltaToolCalls(toolCalls, hooks)
      if (nextToolCalls !== toolCalls) patches.set('tool_calls', nextToolCalls)
    }
    return patchRecord(delta, patches)
  }
  // e.g. `message_delta.delta` (`{ stop_reason, stop_sequence }`): protocol-only, untouched.
  return delta
}

export function sanitizeInboundErrorObject(errObj: Fields, hooks: ProviderScrubHooks): Fields {
  const msg = ownValue(errObj, 'message')
  if (typeof msg !== 'string') return errObj
  const next = hooks.scrubText(msg)
  if (next === msg) return errObj
  return patchRecord(errObj, new Map([['message', next]]))
}

export function sanitizeInboundResponseObject(respObj: Fields, hooks: ProviderScrubHooks): Fields {
  const patches = new Map<string, unknown>()
  const output = ownValue(respObj, 'output')
  if (Array.isArray(output)) {
    let changed = false
    const mapped = output.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('output', mapped)
  }
  const outputText = ownValue(respObj, 'output_text')
  if (typeof outputText === 'string') {
    const next = hooks.scrubText(outputText)
    if (next !== outputText) patches.set('output_text', next)
  }
  const instructions = ownValue(respObj, 'instructions')
  if (typeof instructions === 'string') {
    const next = hooks.scrubText(instructions)
    if (next !== instructions) patches.set('instructions', next)
  }
  const errObj = fields(ownValue(respObj, 'error'))
  if (errObj) {
    const nextErr = sanitizeInboundErrorObject(errObj, hooks)
    if (nextErr !== errObj) patches.set('error', nextErr)
  }
  return patchRecord(respObj, patches)
}

function decodeChatChoiceDeltas(choices: unknown[]): SseDelta[] {
  const out: SseDelta[] = []
  for (const [ci, raw] of choices.entries()) {
    const choice = fields(raw)
    const delta = fields(choice?.delta)
    if (!delta) continue
    const choiceIdx = typeof choice?.index === 'number' ? choice.index : ci
    let sawReasoning = false
    for (const { field, channel } of chatDeltaFields) {
      const part = fragment(delta, field)
      if (!part) continue
      const mirrored = channel === 'reasoning' && sawReasoning
      if (channel === 'reasoning' && part.text) sawReasoning = true
      out.push({ channel, stream: ['chat-completions', choiceIdx, field], mirrored, part })
    }
    if (!Array.isArray(delta.tool_calls)) continue
    for (const [ti, rawCall] of delta.tool_calls.entries()) {
      const tc = fields(rawCall)
      if (!tc) continue
      const tcIdx = typeof tc.index === 'number' ? tc.index : ti
      const args = fragment(fields(tc.function), 'arguments')
      if (args) {
        const stream = ['chat-completions', choiceIdx, 'tool_call', tcIdx]
        out.push({ channel: 'tool_args', stream, mirrored: false, part: args })
      }
      const input = fragment(fields(tc.custom), 'input')
      if (input) {
        const stream = ['chat-completions', choiceIdx, 'tool_call_custom', tcIdx]
        out.push({ channel: 'tool_input', stream, mirrored: false, part: input })
      }
    }
  }
  return out
}

/**
 * Every content delta one parsed SSE event carries, across all three wire protocols. The redactor, the usage
 * estimator and the response-signal tracker all read this one walk.
 */
export function decodeSseDeltas(data: Fields): SseDelta[] {
  if (Array.isArray(data.choices)) return decodeChatChoiceDeltas(data.choices)
  const out: SseDelta[] = []
  const add = (
    channel: SseDeltaChannel,
    stream: readonly unknown[],
    part: Fragment | undefined,
  ): void => {
    if (part) out.push({ channel, stream, mirrored: false, part })
  }
  const type = String(data.type)
  const stream = responseChannels.get(type)
  if (stream) {
    const partIndex = stream.part === null ? null : (data[stream.part] ?? null)
    const id = ['responses', data.output_index, partIndex, stream.group]
    add(stream.channel, id, fragment(data, 'delta'))
  } else if (type === 'response.output_item.added') {
    const item = fields(data.item)
    const id = ['responses', data.output_index, null]
    if (item?.type === 'function_call')
      add('tool_args', [...id, 'arguments'], fragment(item, 'arguments'))
    if (item?.type === 'custom_tool_call')
      add('tool_input', [...id, 'input'], fragment(item, 'input'))
  } else if (type === 'content_block_delta') {
    const delta = fields(data.delta)
    const known = messageDeltaFields.get(String(delta?.type))
    if (known)
      add(known.channel, ['messages', data.index, known.field], fragment(delta, known.field))
  } else if (type === 'content_block_start') {
    const block = fields(data.content_block)
    for (const { field, channel } of messageStartFields)
      add(channel, ['messages', data.index, field], fragment(block, field))
  }
  return out
}

function fragmentModeOf(channel: SseDeltaChannel): FragmentMode {
  switch (channel) {
    case 'tool_args':
      return 'json_args'
    case 'tool_input':
    case 'signature':
      return 'raw_args'
    case 'text':
    case 'refusal':
    case 'reasoning':
      return 'text'
    default:
      return assertNever(channel)
  }
}

export function prepareDeltas(
  frames: readonly DecodedSseFrame[],
  key: string,
  secrets: readonly NamedSecret[],
): Prepared {
  const groups = new Map<string, { mode: FragmentMode; parts: Fragment[] }>()
  for (const frame of frames) {
    if (frame.kind !== 'event') continue
    for (const { channel, stream, part } of frame.deltas) {
      const id = JSON.stringify(stream)
      const group = groups.get(id)
      if (group) group.parts.push(part)
      else groups.set(id, { mode: fragmentModeOf(channel), parts: [part] })
    }
  }
  const prepared: Prepared = new WeakMap()
  for (const group of groups.values())
    prepareFragments(group.parts, key, prepared, secrets, group.mode)
  return prepared
}

const nonEmptyString = (v: unknown): boolean => typeof v === 'string' && v.length > 0

/**
 * Per-attempt response-signal observer over parsed inbound frames (all three wire protocols). Refusal parts and a
 * `content_filter` / `refusal` finish are classified explicitly (the scrubber still redacts refusal text like any
 * content channel) instead of being folded into ordinary text, and an empty completion is flagged. `snapshot()` is
 * `null` until a terminal finish frame arrives (a dropped / stalled / errored stream has no finish).
 */
export class SseResponseSignalTracker {
  private finish: LlmFinishReason | null = null
  private explicitRefusal = false
  private hasText = false
  private hasToolCalls = false

  feedData(data: Fields | '[DONE]' | undefined): void {
    if (!data || data === '[DONE]') return
    for (const { channel, part } of decodeSseDeltas(data)) {
      if (channel === 'text') this.hasText ||= part.text.length > 0
      else if (channel === 'refusal') this.explicitRefusal ||= part.text.length > 0
    }
    if (Array.isArray(data.choices)) {
      for (const raw of data.choices) this.feedChatChoice(fields(raw))
      return
    }
    const type = String(data.type)
    if (type === 'response.refusal.delta' || type === 'response.refusal.done')
      this.explicitRefusal = true
    else if (type === 'response.output_item.added' || type === 'response.output_item.done')
      this.feedResponsesItem(fields(data.item))
    else if (type === 'response.completed' || type === 'response.incomplete') {
      const response = fields(data.response) ?? {}
      const output = Array.isArray(response.output) ? response.output : []
      for (const item of output) this.feedResponsesItem(fields(item))
      this.finish = responsesFinishReason(response, this.hasToolCalls)
    } else if (type === 'content_block_start') {
      if (fields(data.content_block)?.type === 'tool_use') this.hasToolCalls = true
    } else if (type === 'message_delta') {
      const stop = fields(data.delta)?.stop_reason
      if (stop !== undefined && stop !== null) {
        this.finish = messagesFinishReason(stop)
        if (stop === 'refusal') this.explicitRefusal = true
      }
    }
  }

  private feedChatChoice(choice: Fields | undefined): void {
    const delta = fields(choice?.delta)
    const message = delta ? undefined : fields(choice?.message) // a gateway's whole-message chunk
    this.hasText ||= nonEmptyString(message?.content)
    this.explicitRefusal ||= nonEmptyString(message?.refusal)
    const toolCalls = (delta ?? message)?.tool_calls
    this.hasToolCalls ||= Array.isArray(toolCalls) && toolCalls.length > 0
    const finishReason = choice?.finish_reason
    if (finishReason !== undefined && finishReason !== null)
      this.finish = chatCompletionsFinishReason(finishReason)
  }

  private feedResponsesItem(item: Fields | undefined): void {
    if (!item) return
    if (item.type === 'function_call' || item.type === 'custom_tool_call') this.hasToolCalls = true
    if (item.type !== 'message' || !Array.isArray(item.content)) return
    for (const raw of item.content) {
      const part = fields(raw)
      if (part?.type === 'refusal') this.explicitRefusal = true
      else if (part?.type === 'output_text') this.hasText ||= nonEmptyString(part.text)
    }
  }

  snapshot(): LlmResponseSignals | null {
    if (this.finish === null) return null
    return classifyLlmResponseSignals({
      finish: this.finish,
      explicitRefusal: this.explicitRefusal,
      hasText: this.hasText,
      hasToolCalls: this.hasToolCalls,
    })
  }
}

export function isData(line: string): boolean {
  return line === 'data' || line.startsWith('data:')
}

/** Decodes one SSE frame (the text between blank lines). */
export function decodeSseFrame(
  text: string,
  protocol: ProviderSettings['protocol'],
): Result<DecodedSseFrame, FrameFault> {
  const lines = text.split('\n')
  const values = lines.filter(isData).map(line => line.slice(5).replace(/^ /, ''))
  if (!values.length) return ok({ kind: 'control', lines })
  const raw = values.join('\n')
  if (raw === '[DONE]') return ok({ kind: 'done', lines })
  let data: Fields | undefined
  try {
    data = fields(JSON.parse(raw))
  } catch {
    /* Keep the provider's body out of parse errors. */
  }
  if (!data)
    return err({ kind: 'invalid_frame', message: 'The model returned invalid streaming data.' })
  if (protocol === 'messages') {
    const event =
      lines
        .findLast(line => line === 'event' || line.startsWith('event:'))
        ?.slice(6)
        .replace(/^ /, '') ?? ''
    if ((isMessagesEvent(event) || isMessagesEvent(String(data.type))) && data.type !== event) {
      return err({
        kind: 'event_mismatch',
        message: 'The model returned a mismatched Messages event.',
      })
    }
  }
  const terminal = isTerminalEventType(data.type)
  return ok({ kind: 'event', lines, data, deltas: decodeSseDeltas(data), terminal })
}
