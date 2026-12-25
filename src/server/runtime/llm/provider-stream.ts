/**
 * Provider stream facade: owns the security entry points (`sanitizeProviderStream`,
 * `sanitizeProviderValue`, `scrubOutboundProviderRequest`, `verifyInboundProviderFrameIntegrity`)
 * and re-exports the cohesive `provider-stream-*.ts` sub-modules with an unchanged public surface.
 */
import type { ProviderSettings } from '../../../domain.ts'
import { redactSecrets } from '../../boundary/egress/sanitizer.ts'
import { isSensitiveCredentialKey, type NamedSecret } from '../../redact.ts'
import {
  createInboundScrubHooks,
  isContentBlockType,
  isStructuredItemType,
  isData,
  decodeSseFrame,
  prepareDeltas,
  replacement,
  sanitizeInboundDelta,
  sanitizeInboundErrorObject,
  sanitizeInboundResponseObject,
  StreamFault,
  type DecodedSseFrame,
} from './provider-stream-inbound.ts'
import {
  PROTECTED_INBOUND_PROTOCOL_FIELDS,
  verifyInboundNodeIntegrity,
} from './provider-stream-integrity.ts'
import {
  createOutboundScrubHooks,
  fields,
  ownValue,
  patchRecord,
  redactProviderText,
  resolveSecretSource,
  scrubContentBlock,
  scrubContentBlocks,
  scrubStructuredItem,
  type Fields,
  type Prepared,
  type SecretSource,
} from './provider-stream-scrub.ts'

export { verifyOutboundProviderRequestIntegrity } from './provider-stream-integrity.ts'
export { redactExactSecrets, redactProviderText, resolveSecretSource } from './provider-stream-scrub.ts'
export type { SecretSource } from './provider-stream-scrub.ts'
export { SseUsageAccumulator, extractChatCompletionsToolCallDeltas } from './provider-stream-usage.ts'

export const defaultStreamResponseLimit = 16 * 1024 * 1024
const maxStreamResponseLimit = 32 * 1024 * 1024

export interface ProviderStreamTelemetrySnapshot {
  /** Number of turns aborted due to provider stall (first-event, idle, or no-token watchdog). */
  stallAborts: number
  /** Number of completed turns whose latency exceeded the slow-turn threshold (never counts stall aborts). */
  slowTurns: number
}

export interface ProviderStreamTelemetry {
  recordStallAbort(): void
  recordCompletedTurn(durationMs: number, slowTurnThresholdMs?: number): boolean
  snapshot(): ProviderStreamTelemetrySnapshot
}

export interface StreamSanitizeOptions {
  secrets?: SecretSource
  responseLimit?: number
  /**
   * Called once as soon as the first non-empty body chunk arrives from upstream, so callers can
   * disarm connect / first-event timers without aborting an active stream mid-body.
   */
  onFirstChunk?: () => void
  /**
   * Called in real time as each upstream SSE data frame arrives (before end-of-stream redaction
   * buffering completes). Used to reset provider idle/no-token watchdogs so active streams are
   * never misclassified as stalled.
   */
  onActivity?: () => void
  /**
   * Called in real time as each parsed upstream SSE data frame arrives (for incremental usage
   * accounting even when a consumer aborts mid-stream before a terminal event).
   */
  onFrame?: (data: Record<string, unknown> | '[DONE]') => void
}

/**
 * Sets `x-session-id` for prompt-cache routing when a session id exists, plus any transport-hook
 * headers (`runProviderBeforeRequestHooks` already drops credential headers). Never overwrites.
 */
export function applySessionAffinityHeaders(
  headers: Headers,
  affinity: { readonly sessionId?: string; readonly headers?: Readonly<Record<string, string>> },
): void {
  const effective = affinity.sessionId?.trim() ?? ''
  if (effective && !headers.has('x-session-id')) headers.set('x-session-id', effective)
  for (const [name, value] of Object.entries(affinity.headers ?? {})) {
    if (!headers.has(name)) headers.set(name, value)
  }
}

/**
 * Structural copy-on-write exact-secret scrubber for outbound LLM provider requests (R3-H-10 / H-8).
 *
 * Walks ONLY content-bearing leaves:
 *  - top-level `instructions` (string) and `system` (string or content blocks)
 *  - `input` (string or OpenAI Responses items: message `content`/`text`/`refusal`,
 *    `function_call.arguments` JSON string values, `custom_tool_call.input`,
 *    `function_call_output.output`, `custom_tool_call_output.output`, `reasoning.summary[].text`)
 *  - `messages` (Anthropic Messages / chat items: `content`, `tool_use.input` values,
 *    `tool_result.content`, `thinking.thinking`, `tool_calls[].function.arguments`)
 *
 * NEVER rewrites object keys or protocol/structural metadata (`model`, `role`, `type`,
 * `tool_choice`, `reasoning.effort`, `reasoning.summary`, `thinking.type`, `tools` definitions
 * and JSON schemas, `status`, `id`, `call_id`, `tool_use_id`, `signature`, `encrypted_content`).
 */
export function scrubOutboundProviderRequest(
  payload: Record<string, unknown>,
  key: string,
  secrets: SecretSource = [],
): Record<string, unknown> {
  const rec = fields(payload)
  if (!rec) return payload
  const resolved = resolveSecretSource(secrets)
  const scrubString = (text: string): string => redactSecrets(text, resolved, { providerKey: key })
  const hooks = createOutboundScrubHooks(scrubString)
  const patches = new Map<string, unknown>()

  const instructions = ownValue(rec, 'instructions')
  if (typeof instructions === 'string') {
    const next = scrubString(instructions)
    if (next !== instructions) patches.set('instructions', next)
  }

  const system = ownValue(rec, 'system')
  if (typeof system === 'string') {
    const next = scrubString(system)
    if (next !== system) patches.set('system', next)
  } else if (Array.isArray(system)) {
    const next = scrubContentBlocks(system, hooks)
    if (next !== system) patches.set('system', next)
  }

  const input = ownValue(rec, 'input')
  if (typeof input === 'string') {
    const next = scrubString(input)
    if (next !== input) patches.set('input', next)
  } else if (Array.isArray(input)) {
    let changed = false
    const mapped = input.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('input', mapped)
  }

  const messages = ownValue(rec, 'messages')
  if (Array.isArray(messages)) {
    let changed = false
    const mapped = messages.map(item => {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) changed = true
      return next
    })
    if (changed) patches.set('messages', mapped)
  }

  return patchRecord(rec, patches)
}

/**
 * Verifies that local inbound stream scrubbing never rewrote JSON object keys or mutated
 * protected SSE protocol fields (`type`, `event`, `id`, `index`, `status`, `role`, `stop_reason`,
 * `finish_reason`, etc.) or introduced redaction placeholders into protocol metadata (R4-H-17).
 * Returns `null` when intact, or the violated field path when corrupted.
 */
export function verifyInboundProviderFrameIntegrity(
  original: Record<string, unknown>,
  scrubbed: Record<string, unknown>,
): string | null {
  const origRec = fields(original)
  const nextRec = fields(scrubbed)
  if (!origRec || !nextRec) return 'frame'
  return verifyInboundNodeIntegrity(origRec, nextRec, 'frame')
}

/**
 * Structural content-only sanitizer for provider stream frames & recorded bodies (R4-H-17).
 *
 * Shares the same structural content-leaf walker as `scrubOutboundProviderRequest`:
 *  - NEVER rewrites JSON object keys (null-prototype safe).
 *  - NEVER mutates protocol/structural fields (`type`, `event`, `id`, `index`, `status`,
 *    `role`, `model`, `name`, `stop_reason`, `finish_reason`, `call_id`, `tool_use_id`,
 *    `usage`, `tools`, `tool_choice`, `encrypted_content`, etc.).
 *  - Scrubs ONLY content/text/argument leaves (and non-tool-call credential headers on
 *    recorded bodies).
 */
export function sanitizeProviderValue(
  value: unknown,
  key: string,
  prepared: Prepared = new WeakMap(),
  secrets: SecretSource = [],
): unknown {
  const resolved = resolveSecretSource(secrets)
  if (typeof value === 'string') return redactProviderText(value, key, resolved)
  if (Array.isArray(value)) return value.map(item => sanitizeProviderValue(item, key, prepared, resolved))
  const record = fields(value)
  if (!record) return value

  const hooks = createInboundScrubHooks(key, resolved, prepared)
  const recordType = typeof ownValue(record, 'type') === 'string' ? String(ownValue(record, 'type')) : ''
  const preparedForRec = prepared.get(record)

  // 1. Direct content block (e.g. `thinking`, `text`, `output_text`, `tool_use`, `tool_result`, `redacted_thinking`).
  if (recordType && isContentBlockType(recordType)) {
    return scrubContentBlock(record, hooks)
  }

  // 2. Direct structured item (e.g. `message`, `function_call`, `custom_tool_call`, `reasoning`).
  if (recordType && isStructuredItemType(recordType)) {
    return scrubStructuredItem(record, hooks)
  }

  // 3. Inbound SSE event envelopes (OpenAI Responses & Anthropic Messages) and generic/recorded records.
  const patches = new Map<string, unknown>()
  for (const name of Object.keys(record)) {
    const item = record[name]

    // Prepared delta / fragment string takes precedence (already scrubbed across frame boundaries).
    if (preparedForRec?.has(name)) {
      const next = preparedForRec.get(name)!
      if (next !== item) patches.set(name, next)
      continue
    }

    // NEVER mutate protected protocol/structural fields (keys are NEVER rewritten either).
    if (Object.hasOwn(PROTECTED_INBOUND_PROTOCOL_FIELDS, name)) {
      continue
    }

    // Non-tool-call credential headers/fields on recorded bodies.
    if (isSensitiveCredentialKey(name)) {
      if (item !== replacement) patches.set(name, replacement)
      continue
    }

    // SSE response / message / item / part / content_block / delta / error containers.
    if (name === 'response') {
      const respObj = fields(item)
      if (respObj) {
        const next = sanitizeInboundResponseObject(respObj, hooks)
        if (next !== respObj) patches.set(name, next)
      }
      continue
    }
    if (name === 'message' && fields(item)) {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'item' && fields(item)) {
      const next = scrubStructuredItem(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if ((name === 'part' || name === 'content_block') && fields(item)) {
      const next = scrubContentBlock(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'delta') {
      if (typeof item === 'string') {
        const next = recordType === 'response.function_call_arguments.delta'
          ? hooks.scrubJsonArgs(item)
          : recordType === 'response.custom_tool_call_input.delta'
            ? hooks.scrubExact(item)
            : hooks.scrubText(item)
        if (next !== item) patches.set(name, next)
      } else {
        const deltaObj = fields(item)
        if (deltaObj) {
          const next = sanitizeInboundDelta(deltaObj, hooks)
          if (next !== deltaObj) patches.set(name, next)
        }
      }
      continue
    }
    if (name === 'error' && fields(item)) {
      const next = sanitizeInboundErrorObject(item as Fields, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'arguments' && typeof item === 'string') {
      const next = hooks.scrubJsonArgs(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (
      name === 'input' &&
      typeof item === 'string' &&
      recordType === 'response.custom_tool_call_input.done'
    ) {
      const next = hooks.scrubExact(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if ((name === 'input' || name === 'messages' || name === 'output') && Array.isArray(item)) {
      let changed = false
      const mapped = item.map(entry => {
        const next = scrubStructuredItem(entry, hooks)
        if (next !== entry) changed = true
        return next
      })
      if (changed) patches.set(name, mapped)
      continue
    }
    if ((name === 'content' || name === 'system' || name === 'summary') && Array.isArray(item)) {
      const next = scrubContentBlocks(item, hooks)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (
      name === 'signature' &&
      typeof item === 'string' &&
      (recordType === 'thinking' || recordType === 'signature_delta')
    ) {
      const next = hooks.scrubExact(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    if (name === 'reasoning' || name === 'thinking' || name === 'output_config' || name === 'betas' || name === 'fallbacks' || name === 'include' || name === 'thread') {
      // Request-level config objects (`reasoning: { effort, summary }`, `thinking: { type, budget_tokens }`):
      // scrub only string `thinking` prose if this is a prose leaf, never config objects.
      if (name === 'thinking' && typeof item === 'string') {
        const next = hooks.scrubText(item)
        if (next !== item) patches.set(name, next)
      }
      continue
    }
    if (name === 'annotation' && fields(item)) {
      const ann = item as Fields
      const annPatches = new Map<string, unknown>()
      for (const annField of ['title', 'url', 'filename', 'text'] as const) {
        const val = ownValue(ann, annField)
        if (typeof val === 'string') {
          const nextVal = hooks.scrubText(val)
          if (nextVal !== val) annPatches.set(annField, nextVal)
        }
      }
      const nextAnn = patchRecord(ann, annPatches)
      if (nextAnn !== ann) patches.set(name, nextAnn)
      continue
    }
    // Explicit content-bearing string leaves (`text`, `refusal`, `instructions`, `system`, `message`, `content`, `output`, `input`).
    if (
      typeof item === 'string' &&
      (name === 'text' ||
        name === 'refusal' ||
        name === 'instructions' ||
        name === 'system' ||
        name === 'message' ||
        name === 'content' ||
        name === 'output' ||
        name === 'input' ||
        name === 'output_text')
    ) {
      const next = hooks.scrubText(item)
      if (next !== item) patches.set(name, next)
      continue
    }
    // Recurse into non-protocol nested arrays/objects (keys and protected protocol fields stay untouched).
    if (Array.isArray(item) || fields(item)) {
      const next = sanitizeProviderValue(item, key, prepared, resolved)
      if (next !== item) patches.set(name, next)
    }
  }
  return patchRecord(record, patches)
}

function isSecretSource(value: SecretSource | StreamSanitizeOptions): value is SecretSource {
  return Array.isArray(value) || typeof value === 'function'
}

/**
 * Buffers one turn, redacts it as a whole (so secrets split across frames and JSON-scoped cookies are caught), and
 * releases it at the terminal frame. The terminal frame also closes the stream: anything the upstream sends or does
 * afterwards (extra frames, a socket reset) cannot discard a finished turn. Local refusals throw `StreamFault`.
 */
export function sanitizeProviderStream(
  body: ReadableStream<Uint8Array>,
  key: string,
  protocol: ProviderSettings['protocol'],
  secretsOrOptions: SecretSource | StreamSanitizeOptions = [],
  responseLimitArg?: number,
): ReadableStream<Uint8Array> {
  const secretSource: SecretSource = isSecretSource(secretsOrOptions)
    ? secretsOrOptions
    : (secretsOrOptions.secrets ?? [])
  const onFirstChunk = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onFirstChunk
  const onActivity = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onActivity
  const onFrame = isSecretSource(secretsOrOptions) ? undefined : secretsOrOptions.onFrame
  const requestedLimit = isSecretSource(secretsOrOptions)
    ? (responseLimitArg ?? defaultStreamResponseLimit)
    : (secretsOrOptions.responseLimit ?? responseLimitArg ?? defaultStreamResponseLimit)
  const responseLimit = Math.max(1024, Math.min(maxStreamResponseLimit, Math.floor(requestedLimit)))

  let pending = ''
  let size = 0
  let finished = false
  let trailingCr = false
  let sawFirstChunk = false
  const frames: DecodedSseFrame[] = []
  const decoder = new TextDecoder()
  const encoder = new TextEncoder()
  type Output = TransformStreamDefaultController<Uint8Array>

  function sanitizeNonDataSseLine(line: string, secrets: readonly NamedSecret[]): string {
    // R4-H-17: NEVER scrub SSE protocol control lines (`event:`, `id:`, `retry:`) or empty lines.
    // Only scrub free-form SSE comment lines (`:...`).
    if (line.startsWith(':')) {
      return ':' + redactProviderText(line.slice(1), key, secrets)
    }
    return line
  }

  function emit(controller: Output) {
    const secrets = resolveSecretSource(secretSource)
    const prepared = prepareDeltas(frames, key, secrets)
    let turn = ''
    for (const frame of frames.splice(0)) {
      const first = frame.lines.findIndex(isData)
      let safe: string
      if (frame.kind === 'done') {
        safe = '[DONE]'
      } else if (frame.kind === 'event') {
        const sanitized = sanitizeProviderValue(frame.data, key, prepared, secrets)
        const sanitizedRecord = fields(sanitized)
        const violation = sanitizedRecord
          ? verifyInboundProviderFrameIntegrity(frame.data, sanitizedRecord)
          : 'frame'
        if (violation) {
          throw new StreamFault(
            'integrity_violation',
            `Inbound provider stream integrity violation at ${violation}: local sanitizer mutated protocol structure.`,
          )
        }
        safe = JSON.stringify(sanitized)
      } else {
        safe = ''
      }
      const lines = frame.lines.flatMap((line, index) => {
        if (!isData(line)) return [sanitizeNonDataSseLine(line, secrets)]
        return index === first ? ['data: ' + safe] : []
      })
      turn += lines.join('\n') + '\n\n'
    }
    // One chunk per release: Node's TransformStream rejects a consumer `cancel()` while a terminated queue still holds data.
    if (turn) controller.enqueue(encoder.encode(turn))
  }

  function push(frame: DecodedSseFrame, controller: Output) {
    frames.push(frame)
    if (frame.kind !== 'control') {
      if (onFrame) {
        try { onFrame(frame.kind === 'done' ? '[DONE]' : frame.data) } catch { /* frame observer must never break the stream */ }
      }
      if (onActivity) {
        try { onActivity() } catch { /* activity signal must never break the stream */ }
      }
    }
    if (frame.kind === 'done' || (frame.kind === 'event' && frame.terminal)) {
      finished = true
      emit(controller)
      controller.terminate()
    }
  }

  /** The unterminated last frame of a body that ended: a cut-off payload is a dropped connection, not a bad frame. */
  function decodeTail(text: string): DecodedSseFrame {
    try {
      return decodeSseFrame(text, protocol)
    } catch (error) {
      if (error instanceof StreamFault && error.code === 'invalid_frame') {
        throw new Error('The model stream ended in the middle of a frame.', { cause: error })
      }
      throw error
    }
  }

  function append(decoded: string, controller: Output, eof = false) {
    const text = (trailingCr ? '\r' : '') + decoded
    trailingCr = !eof && text.endsWith('\r')
    pending += (trailingCr ? text.slice(0, -1) : text).replace(/\r\n?/g, '\n')
    let boundary: number
    while (!finished && (boundary = pending.indexOf('\n\n')) !== -1) {
      const frame = pending.slice(0, boundary)
      pending = pending.slice(boundary + 2)
      push(decodeSseFrame(frame, protocol), controller)
    }
  }

  return body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (!sawFirstChunk && chunk.byteLength > 0) {
        sawFirstChunk = true
        if (onFirstChunk) {
          try { onFirstChunk() } catch { /* first-chunk signal must never break the stream */ }
        }
      }
      size += chunk.byteLength
      if (size > responseLimit) throw new StreamFault('response_limit', 'The model response exceeded Kovo’s size limit.')
      append(decoder.decode(chunk, { stream: true }), controller)
    },
    flush(controller) {
      append(decoder.decode(), controller, true)
      if (!finished && pending.trim()) push(decodeTail(pending), controller)
      if (!finished) emit(controller)
    },
  }))
}
