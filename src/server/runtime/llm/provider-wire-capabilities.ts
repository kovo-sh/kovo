/**
 * Outbound wire capabilities of the production provider transport (`makeFetch` in `provider-fetch-transport.ts`): every
 * request option a provider wire takes, or a deployment has refused, applied to the already-parsed body in one pass.
 *
 * `prepareOutboundPayload` runs once per request, after secret scrubbing, and serializes at most once (an untouched body
 * is sent as the caller's own bytes):
 *   1. Parallel tool calls: a tool-bearing `chat-completions` / `responses` request opts into
 *      `parallel_tool_calls: true`. An explicit value is respected, an empty `tools: []` is left alone (endpoints reject
 *      the field without tools), and `messages` has no such field (parallel tool use is already its default).
 *   2. Refused knobs: reasoning knobs, a forced `tool_choice` and grouped tool replays are withheld from an
 *      `(endpoint, model)` pair that already refused them, so a refusal costs one round-trip per process.
 *
 * No model table predicts a refusal; each is read from the provider's own answer, remembered, and the request is re-sent:
 *   - `withoutRejectedKnob`: HTTP 400 naming a reasoning knob or the effort value sent (`Unsupported parameter:` /
 *     `Unsupported value:` or the envelope's `param`), and HTTP 400 / 404 naming the forced `tool_choice`.
 *   - `withInterleavedToolReplay`: the in-stream rejection `peekGroupedToolReplay` detects.
 * Each re-send is self-bounding: the adapted body no longer carries the refused knob, so the same refusal never repeats it.
 *
 * Only top-level options change and only grouped tool items move; message, tool and system content keeps its bytes, so a
 * cached prompt prefix survives every re-send (Harness Law 1).
 */
import type { ProviderProtocol, ProviderSettings } from '../../../domain.ts'
import { WIRE_CAPABILITY_MEMORY_BOUNDS } from '../../core/budgets/run-safety-budgets-llm.ts'
import { assertNever } from '../../run-status.ts'
import { withAdjacentToolOutputs } from './responses-grouped-tool-replay.ts'

type CapabilitySettings = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol'>
type WirePayload = Readonly<Record<string, unknown>>

/** One request body as sent: the parsed payload and its exact serialization. */
export interface OutboundWire {
  readonly payload: WirePayload
  readonly body: string
  /**
   * Grouped parallel tool replay of a `responses` body: `unproven` = sent grouped, the deployment may still refuse it in
   * the stream head; `interleaved` = rewritten for a deployment that refused it; `absent` = nothing to interleave.
   */
  readonly groupedReplay: 'absent' | 'unproven' | 'interleaved'
}

/** A caller's tool choice, provider-neutral. */
export type TurnToolChoice = 'auto' | 'none' | 'required'

/** The stream option for one turn. `auto` is every wire's default for a tool-bearing request, so it adds no field. */
export function toolChoiceOptionOf(
  protocol: ProviderProtocol,
  choice: TurnToolChoice,
): { readonly toolChoice?: 'none' | 'required' } | { readonly toolChoice: 'any' } {
  switch (choice) {
    case 'auto':
      return {}
    case 'none':
      return { toolChoice: 'none' }
    case 'required':
      return { toolChoice: protocol === 'messages' ? 'any' : 'required' }
    default:
      return assertNever(choice, 'TurnToolChoice')
  }
}

type WireCapability = 'reasoning' | 'forced_tool_choice' | 'grouped_tool_replay'

/** Pairs that refused each capability, for the life of the process (oldest evicted on overflow). */
const refusingPairs: Readonly<Record<WireCapability, Set<string>>> = {
  reasoning: new Set(),
  forced_tool_choice: new Set(),
  grouped_tool_replay: new Set(),
}

function pairKey(settings: CapabilitySettings): string {
  return `${settings.endpoint.trim().replace(/\/+$/, '').toLowerCase()}\u0000${settings.model.trim()}`
}

function refuses(settings: CapabilitySettings, capability: WireCapability): boolean {
  return refusingPairs[capability].has(pairKey(settings))
}

function noteRefusal(settings: CapabilitySettings, capability: WireCapability): void {
  const pairs = refusingPairs[capability]
  const key = pairKey(settings)
  pairs.delete(key)
  while (pairs.size >= WIRE_CAPABILITY_MEMORY_BOUNDS.maxPairs) {
    const oldest = pairs.values().next()
    if (oldest.done) break
    pairs.delete(oldest.value)
  }
  pairs.add(key)
}

/** True for the OpenAI-compatible wires, which carry `parallel_tool_calls` and the reasoning knobs as top-level options. */
function isOpenAiCompatible(protocol: ProviderProtocol): boolean {
  switch (protocol) {
    case 'chat-completions':
    case 'responses':
      return true
    case 'messages':
      return false
    default:
      return assertNever(protocol, 'Unknown provider protocol')
  }
}

// Every transform below returns the SAME object when it changes nothing, so "unchanged" needs no second serialization.

function withParallelToolCalls(protocol: ProviderProtocol, payload: WirePayload): WirePayload {
  if (!isOpenAiCompatible(protocol)) return payload
  if (!Array.isArray(payload.tools) || payload.tools.length === 0) return payload
  if (Object.hasOwn(payload, 'parallel_tool_calls')) return payload
  return { ...payload, parallel_tool_calls: true }
}

/** Without `reasoning`, `reasoning_effort` and the `reasoning.*` entries of `include`. */
function withoutReasoning(payload: WirePayload): WirePayload {
  const { reasoning, reasoning_effort: effort, ...rest } = payload
  const include: unknown = payload.include
  const kept = Array.isArray(include)
    ? include.filter(entry => !(typeof entry === 'string' && entry.startsWith('reasoning.')))
    : null
  const includeChanged = kept !== null && kept.length !== (include as unknown[]).length
  if (reasoning === undefined && effort === undefined && !includeChanged) return payload
  if (!includeChanged) return rest
  if (kept.length > 0) return { ...rest, include: kept }
  const { include: _dropped, ...withoutInclude } = rest
  return withoutInclude
}

/** Without a `tool_choice` that makes the model call a tool. */
function withoutForcedToolChoice(payload: WirePayload): WirePayload {
  const { tool_choice: choice, ...rest } = payload
  const mode =
    typeof choice === 'object' && choice !== null ? (choice as { type?: unknown }).type : choice
  return mode === undefined || mode === 'auto' || mode === 'none' ? payload : rest
}

/**
 * The one outbound pass: `scrubbed` with every wire capability applied. `source` is the caller's body and its parse;
 * when neither scrubbing nor a capability changed it, its own bytes are sent.
 */
export function prepareOutboundPayload(
  settings: CapabilitySettings,
  source: { readonly raw: string; readonly payload: WirePayload },
  scrubbed: WirePayload,
): OutboundWire {
  let payload = withParallelToolCalls(settings.protocol, scrubbed)
  if (isOpenAiCompatible(settings.protocol) && refuses(settings, 'reasoning'))
    payload = withoutReasoning(payload)
  if (refuses(settings, 'forced_tool_choice')) payload = withoutForcedToolChoice(payload)
  const adjacent = withAdjacentToolOutputs(settings.protocol, payload)
  let groupedReplay: OutboundWire['groupedReplay'] = 'absent'
  if (adjacent !== payload) {
    groupedReplay = refuses(settings, 'grouped_tool_replay') ? 'interleaved' : 'unproven'
    if (groupedReplay === 'interleaved') payload = adjacent
  }
  const body = payload === source.payload ? source.raw : JSON.stringify(payload)
  return { payload, body, groupedReplay }
}

function namesReasoningKnob(param: string): boolean {
  const name = param.trim()
  return name === 'reasoning' || name === 'reasoning_effort' || name.startsWith('reasoning.')
}

function asRecord(value: unknown): WirePayload | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as WirePayload)
    : null
}

/** `{ error: { param, message } }` (or a top-level envelope) of a provider error body; `null` when not JSON. */
function errorEnvelope(
  errText: string,
): { readonly param: string | null; readonly message: string } | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(errText)
  } catch {
    return null // a prose error body: the caller reads the raw text instead
  }
  const outer = asRecord(parsed)
  if (!outer) return null
  const inner = asRecord(outer.error) ?? outer
  return {
    param: typeof inner.param === 'string' ? inner.param : null,
    message: typeof inner.message === 'string' ? inner.message : '',
  }
}

/** The quoted token right after `prefix` (`'medium'`, `"reasoning_effort"`), else `null`. */
function quotedTokenAfter(message: string, prefix: string): string | null {
  const at = message.toLowerCase().indexOf(prefix)
  if (at < 0) return null
  const rest = message.slice(at + prefix.length).trimStart()
  const quote = rest[0]
  if (quote !== "'" && quote !== '"' && quote !== '`') return null
  const end = rest.indexOf(quote, 1)
  return end > 1 ? rest.slice(1, end) : null
}

/**
 * The error rejects a reasoning knob, read from its protocol structure: the envelope's `param` names one, or its
 * `Unsupported parameter:` / `Unsupported value:` token is a knob name or the exact effort value this payload sent.
 */
function rejectsSentReasoning(errText: string, payload: WirePayload): boolean {
  const envelope = errorEnvelope(errText)
  if (envelope?.param && namesReasoningKnob(envelope.param)) return true
  const message = envelope?.message || errText
  const token =
    quotedTokenAfter(message, 'unsupported parameter:') ??
    quotedTokenAfter(message, 'unsupported value:')
  if (token === null) return false
  const sentEfforts = [asRecord(payload.reasoning)?.effort, payload.reasoning_effort]
  return namesReasoningKnob(token) || sentEfforts.includes(token)
}

function rewired(wire: OutboundWire, payload: WirePayload): OutboundWire {
  return { ...wire, payload, body: JSON.stringify(payload) }
}

/**
 * The one immediate re-send after an HTTP rejection of a knob this body carries: the pair is remembered as refusing it
 * and the body returned without it. `null` = any other failure, or the body carries no such knob.
 */
export function withoutRejectedKnob(
  settings: CapabilitySettings,
  wire: OutboundWire,
  status: number,
  errText: string,
): OutboundWire | null {
  if (
    status === 400 &&
    isOpenAiCompatible(settings.protocol) &&
    rejectsSentReasoning(errText, wire.payload)
  ) {
    const payload = withoutReasoning(wire.payload)
    if (payload !== wire.payload) {
      noteRefusal(settings, 'reasoning')
      return rewired(wire, payload)
    }
  }
  if ((status === 400 || status === 404) && errText.includes('tool_choice')) {
    const payload = withoutForcedToolChoice(wire.payload)
    if (payload !== wire.payload) {
      noteRefusal(settings, 'forced_tool_choice')
      return rewired(wire, payload)
    }
  }
  return null
}

/** The one re-send after the deployment refused this body's grouped tool replay in-stream; the pair is remembered. */
export function withInterleavedToolReplay(
  settings: CapabilitySettings,
  wire: OutboundWire,
): OutboundWire {
  noteRefusal(settings, 'grouped_tool_replay')
  const payload = withAdjacentToolOutputs(settings.protocol, wire.payload)
  return { ...rewired(wire, payload), groupedReplay: 'interleaved' }
}
