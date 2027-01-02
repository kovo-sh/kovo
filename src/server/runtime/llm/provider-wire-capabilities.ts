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
 *   3. Refused effort values: an effort the pair refused, or left out of the supported values it listed, is sent as the
 *      nearest listed one, so a value mismatch never costs the turn its reasoning.
 *
 * No model table predicts a refusal; each is read from the provider's own answer, remembered, and the request is re-sent:
 *   - `withoutRejectedKnob`: HTTP 400 naming a reasoning knob or the effort value sent (`Unsupported parameter:` /
 *     `Unsupported value:` or the envelope's `param`), and HTTP 400 / 404 naming the forced `tool_choice`. A refused
 *     effort value whose error lists the supported ones is replaced (`negotiatedEffort`); any other refusal strips.
 *   - `withInterleavedToolReplay`: the in-stream rejection `peekGroupedToolReplay` detects.
 * Each re-send is self-bounding: the adapted body no longer carries the refused knob, so the same refusal never repeats
 * it. An effort is replaced at most twice per request (`EffortStage`), then the knob is stripped.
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

/** `requested` = the caller's own effort; `negotiated` = its replacement; `fallback` = the replacement of a refused one. */
type EffortStage = 'requested' | 'negotiated' | 'fallback'

/** One request body as sent: the parsed payload and its exact serialization. */
export interface OutboundWire {
  readonly payload: WirePayload
  readonly body: string
  /**
   * Grouped parallel tool replay of a `responses` body: `unproven` = sent grouped, the deployment may still refuse it in
   * the stream head; `interleaved` = rewritten for a deployment that refused it; `absent` = nothing to interleave.
   */
  readonly groupedReplay: 'absent' | 'unproven' | 'interleaved'
  /** The effort the caller asked for and how the one in this body was reached; `null` = the body carries no effort. */
  readonly effort: { readonly requested: string; readonly stage: EffortStage } | null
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

/** Frees the slot `key` is about to take as the newest pair: its own old one, then the oldest past the bound. */
function makeRoom(pairs: Set<string> | Map<string, unknown>, key: string): void {
  pairs.delete(key)
  while (pairs.size >= WIRE_CAPABILITY_MEMORY_BOUNDS.maxPairs) {
    const oldest = pairs.keys().next()
    if (oldest.done) break
    pairs.delete(oldest.value)
  }
}

function noteRefusal(settings: CapabilitySettings, capability: WireCapability): void {
  const pairs = refusingPairs[capability]
  const key = pairKey(settings)
  makeRoom(pairs, key)
  pairs.add(key)
}

/** The wire protocol's effort labels that make a model reason (`none` turns reasoning off). */
type ReasoningEffort = 'minimal' | 'low' | 'medium' | 'high' | 'xhigh' | 'max'

/** Replacements for a refused effort, best first. Each row lists every other label, so any listed one is reachable. */
const EFFORT_FALLBACKS: Readonly<Record<ReasoningEffort, readonly ReasoningEffort[]>> = {
  minimal: ['low', 'medium', 'high', 'xhigh', 'max'],
  low: ['minimal', 'medium', 'high', 'xhigh', 'max'],
  medium: ['high', 'low', 'xhigh', 'minimal', 'max'],
  high: ['medium', 'max', 'low', 'xhigh', 'minimal'],
  xhigh: ['high', 'medium', 'low', 'max', 'minimal'],
  max: ['high', 'medium', 'low', 'xhigh', 'minimal'],
}

/** Replacements for a refused `none` (or a label outside the protocol's scale): the least reasoning on offer. */
const LEAST_EFFORT_FIRST: readonly ReasoningEffort[] = ['minimal', ...EFFORT_FALLBACKS.minimal]

function isReasoningEffort(value: string): value is ReasoningEffort {
  return Object.hasOwn(EFFORT_FALLBACKS, value)
}

/** What one pair's effort refusals said: the efforts it last listed as supported and every one it refused. */
interface EffortContract {
  readonly listed: readonly ReasoningEffort[]
  readonly refused: ReadonlySet<string>
}

/** Pairs that refused an effort value but listed supported ones, for the life of the process (same key and bound). */
const effortContracts = new Map<string, EffortContract>()

/** The best effort `contract` still offers in place of `requested`; `null` = none is left. */
function negotiatedEffort(contract: EffortContract, requested: string): ReasoningEffort | null {
  const order = isReasoningEffort(requested) ? EFFORT_FALLBACKS[requested] : LEAST_EFFORT_FIRST
  return (
    order.find(effort => contract.listed.includes(effort) && !contract.refused.has(effort)) ?? null
  )
}

/** The effort to send for `requested`: itself, unless the pair is known not to take it and offers another. */
function effortToSend(settings: CapabilitySettings, requested: string): string {
  const contract = effortContracts.get(pairKey(settings))
  if (!contract) return requested
  const unsupported =
    contract.refused.has(requested) ||
    (isReasoningEffort(requested) && !contract.listed.includes(requested))
  return unsupported ? (negotiatedEffort(contract, requested) ?? requested) : requested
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

/** The effort a body asks for: Responses `reasoning.effort` or Chat Completions `reasoning_effort`. */
function effortOf(payload: WirePayload): string | null {
  const effort = asRecord(payload.reasoning)?.effort ?? payload.reasoning_effort
  return typeof effort === 'string' ? effort : null
}

/** With `effort` in each effort field the body already carries; every other reasoning option is kept. */
function withEffort(payload: WirePayload, effort: string): WirePayload {
  const reasoning = asRecord(payload.reasoning)
  return {
    ...payload,
    ...(typeof reasoning?.effort === 'string' ? { reasoning: { ...reasoning, effort } } : {}),
    ...(typeof payload.reasoning_effort === 'string' ? { reasoning_effort: effort } : {}),
  }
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
  let effort: OutboundWire['effort'] = null
  if (isOpenAiCompatible(settings.protocol)) {
    if (refuses(settings, 'reasoning')) payload = withoutReasoning(payload)
    const requested = effortOf(payload)
    if (requested !== null) {
      const sent = effortToSend(settings, requested)
      effort = { requested, stage: sent === requested ? 'requested' : 'negotiated' }
      if (sent !== requested) payload = withEffort(payload, sent)
    }
  }
  if (refuses(settings, 'forced_tool_choice')) payload = withoutForcedToolChoice(payload)
  const adjacent = withAdjacentToolOutputs(settings.protocol, payload)
  let groupedReplay: OutboundWire['groupedReplay'] = 'absent'
  if (adjacent !== payload) {
    groupedReplay = refuses(settings, 'grouped_tool_replay') ? 'interleaved' : 'unproven'
    if (groupedReplay === 'interleaved') payload = adjacent
  }
  const body = payload === source.payload ? source.raw : JSON.stringify(payload)
  return { payload, body, groupedReplay, effort }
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

/** The error's `Unsupported value:` token is `effort` itself. */
function rejectsEffortValue(errText: string, effort: string | null): boolean {
  const message = errorEnvelope(errText)?.message || errText
  return effort !== null && quotedTokenAfter(message, 'unsupported value:') === effort
}

/**
 * The efforts a refusal of this body's effort value lists after `Supported values`, `none` left out; `null` when it
 * refuses the parameter itself, or another reasoning option, or lists nothing.
 */
function listedEfforts(errText: string): readonly ReasoningEffort[] | null {
  const envelope = errorEnvelope(errText)
  const param = envelope?.param?.trim()
  if (param?.startsWith('reasoning.') && param !== 'reasoning.effort') return null
  const message = (envelope?.message || errText).toLowerCase()
  if (message.includes('unsupported parameter:')) return null
  const marker = 'supported values'
  const at = message.indexOf(marker)
  if (at < 0) return null
  const list = message.slice(at + marker.length)
  // @syntactic-regex: lexer `isReasoningEffort` — whole-token split; only protocol effort labels are kept
  const words = list.split(/[^a-z0-9_.-]+/)
  const tokens = words.map(word => (word.endsWith('.') ? word.slice(0, -1) : word))
  return [...new Set(tokens.filter(isReasoningEffort))]
}

/** Why a body lost its reasoning. */
export type ReasoningStripReason =
  | 'refused_without_alternatives'
  | 'no_supported_effort_left'
  | 'negotiated_efforts_refused'

/** How a refusal changed the reasoning of the request that is re-sent. */
export type ReasoningAdaptation =
  | { readonly event: 'reasoning_effort_negotiated'; readonly from: string; readonly to: string }
  | {
      readonly event: 'reasoning_stripped'
      readonly from: string | null
      readonly reason: ReasoningStripReason
    }

type ReasoningAdaptationObserver = (adaptation: ReasoningAdaptation) => void

/** One structured line (and one observer call) per adapted refusal, so a run that lost its reasoning says so. */
function reportReasoning(
  settings: CapabilitySettings,
  adaptation: ReasoningAdaptation,
  onAdaptation: ReasoningAdaptationObserver | undefined,
): void {
  const { model, protocol } = settings
  console.warn(JSON.stringify({ ...adaptation, model, protocol }))
  onAdaptation?.(adaptation)
}

/** `wire` with the next effort the pair supports, which it remembers; otherwise why its reasoning has to go. */
function renegotiateEffort(
  settings: CapabilitySettings,
  wire: OutboundWire,
  errText: string,
  onAdaptation: ReasoningAdaptationObserver | undefined,
): OutboundWire | ReasoningStripReason {
  const from = effortOf(wire.payload)
  const key = pairKey(settings)
  const known = effortContracts.get(key)
  // A pair that listed its efforts before may refuse the next one tersely, naming only the value.
  const listed =
    listedEfforts(errText) ?? (rejectsEffortValue(errText, from) ? known?.listed : null)
  if (wire.effort === null || from === null || !listed) return 'refused_without_alternatives'
  const contract = { listed, refused: new Set([...(known?.refused ?? []), from]) }
  makeRoom(effortContracts, key)
  effortContracts.set(key, contract)
  if (wire.effort.stage === 'fallback') return 'negotiated_efforts_refused'
  const { requested } = wire.effort
  const to = negotiatedEffort(contract, requested)
  if (to === null) return 'no_supported_effort_left'
  reportReasoning(settings, { event: 'reasoning_effort_negotiated', from, to }, onAdaptation)
  const stage = wire.effort.stage === 'requested' ? 'negotiated' : 'fallback'
  return { ...rewired(wire, withEffort(wire.payload, to)), effort: { requested, stage } }
}

function rewired(wire: OutboundWire, payload: WirePayload): OutboundWire {
  return { ...wire, payload, body: JSON.stringify(payload) }
}

/**
 * The immediate re-send after an HTTP rejection of a knob this body carries: the pair is remembered as refusing it and
 * the body returned without it, or with a supported effort when only the effort's value was refused. `null` = any other
 * failure, or the body carries no such knob.
 */
export function withoutRejectedKnob(
  settings: CapabilitySettings,
  wire: OutboundWire,
  status: number,
  errText: string,
  onAdaptation?: ReasoningAdaptationObserver,
): OutboundWire | null {
  if (
    status === 400 &&
    isOpenAiCompatible(settings.protocol) &&
    rejectsSentReasoning(errText, wire.payload)
  ) {
    const payload = withoutReasoning(wire.payload)
    if (payload !== wire.payload) {
      const next = renegotiateEffort(settings, wire, errText, onAdaptation)
      if (typeof next !== 'string') return next
      noteRefusal(settings, 'reasoning')
      const from = effortOf(wire.payload)
      reportReasoning(settings, { event: 'reasoning_stripped', from, reason: next }, onAdaptation)
      return { ...rewired(wire, payload), effort: null }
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
