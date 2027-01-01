/**
 * Replay of v9 context history onto ONE provider wire, with a failover-only tool-call ID sanitizer (Council #52 E3).
 *
 * The driver records the wire each served tool call came from (`TurnWireOrigin`: pi-ai's `{ api, provider, model }`
 * plus the endpoint `baseUrl`, since every pool profile shares one pi-ai `provider` id). Replaying history:
 *   - a turn served on the SAME wire (same api + provider + endpoint) replays its call ids VERBATIM and keeps its own
 *     origin label, so a same-provider prompt prefix stays byte-identical turn over turn (KV-cache safe, Law 1);
 *   - a turn served on ANOTHER wire (cross-provider failover) replays each call id as a portable
 *     `[A-Za-z0-9_]{1,40}` id (the foreign `|fc_*` item suffix is stripped, longer / non-portable ids become a
 *     deterministic digest), applied identically to the call and its tool result, and counted under
 *     `TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER`. The rewrite is a pure function of the raw id, so it is prefix-stable.
 * Origins are scoped per conversation (session key; a forked one also reads its parent's) and immutable once recorded (first write wins): providers may
 * reuse call ids across conversations or hops, and a replayed turn's wire rendering must never change once sent.
 * A call id the driver never served (no recorded origin) replays exactly as before: aligned to the target wire.
 */
import { createHash } from 'node:crypto'
import type { Message } from '@earendil-works/pi-ai'
import { liveHostRuntime } from '../core/fx/host-runtime.ts'
import { replayToolArguments } from './assistant-parts-codec.ts'
import { decodeAssistantTurn } from './live-turn-kv-prefix.ts'
import type { AssistantReasoning, ContextMessage, TurnWireOrigin } from './engine-contracts.ts'

/** Turn counter key: replayed tool-call ids rewritten because their turn was served on another provider wire. */
export const TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER = 'llm.tool_call_id.failover_sanitized'

export type { TurnWireOrigin } from './engine-contracts.ts'

/** The pi-ai model fields a replay aligns to (the active candidate's model). */
export interface ReplayTargetModel {
  readonly api: string
  readonly provider: string
  readonly id: string
  readonly baseUrl: string
}

export const turnWireOrigin = (model: ReplayTargetModel): TurnWireOrigin => ({
  api: model.api,
  provider: model.provider,
  model: model.id,
  baseUrl: model.baseUrl,
})

/** Per-run ledger of the wire that served each conversation's tool calls (one entry per served call id). */
export interface ServedCallOrigins {
  /** Record the wire that served `actions` in `sessionKey`; an already-recorded call id keeps its first origin. */
  record(
    sessionKey: string,
    actions: ReadonlyArray<{ readonly callId?: unknown }>,
    origin: TurnWireOrigin,
  ): void
  /** The conversation's origin lookup `toV9PiMessages` replays with; a call it never served is looked up in its parent's. */
  of(
    sessionKey: string,
    parentSessionKey: string | null,
  ): (callId: string) => TurnWireOrigin | undefined
}

export function createServedCallOrigins(): ServedCallOrigins {
  const byCall = new Map<string, TurnWireOrigin>()
  const key = (sessionKey: string, callId: string): string => `${sessionKey}\u0000${callId}`
  return {
    record: (sessionKey, actions, origin) => {
      for (const { callId } of actions) {
        if (typeof callId !== 'string' || !callId || byCall.has(key(sessionKey, callId))) continue
        byCall.set(key(sessionKey, callId), origin)
      }
    },
    of: (sessionKey, parentSessionKey) => callId =>
      byCall.get(key(sessionKey, callId)) ??
      (parentSessionKey === null ? undefined : byCall.get(key(parentSessionKey, callId))),
  }
}

const crossesWire = (origin: TurnWireOrigin, target: TurnWireOrigin): boolean =>
  origin.api !== target.api ||
  origin.provider !== target.provider ||
  origin.baseUrl !== target.baseUrl

// kovo-cap: physical:PORTABLE_TOOL_CALL_ID — widest call id every supported provider wire accepts verbatim.
const PORTABLE_CALL_ID_MAX_CHARS = 40
const PORTABLE_CALL_ID_RE = /^[A-Za-z0-9_]+$/
const DIGEST_CALL_ID_PREFIX = 'call_'

/** Portable form of a foreign call id: its call part when already portable, else a deterministic digest id. */
export function portableCallId(rawId: string): string {
  const callPart = rawId.split('|', 1)[0] ?? ''
  if (callPart.length <= PORTABLE_CALL_ID_MAX_CHARS && PORTABLE_CALL_ID_RE.test(callPart))
    return callPart
  const digest = createHash('sha256').update(rawId).digest('hex')
  return `${DIGEST_CALL_ID_PREFIX}${digest.slice(0, PORTABLE_CALL_ID_MAX_CHARS - DIGEST_CALL_ID_PREFIX.length)}`
}

/** Same-wire id alignment: only the `openai-responses` wire carries the `|item_id` suffix. */
function normalizeCallIdForApi(rawId: string, api: string): string {
  if (api === 'openai-responses') return rawId
  const sep = rawId.indexOf('|')
  return sep > 0 ? rawId.slice(0, sep) : rawId
}

type ReplayedThinking = {
  type: 'thinking'
  thinking: string
  thinkingSignature?: string
  redacted?: boolean
}

/**
 * A turn's verbatim reasoning blocks as pi-ai `thinking` parts (the wire codec re-emits them natively: Anthropic
 * `thinking` + `signature`, a `responses` reasoning item, OpenRouter `reasoning_details`). Replayed only onto the wire
 * that produced them, where signatures validate; another wire cannot verify them, so they are omitted there (a pure
 * function of `(wire, target)`, so the rendering stays prefix-stable while the target wire holds).
 */
function replayedReasoning(
  reasoning: AssistantReasoning | undefined,
  target: TurnWireOrigin,
): ReplayedThinking[] {
  if (!reasoning || crossesWire(reasoning.wire, target)) return []
  return reasoning.blocks.map(b => ({
    type: 'thinking',
    thinking: b.thinking,
    ...(b.signature !== null ? { thinkingSignature: b.signature } : {}),
    ...(b.redacted ? { redacted: true } : {}),
  }))
}

const ZERO_USAGE = {
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 0,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
}

/**
 * Convert v9 context messages into pi-ai messages for the active candidate's wire. An assistant turn replays whole:
 * Flash's prose AND every parallel tool call stay in ONE assistant message (grouped `{ text, toolCalls }` history,
 * `encodeAssistantTurn`), labelled with the wire that served it; legacy one-call `{ tool, arguments }` messages and
 * plain prose still decode. Every assistant turn is replayed, even one whose content is empty on the target wire (a
 * thinking-only turn whose reasoning cannot cross wires): the wire codec, not the history, owns skipping empty turns.
 * `assistantTextPreserved` counts assistant messages whose prose was replayed; `failoverSanitized` counts call ids
 * rewritten because their turn was served on another wire; `partsPreserved` counts assistant turns replayed with every
 * recorded part intact; `argsWireCoerced` counts malformed-argument calls sent as `{}`. A tool result whose call id
 * no replayed assistant turn issued is a corrupt history and throws (never a guessed tool name).
 */
export function toV9PiMessages(
  messages: readonly ContextMessage[],
  model: ReplayTargetModel,
  originOf: (callId: string) => TurnWireOrigin | undefined,
  now: () => number = liveHostRuntime.wallNow,
): {
  systemPrompt: string
  piMessages: Message[]
  assistantTextPreserved: number
  failoverSanitized: number
  partsPreserved: number
  argsWireCoerced: number
} {
  const target = turnWireOrigin(model)
  const systemPrompt = messages.find(m => m.role === 'system')?.content ?? ''
  const piMessages: Message[] = []
  const callNames = new Map<string, string>()
  /** Raw call id -> the portable id its foreign turn replayed under (its tool result follows the same mapping). */
  const portableIds = new Map<string, string>()
  const stampMs = now()
  let assistantTextPreserved = 0
  let failoverSanitized = 0
  let partsPreserved = 0
  let argsWireCoerced = 0
  type ApiT = Extract<Message, { role: 'assistant' }>['api']
  type AssistantPart = Extract<Message, { role: 'assistant' }>['content'][number]
  for (const msg of messages) {
    if (msg.role === 'system') continue
    if (msg.role === 'user') {
      piMessages.push({ role: 'user', content: msg.content, timestamp: stampMs })
      continue
    }
    const turn = decodeAssistantTurn(msg)
    if (turn) {
      const origin =
        turn.calls.map(c => originOf(c.id)).find(o => o !== undefined) ??
        turn.reasoning?.wire ??
        target
      const foreign = crossesWire(origin, target)
      const thinking = replayedReasoning(turn.reasoning, target)
      let lossless = thinking.length === (turn.reasoning?.blocks.length ?? 0)
      const content: AssistantPart[] = [
        ...thinking,
        ...(turn.text ? [{ type: 'text' as const, text: turn.text }] : []),
      ]
      turn.calls.forEach((call, i) => {
        const rawId = call.id || `call_${piMessages.length + 1}${i > 0 ? `_${i}` : ''}` // unnamed legacy call
        const callId = foreign ? portableCallId(rawId) : normalizeCallIdForApi(rawId, model.api)
        if (foreign) portableIds.set(rawId, callId)
        if (foreign && callId !== rawId) failoverSanitized += 1
        callNames.set(callId, call.tool)
        const wireArgs = replayToolArguments(call.args)
        if (wireArgs.coerced) {
          argsWireCoerced += 1
          lossless = false
        }
        content.push({
          type: 'toolCall',
          id: callId,
          name: call.tool,
          arguments: wireArgs.arguments,
        })
      })
      if (lossless) partsPreserved += 1
      if (turn.text && turn.calls.length > 0) assistantTextPreserved += 1
      const stopReason = turn.calls.length > 0 ? 'toolUse' : 'stop'
      const { api, provider, model: originModel } = origin
      piMessages.push({
        role: 'assistant',
        content,
        api: api as ApiT,
        provider,
        model: originModel,
        usage: ZERO_USAGE,
        stopReason,
        timestamp: stampMs,
      })
      continue
    }
    const rawId = msg.name ?? `call_${piMessages.length}`
    const callId = portableIds.get(rawId) ?? normalizeCallIdForApi(rawId, model.api)
    const toolName = callNames.get(callId)
    if (toolName === undefined)
      throw new Error(
        `v9 replay: tool result ${JSON.stringify(rawId)} has no preceding assistant tool call`,
      )
    piMessages.push({
      role: 'toolResult',
      toolCallId: callId,
      toolName,
      content: [{ type: 'text', text: msg.content }],
      isError: false,
      timestamp: stampMs,
    })
  }
  return {
    systemPrompt,
    piMessages,
    assistantTextPreserved,
    failoverSanitized,
    partsPreserved,
    argsWireCoerced,
  }
}
