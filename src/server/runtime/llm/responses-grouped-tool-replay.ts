/**
 * Per-`(endpoint, model)` grouped-tool-replay capability for the `responses` protocol, used by the production provider
 * transport (`makeFetch` in `provider.ts`) exactly like the reasoning-parameter ladder (`reasoning-capability.ts`).
 *
 * A replayed parallel tool turn reaches the wire grouped — every `function_call` of the assistant turn, then every
 * `function_call_output` — because the transcript stores one assistant message followed by its tool results. Some
 * OpenAI-compatible `responses` gateways translate input items into chat-style turns and reject that grouped block:
 * HTTP 200 `text/event-stream`, lifecycle frames (`response.created` / `response.in_progress`), then a single in-stream
 * `error` / `response.failed` frame typed `invalid_request_error` before any output. The same turn interleaved (call,
 * its output, next call, ...) — what a sequential tool loop sends — is accepted. The transport:
 *   1. peeks only the lifecycle head of a 2xx stream whose body carries a grouped block (`peekGroupedToolReplay`);
 *   2. on that structured rejection, caches the pair and retries ONCE with the interleaved body (self-bounding: the
 *      interleaved body carries no grouped block, so a second rejection streams through as a typed failure);
 *   3. interleaves every later request to the pair before egress (`withGroupedToolReplayCapability`).
 * Backends that accept the grouped shape never see a rewritten wire; nothing is decided from message prose.
 *
 * The interleave is lossless: only a contiguous run of >= 2 `function_call` items immediately followed by a contiguous
 * run of `function_call_output` items is reordered; only outputs whose `call_id` matches a call of that run move, and
 * unmatched outputs keep their relative order after the block. No item is added, dropped, or edited and nothing
 * crosses a message / reasoning item, so the rewrite is deterministic and prefix-stable turn over turn.
 */
import type { ProviderProtocol, ProviderSettings } from '../../../domain.ts'
import { MAX_REASONING_CAPABILITY_ENTRIES } from './reasoning-capability.ts'

type CapabilitySettings = Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol'>
type WireRecord = Record<string, unknown>

/** Pairs shown to reject grouped replays; shares the reasoning-capability cache bound (oldest evicted on overflow). */
const groupedReplayRejectingPairs = new Set<string>()

/** Stream lifecycle frames a `responses` backend may send before its first output or error. */
function isLifecycleFrameType(type: string): boolean {
  switch (type) {
    case 'response.created':
    case 'response.in_progress':
    case 'response.queued':
      return true
    default:
      return false
  }
}
/** OpenAI-compatible wire `type` / `code` of a request-shape rejection (structured enum, never prose). */
const REQUEST_REJECTION_WIRE_CODE = 'invalid_request_error'

function capabilityKey(settings: CapabilitySettings): string {
  return `${settings.endpoint.trim().replace(/\/+$/, '').toLowerCase()}\u0000${settings.model.trim()}`
}

function rejectsGroupedReplay(settings: CapabilitySettings): boolean {
  return (
    settings.protocol === 'responses' && groupedReplayRejectingPairs.has(capabilityKey(settings))
  )
}

function noteGroupedReplayRejected(settings: CapabilitySettings): void {
  const key = capabilityKey(settings)
  groupedReplayRejectingPairs.delete(key)
  while (groupedReplayRejectingPairs.size >= MAX_REASONING_CAPABILITY_ENTRIES) {
    const oldest = groupedReplayRejectingPairs.values().next()
    if (oldest.done) break
    groupedReplayRejectingPairs.delete(oldest.value)
  }
  groupedReplayRejectingPairs.add(key)
}

function asRecord(value: unknown): WireRecord | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as WireRecord)
    : undefined
}

function runEnd(input: readonly unknown[], from: number, type: string): number {
  let end = from
  while (end < input.length && asRecord(input[end])?.type === type) end += 1
  return end
}

/**
 * Return `payload` with every grouped `function_call` block of a `responses` `input` interleaved with its outputs, or
 * the SAME object when nothing moves (identity signals "unchanged" so callers can skip re-serialization).
 */
export function withAdjacentToolOutputs<T extends WireRecord>(
  protocol: ProviderProtocol,
  payload: T,
): T {
  if (protocol !== 'responses' || !Array.isArray(payload.input)) return payload
  const input: readonly unknown[] = payload.input
  const ordered: unknown[] = []
  for (let i = 0; i < input.length;) {
    const callEnd = runEnd(input, i, 'function_call')
    const outputEnd = runEnd(input, callEnd, 'function_call_output')
    if (callEnd - i < 2 || outputEnd === callEnd) {
      const next = Math.max(callEnd, i + 1)
      ordered.push(...input.slice(i, next))
      i = next
      continue
    }
    const outputs = input.slice(callEnd, outputEnd) as WireRecord[]
    for (const call of input.slice(i, callEnd) as WireRecord[]) {
      ordered.push(call)
      const at =
        typeof call.call_id === 'string' ? outputs.findIndex(o => o.call_id === call.call_id) : -1
      if (at >= 0) ordered.push(...outputs.splice(at, 1))
    }
    ordered.push(...outputs)
    i = outputEnd
  }
  return ordered.every((item, at) => item === input[at]) ? payload : { ...payload, input: ordered }
}

/** Interleaved JSON body, or `null` when `rawBody` carries no grouped block. */
function interleavedBody(protocol: ProviderProtocol, rawBody: string): string | null {
  const payload = asRecord(JSON.parse(rawBody)) // `makeFetch` already parsed this exact body as a JSON object
  if (!payload) return null
  const next = withAdjacentToolOutputs(protocol, payload)
  return next === payload ? null : JSON.stringify(next)
}

/** Pre-egress: interleave grouped blocks for a pair already shown to reject them. */
export function withGroupedToolReplayCapability(
  settings: CapabilitySettings,
  rawBody: string,
): string {
  if (!rejectsGroupedReplay(settings)) return rawBody
  return interleavedBody(settings.protocol, rawBody) ?? rawBody
}

/** True when a `responses` body carries a grouped block the pair has not (yet) been shown to reject. */
export function hasUnprovenGroupedToolReplay(
  settings: CapabilitySettings,
  payload: WireRecord,
): boolean {
  return (
    !rejectsGroupedReplay(settings) &&
    withAdjacentToolOutputs(settings.protocol, payload) !== payload
  )
}

/** `rejected` / `pass` once a complete head event decides; `undefined` while only lifecycle frames arrived. */
function headVerdict(text: string): 'rejected' | 'pass' | undefined {
  for (const event of text.split(/\r?\n\r?\n/).slice(0, -1)) {
    const data = event
      .split(/\r?\n/)
      .filter(line => line.startsWith('data:'))
      .map(line => line.slice(5).trimStart())
      .join('\n')
    if (!data) continue // comment / keepalive / bare `event:` line
    if (data === '[DONE]') return 'pass'
    let frame: WireRecord | undefined
    try {
      frame = asRecord(JSON.parse(data))
    } catch {
      return 'pass' // a malformed frame is the downstream stream parser's typed failure, not a rejection
    }
    const type = frame?.type
    if (typeof type === 'string' && isLifecycleFrameType(type)) continue
    if (type !== 'error' && type !== 'response.failed') return 'pass'
    const error = asRecord(frame?.error) ?? asRecord(asRecord(frame?.response)?.error)
    const rejected =
      error?.type === REQUEST_REJECTION_WIRE_CODE || error?.code === REQUEST_REJECTION_WIRE_CODE
    return rejected ? 'rejected' : 'pass'
  }
  return undefined
}

function replayStream(
  head: readonly Uint8Array[],
  reader: ReadableStreamDefaultReader<Uint8Array>,
): ReadableStream<Uint8Array> {
  let next = 0
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const buffered = head[next]
      if (buffered) {
        next += 1
        controller.enqueue(buffered)
        return
      }
      const { done, value } = await reader.read()
      if (done) controller.close()
      else controller.enqueue(value)
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
}

/**
 * Outcome of `peekGroupedToolReplay`. `interleaved: true` = the grouped block was rejected in-stream and the request
 * was rewritten: the caller must re-send `retryBody` (the rejected stream is already cancelled, so no `response` is
 * carried). `interleaved: false` = the request was NOT modified: stream `response` (peeked bytes replayed unchanged).
 * `retryBody` stays the null-discriminant callers branch on, so both arms are statically exclusive.
 */
type GroupedToolReplayPeek =
  | { readonly interleaved: true; readonly retryBody: string }
  | { readonly interleaved: false; readonly retryBody: null; readonly response: Response }

/**
 * Peek the lifecycle head of a 2xx `text/event-stream` answer to a grouped-replay body. On a structured in-stream
 * request rejection before any output, note the pair and return the interleaved `retryBody` (the rejected stream is
 * cancelled); otherwise return a `response` that replays the peeked bytes unchanged (see `GroupedToolReplayPeek`). The
 * head is bounded by the stream response limit the caller already enforces (`maxHeadBytes`), past which it streams
 * through. Pre-egress interleaving (`withGroupedToolReplayCapability`) signals a rewrite by returning a new string.
 */
export async function peekGroupedToolReplay(
  settings: CapabilitySettings,
  rawBody: string,
  response: Response,
  maxHeadBytes: number,
): Promise<GroupedToolReplayPeek> {
  const contentType = response.headers.get('content-type') ?? ''
  if (!response.body || !contentType.toLowerCase().includes('text/event-stream'))
    return { interleaved: false, retryBody: null, response }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const head: Uint8Array[] = []
  let text = ''
  let bytes = 0
  let verdict: 'rejected' | 'pass' | undefined
  while (verdict === undefined) {
    const { done, value } = await reader.read()
    if (done) break
    head.push(value)
    bytes += value.byteLength
    text += decoder.decode(value, { stream: true })
    verdict = headVerdict(text) ?? (bytes >= maxHeadBytes ? 'pass' : undefined)
  }
  const retryBody = verdict === 'rejected' ? interleavedBody(settings.protocol, rawBody) : null
  if (retryBody !== null) {
    noteGroupedReplayRejected(settings)
    await reader.cancel()
    return { interleaved: true, retryBody }
  }
  const { status, statusText, headers } = response
  return {
    interleaved: false,
    retryBody: null,
    response: new Response(replayStream(head, reader), { status, statusText, headers }),
  }
}
