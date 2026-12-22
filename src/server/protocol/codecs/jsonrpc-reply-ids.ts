/**
 * THE JSON-RPC reply-id reconciliation, shared by the HTTP and WebSocket reply codecs (`jsonrpc-ws.ts`): a reply answers
 * a call / batch only when its item ids equal the request's non-notification ids as a multiset. A short batch reply or
 * a foreign-id single reply fails closed (`error`) on both transports. Pure, synchronous, zero I/O.
 */
import type { CodecResponseDecode } from '../operation-types.ts'
import { isRecord } from './rest.ts'

const hasOwn = Object.prototype.hasOwnProperty

/** Stable JSON-RPC id key for batch correlation (`''` = notification, i.e. no `id` member). */
export function rpcIdKey(v: unknown): string {
  return isRecord(v) && 'id' in v ? JSON.stringify(v.id ?? null) : ''
}

/**
 * JSON-RPC 2.0 framing of a record frame: a `reply` (no `method`), a `push` (a server-sent request / notification
 * carrying a `method`: control traffic in the reply direction, never a reply), or `none` without the framing.
 */
export function rpcFraming(frame: Record<string, unknown>): 'reply' | 'push' | 'none' {
  if (frame.jsonrpc !== '2.0') return 'none'
  return 'method' in frame ? 'push' : 'reply'
}

/**
 * The reply items one JSON-RPC exchange reconciles. `idShaped`: the reply is batch-shaped or carries a non-null `id`
 * member, so a refusal reading is still held to the request ids (a bare id-less refusal envelope keeps its decode).
 * SL-1BA9-A: a single `"id": null` reply is JSON-RPC 2.0's unattributed error form (the server could not read or would
 * not attribute the call id), so it reconciles like an id-less envelope: a refusal keeps its decode, an `ok` still
 * fails closed (its `null` key never equals a call id).
 */
interface RpcReplyItems {
  readonly items: readonly unknown[]
  readonly idShaped: boolean
}

/** A record carries an attributed reply id: an `id` member that is not JSON-RPC's unattributed `null`. */
function hasAttributedId(frame: Record<string, unknown>): boolean {
  return hasOwn.call(frame, 'id') && frame.id !== null
}

/** An HTTP JSON-RPC body is exactly one reply: a batch array (its members) or one item. */
export function httpRpcReplyItems(json: unknown): RpcReplyItems {
  return Array.isArray(json)
    ? { items: json, idShaped: true }
    : { items: [json], idShaped: isRecord(json) && hasAttributedId(json) }
}

/**
 * A WebSocket reply direction's JSON-RPC items, frame by frame: an array frame is a batch reply (every member), a record
 * frame is a reply when it carries an `id` member or JSON-RPC reply framing. Id-less chatter (`{type:"ka"}`) and
 * server pushes answer no call; an empty direction answers nothing (an id-carrying call then fails closed).
 */
export function wsRpcReplyItems(frames: readonly unknown[]): RpcReplyItems {
  const items: unknown[] = []
  let idShaped = false
  for (const frame of frames) {
    if (Array.isArray(frame)) {
      items.push(...frame)
      idShaped = true
    } else if (isRecord(frame) && rpcFraming(frame) !== 'push') {
      if (hasOwn.call(frame, 'id') || rpcFraming(frame) === 'reply') items.push(frame)
      idShaped ||= hasAttributedId(frame)
    }
  }
  return { items, idShaped }
}

/**
 * SL4-05 / c60-ba7be991d9: reply ids != the request's non-notification ids (as a multiset) fail closed (`error`). An
 * id-less, non-batch-shaped refusal keeps its decode; an id-less `ok` fails closed. R3-05: the failure keeps
 * `hasSubstantiveData` so an id-mismatched anon reply still feeds the public-route veto.
 */
export function reconcileRpcReplyIds(
  rpcIds: readonly string[] | undefined,
  reply: RpcReplyItems,
  body: CodecResponseDecode,
): CodecResponseDecode {
  if (rpcIds === undefined || rpcIds.length === 0) return body
  if (!reply.idShaped && body.outcome !== 'ok') return body
  const want = rpcIds.filter(id => id !== '').sort()
  const got = reply.items.map(rpcIdKey).sort()
  return want.length === got.length && want.every((id, i) => id === got[i])
    ? body
    : { outcome: 'error', hasSubstantiveData: body.hasSubstantiveData }
}
