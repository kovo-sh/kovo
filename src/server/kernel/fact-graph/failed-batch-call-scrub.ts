/**
 * recall-992d87b2df (VETO links only): the request of a tRPC / JSON-RPC batch with every FAILED call's own input
 * removed. Pure: zero I/O, zero clock, zero randomness, zero module state.
 *
 * An anonymous batch `[record.get(42) -> error, notice.list -> served]` mints one exchange-wide public veto (a member
 * served data), and its links read every call's input, so the failed call's `42` vetoed a member's read of record 42.
 * A failed call served nothing: its own input is no public sighting. Everything else stays a link source: the reply
 * (every served result and every error record), the path, the other query members, the headers. The scrub is exact or
 * absent (`null`: the caller keeps the exchange-wide reading):
 *   a. the sealed reply is one lossless JSON array (every sealed reading equal) pairing every call with exactly one
 *      reply item: tRPC by position (`{ result }` served / `{ error }` failed, the codec's batch envelope), JSON-RPC by
 *      unique `id` ({@link correlateJsonRpcBatch});
 *   b. the input text (the tRPC GET `input` query member, else the raw wire request body) is a canonical JSON fixpoint
 *      (one unique reading, no exact-numeral spelling, re-serializing byte-identically), so dropping members loses no
 *      spelling of a surviving member;
 *   c. tRPC input keys are canonical batch indices below the procedure count (the codec's batch input grammar).
 */
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { correlateJsonRpcBatch } from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import type { FactExchange } from './types.ts'

/** The scrubbed request: a tRPC GET rewrites its `input` query member, every other batch its raw wire body. */
export type FailedCallScrub =
  | { readonly kind: 'query'; readonly pathAndQuery: string }
  | { readonly kind: 'body'; readonly requestBody: string }

const INDEX_KEY = /^(?:0|[1-9]\d*)$/
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The one value of a canonical JSON text (re-serializes byte-identically), else `undefined`. */
function canonicalJson(text: string): { readonly value: unknown } | undefined {
  const wire = parseWireJsonText(text)
  return wire.kind === 'unique' &&
    wire.exactNumerals.size === 0 &&
    JSON.stringify(wire.value) === text
    ? { value: wire.value }
    : undefined
}

/** The exchange's raw wire request / response texts and its one lossless reply reading (every sealed reading equal). */
function wireOf(f: FactExchange) {
  const view = sealFactCustodyView([f])
  if (view === null) return null
  const req = view.requestPayload(f),
    res = view.responsePayload(f),
    sealed = sealedResponseJsonReadings(f)
  if (res.kind !== 'wire' || sealed.kind !== 'read') return null
  const reply = parseWireJsonText(res.text)
  if (reply.kind !== 'unique') return null
  const want = JSON.stringify(reply.value)
  if (!sealed.readings.every(r => JSON.stringify(r) === want)) return null
  return { request: req.kind === 'wire' ? req.text : null, response: res.text, reply: reply.value }
}

/** tRPC: failed positions of an exactly positional batch reply (`null`: any other item shape or count). */
function trpcFailed(reply: unknown, procedures: number): Set<number> | null {
  if (!Array.isArray(reply) || reply.length !== procedures) return null
  const failed = new Set<number>()
  for (const [i, item] of reply.entries()) {
    if (!isRecord(item) || Object.keys(item).length !== 1) return null
    if (isRecord(item.error)) failed.add(i)
    else if (!isRecord(item.result)) return null
  }
  return failed
}

/** The canonical tRPC batch input with its failed members removed (`null`: not the codec's batch input grammar). */
function scrubTrpcInput(text: string, failed: ReadonlySet<number>, n: number): string | null {
  const input = canonicalJson(text)?.value
  if (!isRecord(input)) return null
  const keys = Object.keys(input)
  if (!keys.every(k => INDEX_KEY.test(k) && Number(k) < n)) return null
  return JSON.stringify(
    Object.fromEntries(keys.filter(k => !failed.has(Number(k))).map(k => [k, input[k]])),
  )
}

/**
 * tRPC GET: rewrite the one `input` query member, only when its raw segment is exactly the canonical
 * `input=${encodeURIComponent(value)}` spelling (`null` when absent, repeated, malformed or spelled any other way), so
 * the rewrite keeps every other byte of the path, query and fragment.
 */
function scrubTrpcQuery(
  f: FactExchange,
  failed: ReadonlySet<number>,
  n: number,
): FailedCallScrub | null {
  const hash = f.pathAndQuery.indexOf('#'),
    pq = hash < 0 ? f.pathAndQuery : f.pathAndQuery.slice(0, hash),
    fragment = hash < 0 ? '' : f.pathAndQuery.slice(hash),
    at = pq.indexOf('?')
  if (at < 0) return null
  const plane = parseDecodedQueryPlane(pq.slice(at + 1))
  if (plane.kind !== 'unique') return null
  const value = plane.entries.find(([k]) => k === 'input')?.[1]
  if (value === undefined) return null
  const parts = pq.slice(at + 1).split('&'),
    hits = parts.flatMap((p, i) => (p === `input=${encodeURIComponent(value)}` ? [i] : []))
  const scrubbed = hits.length === 1 ? scrubTrpcInput(value, failed, n) : null
  if (scrubbed === null) return null
  parts[hits[0]!] = `input=${encodeURIComponent(scrubbed)}`
  return { kind: 'query', pathAndQuery: `${pq.slice(0, at + 1)}${parts.join('&')}${fragment}` }
}

/**
 * The batch request of `f` with every failed call's input removed (above), or `null` (no failed call, not a batch, or
 * any inexact reading). `subOperations` is the decoded request's batch member list.
 */
export function scrubFailedBatchCalls(
  f: FactExchange,
  subOperations: readonly string[] | undefined,
): FailedCallScrub | null {
  if (!f.isBatch || (f.transport !== 'trpc' && f.transport !== 'jsonrpc')) return null
  const wire = wireOf(f)
  if (wire === null) return null
  if (f.transport === 'jsonrpc') {
    const batch = wire.request === null ? null : correlateJsonRpcBatch(wire.request, wire.response)
    const calls = wire.request === null ? undefined : canonicalJson(wire.request)?.value
    if (batch === null || !Array.isArray(calls) || calls.length !== batch.calls.length) return null
    if (!batch.calls.some(c => c.reply.kind === 'errored')) return null
    const kept = calls.filter((_, i) => batch.calls[i]!.reply.kind === 'served')
    return { kind: 'body', requestBody: JSON.stringify(kept) }
  }
  const n = subOperations?.length ?? 0,
    failed = trpcFailed(wire.reply, n)
  if (failed === null || failed.size === 0) return null
  if (f.method === 'GET') return scrubTrpcQuery(f, failed, n)
  const body = wire.request === null ? null : scrubTrpcInput(wire.request, failed, n)
  return body === null ? null : { kind: 'body', requestBody: body }
}
