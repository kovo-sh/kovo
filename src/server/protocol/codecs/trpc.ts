/**
 * V10-P1 tRPC codec: `/<prefix>/trpc/<proc[,proc]>` (+ `?batch=1`), SuperJSON `{ json, meta }` unwrap, batch
 * sub-operations, and error envelopes (`data.code` / numeric codes / `httpStatus`) -> semantic outcomes, so a
 * `200`/`207` batch carrying `UNAUTHORIZED` is never a success. Pure, sync, zero I/O, static regex literals only.
 */
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import { canonicalJsonValue } from '../../core/json/wire-json.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  FailedCallInputScrub,
  ProtocolRequestView,
  OutcomeFacts,
  ProtocolResponseView,
  TargetOutcome,
} from '../operation-types.ts'
import {
  authRedirectDecode,
  classifyErrorObject,
  codeFacts,
  type EnvelopeOutcomeBasis,
  foldItems,
  hitFacts,
  hostCeilingDecode,
  isNonEmpty,
  isRecord,
  type ItemRead,
  statusFacts,
  statusFailureDecode,
  statusFailureFacts,
} from '../wire-error.ts'
import { bodyJsonOf, jsonValueOf, PROTOCOL_DECODE_BUDGETS, queryValueOf } from '../wire-payload.ts'
import { isSubstantive, slotsFromRecord, valueTypeOf } from './rest.ts'

const PROC_RE = /^[A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*$/
const { maxBatchItems } = PROTOCOL_DECODE_BUDGETS
/** tRPC's JSON-RPC-style numeric error codes -> outcome + tRPC code name (the denial reason: `-32001` is
 *  `UNAUTHORIZED`, so it folds unauthenticated / 401, never an authenticated 403 refusal). */
const NUMERIC_CODES: ReadonlyMap<number, readonly [TargetOutcome, string]> = new Map([
  [-32001, ['denied', 'UNAUTHORIZED']],
  [-32003, ['denied', 'FORBIDDEN']],
  [-32004, ['not_found', 'NOT_FOUND']],
  [-32600, ['invalid', 'BAD_REQUEST']],
  [-32700, ['invalid', 'PARSE_ERROR']],
  [-32022, ['invalid', 'UNPROCESSABLE_CONTENT']],
  [-32012, ['invalid', 'PRECONDITION_FAILED']],
])

/**
 * THE SuperJSON unwrap: a value is a frame only when it has an own `json` and at most an own `meta` (`{ json: null, meta }`
 * is `null`). A record that merely has a `json` field (`{ json, title }`) is the data and passes through.
 */
export function unwrapSuperJson(value: unknown): unknown {
  if (
    isRecord(value) &&
    Object.hasOwn(value, 'json') &&
    Object.keys(value).every(k => k === 'json' || k === 'meta')
  )
    return value.json
  return value
}

/** THE shared tRPC route rule: `trpc` is the penultimate segment; the full (untruncated) procedure list, else `null`. */
export function trpcProceduresOf(path: string): string[] | null {
  const segs = (path.split('?')[0] ?? '').split('/').filter(Boolean)
  if (segs.length < 2 || segs.map(s => s.toLowerCase()).lastIndexOf('trpc') !== segs.length - 2)
    return null
  const procs = segs[segs.length - 1]!.split(',')
    .map(p => p.trim())
    .filter(Boolean)
  return procs.length > 0 && procs.every(p => PROC_RE.test(p)) ? procs : null
}

/** The request asks for tRPC batching (`batch=1|true`). */
const asksBatch = (req: ProtocolRequestView): boolean => {
  const batch = queryValueOf(req.query, 'batch')
  return batch === '1' || batch === 'true'
}

/** Custom-mount tRPC by wire shape (only `batch` / `input` query keys): `batch=1|true` with an index-keyed input / body,
 *  or a GET `input` that is a SuperJSON `{ json, meta? }` document; the last segment is the procedure list. */
function wireShapeProcedures(req: ProtocolRequestView): string[] | null {
  const procs = (req.pathTemplate.split('/').filter(Boolean).at(-1) ?? '').split(',')
  if (
    procs.length > maxBatchItems ||
    !procs.every(p => PROC_RE.test(p)) ||
    req.query.pairs.some(([k]) => k !== 'batch' && k !== 'input')
  )
    return null
  const input =
    req.method === 'GET' ? jsonValueOf(queryValueOf(req.query, 'input')) : bodyJsonOf(req.body)
  if (!isRecord(input)) return null
  const keys = Object.keys(input)
  if (asksBatch(req))
    return keys.every(k => /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < procs.length) ? procs : null
  return req.method === 'GET' &&
    keys.includes('json') &&
    keys.every(k => k === 'json' || k === 'meta')
    ? procs
    : null
}

/** tRPC response envelope by shape: `{ result: { data } }`, or a non-empty batch of `{ result: { data } }` / `{ error }`. */
export function isTrpcResponseEnvelope(json: unknown): boolean {
  const item = (v: unknown, batch: boolean): boolean =>
    isRecord(v) &&
    Object.keys(v).length === 1 &&
    ((isRecord(v.result) && 'data' in v.result) || (batch && isRecord(v.error)))
  return Array.isArray(json) ? json.length > 0 && json.every(v => item(v, true)) : item(json, false)
}

interface TrpcRoute {
  /** Path segments: the router mount (every segment before the last) then the procedure-list segment. */
  readonly segs: readonly string[]
  readonly procs: string[]
}

/** THE tRPC route decode: a `trpc/<procedure[,procedure...]>` path, else a custom mount pinned by its wire shape. */
function decodeTrpcRoute(req: ProtocolRequestView): TrpcRoute | null {
  const procs = trpcProceduresOf(req.pathTemplate) ?? wireShapeProcedures(req)
  return procs ? { segs: req.pathTemplate.split('/').filter(Boolean), procs } : null
}

/** Decode a tRPC request: a `trpc/<procedure[,procedure...]>` path, else a custom mount pinned by its wire shape. */
export function decodeTrpcRequest(req: ProtocolRequestView): CodecRequestMatch<'trpc'> | null {
  const route = decodeTrpcRoute(req)
  if (!route) return null
  const { segs, procs } = route
  const idx = segs.length - 2
  const isBatch = procs.length > 1 || asksBatch(req)
  // Position-preserving batch pathTemplate & opId so slot-swapped batches never bind across different procedures.
  const pathTemplate = `/${[...segs.slice(0, idx + 1), procs.join(',')].join('/')}`
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  // JSON input incl. bare primitives (`42`, `true`, `null`); `undefined` when absent / malformed.
  const rawInput =
    req.method === 'GET' ? jsonValueOf(queryValueOf(req.query, 'input')) : bodyJsonOf(req.body)
  // An oversized batch keeps its exact identity but exposes no arg slots (fail closed, never truncated).
  const inputs: unknown[] =
    procs.length > maxBatchItems
      ? []
      : isBatch
        ? procs.map((_, i) =>
            Array.isArray(rawInput)
              ? rawInput[i]
              : isRecord(rawInput)
                ? rawInput[String(i)]
                : undefined,
          )
        : [rawInput]
  const entries: Array<[string, unknown]> = []
  const argSlots: ArgSlot[] = []
  inputs.forEach((raw, i) => {
    const input = unwrapSuperJson(raw)
    const prefix = isBatch ? `${i}.` : ''
    if (isRecord(input)) {
      for (const [k, v] of Object.entries(input)) entries.push([`${prefix}${k}`, v])
      argSlots.push(...slotsFromRecord(input, location, prefix))
    } else if (input !== undefined) {
      entries.push([`${prefix}input`, input])
      argSlots.push({ name: `${prefix}input`, location, valueType: valueTypeOf(input) })
    }
  })
  const subOperations = procs.map(p => `trpc:${p}`)
  return {
    transport: 'trpc',
    isBatch,
    // The codec's own mount (`/api/trpc`, `/api/TRPC`, custom `/api/rpc`), case-folded like its `trpc` segment match, so
    // a batch and a single call on one router share it whatever the procedure list; distinct mounts stay distinct.
    routerMount: `/${segs.slice(0, -1).join('/')}`.toLowerCase(),
    procedures: procs,
    subOperations,
    fidelity:
      procs.length > maxBatchItems
        ? { kind: 'opaque', reason: 'batch_overflow' }
        : { kind: 'exact' },
    opId: isBatch ? `trpc:batch:${procs.join(',')}` : `trpc:${procs[0]}`,
    isReadOperation: req.method === 'GET',
    // `fromEntries` creates own data properties: a wire `__proto__` key stays data, never a prototype mutation.
    args: Object.fromEntries(entries),
    argSlots,
    pathTemplate,
  }
}

type CallRead = Extract<ItemRead, { readonly kind: 'read' }>

/** Outcome a JSON-RPC-style server code states on the tRPC wire (`null`: no such code). */
export const numericCodeOutcome = (code: unknown): TargetOutcome | null =>
  (typeof code === 'number' ? NUMERIC_CODES.get(code)?.[0] : undefined) ?? null

/** THE reading of one tRPC `error` member and what it rests on; `null` when nothing in it is recognized. */
export function trpcErrorFacts(
  error: unknown,
): { readonly facts: OutcomeFacts; readonly basis: EnvelopeOutcomeBasis } | null {
  const err = unwrapSuperJson(error)
  // Precedence: structured codes / statuses, then tRPC's numeric code, English message text last (a `-32001`
  // whose prose reads "not found" stays `denied`).
  const hit = classifyErrorObject(err)
  const code = isRecord(err) ? err.code : undefined
  const numeric =
    typeof code === 'number' && (!hit || hit.basis === 'text') ? NUMERIC_CODES.get(code) : undefined
  if (numeric) return { facts: codeFacts(numeric[0], numeric[1]), basis: 'code' }
  return hit ? { facts: hitFacts(hit), basis: hit.basis } : null
}

function decodeOne(item: unknown, status: number): CallRead {
  const unserved: CallRead = { kind: 'read', facts: statusFailureFacts(status), substantive: false }
  if (!isRecord(item)) return unserved
  if (item.error !== undefined && item.error !== null) {
    const read = trpcErrorFacts(item.error)
    return read ? { kind: 'read', facts: read.facts, substantive: false } : unserved
  }
  if (!isRecord(item.result)) return unserved
  const data = unwrapSuperJson(item.result.data)
  return { kind: 'read', facts: statusFacts(status), substantive: isSubstantive(data), data }
}

/** Why a batch reply pairs with no call list: the whole reply is a `batch_arity` error. */
const unpairedBatch = (
  reason: Extract<ItemRead, { readonly kind: 'unread' }>['reason'],
): ItemRead => ({
  kind: 'unread',
  reason,
  errorCause: 'batch_arity',
})

/** Classify a tRPC response (single or batched, incl. `207` multi-status), fail-closed on unknown envelopes. */
export function decodeTrpcResponse(
  res: ProtocolResponseView,
  isBatch: boolean,
): CodecResponseDecode {
  const redirect = authRedirectDecode(res)
  if (redirect) return redirect
  const ceiling = hostCeilingDecode(res)
  if (ceiling) return ceiling
  if (res.json === undefined) return statusFailureDecode(res.status)
  // tRPC batches answer 207 Multi-Status; per-item envelopes carry the real outcome.
  const status = isBatch && res.status === 207 ? 200 : res.status
  // v10 streaming batches answer `{"0":..,"1":..}` (gaps are non-envelopes). Non-canonical (`00`) or mixed digit keys
  // and > maxBatchItems items fail closed: an element is never dropped or truncated.
  const json = res.json as Record<string, unknown>,
    keys = isBatch && isRecord(json) ? Object.keys(json) : []
  const digits = keys.filter(k => /^\d+$/.test(k)),
    n = digits.reduce((m, k) => Math.max(m, Number(k) + 1), 0)
  const items = Array.isArray(json)
    ? json
    : n > 0
      ? Array.from({ length: Math.min(n, maxBatchItems + 1) }, (_, i) => json[i])
      : null
  if (items && items.length > maxBatchItems) return foldItems([unpairedBatch('past_item_cap')])
  if (n > 0 && (digits.length < keys.length || digits.some(k => /^0\d/.test(k))))
    return foldItems([unpairedBatch('malformed_framing')])
  const decoded = (items ?? [res.json]).map(it => decodeOne(it, status))
  const payload = items ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  return {
    // An empty batch answered no call.
    ...foldItems(isNonEmpty(decoded) ? decoded : [{ kind: 'unread', reason: 'malformed_framing' }]),
    ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}

/** Failed positions of an exactly positional batch reply (`{ result }` / `{ error }` items); `null`: any other shape. */
function trpcFailedPositions(reply: unknown, procedures: number): Set<number> | null {
  if (!Array.isArray(reply) || reply.length !== procedures) return null
  const failed = new Set<number>()
  for (const [i, item] of reply.entries()) {
    if (!isRecord(item) || Object.keys(item).length !== 1) return null
    if (isRecord(item.error)) failed.add(i)
    else if (!isRecord(item.result)) return null
  }
  return failed
}

/** `k` spells a canonical batch index (`0`, `1`, ...: its own decimal reading, no sign / leading zero) below `n`. */
const isBatchIndexBelow = (k: string, n: number): boolean => {
  const i = Number(k)
  return Number.isSafeInteger(i) && i >= 0 && i < n && String(i) === k
}

/** The canonical batch input with its failed members removed (`null`: not the canonical index-keyed batch input). */
function inputWithoutFailed(text: string, failed: ReadonlySet<number>, n: number): string | null {
  const input = canonicalJsonValue(text)?.value
  if (!isRecord(input)) return null
  const keys = Object.keys(input)
  if (!keys.every(k => isBatchIndexBelow(k, n))) return null
  return JSON.stringify(
    Object.fromEntries(keys.filter(k => !failed.has(Number(k))).map(k => [k, input[k]])),
  )
}

/**
 * GET: rewrite the one `input` query member, only when the whole query is its canonical spelling (every member
 * `encodeURIComponent(key)=encodeURIComponent(value)`, no repeated key, no malformed escape), so the rewrite keeps every
 * other byte of the path, query and fragment; else `null`.
 */
function queryWithoutFailed(
  pathAndQuery: string,
  failed: ReadonlySet<number>,
  n: number,
): string | null {
  const hash = pathAndQuery.indexOf('#'),
    pq = hash < 0 ? pathAndQuery : pathAndQuery.slice(0, hash),
    at = pq.indexOf('?')
  const plane = at < 0 ? null : parseDecodedQueryPlane(pq.slice(at + 1))
  if (plane?.kind !== 'unique') return null
  const spell = (entries: readonly (readonly [string, string])[]): string =>
    entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')
  const input = plane.entries.find(([k]) => k === 'input')?.[1]
  if (input === undefined || spell(plane.entries) !== pq.slice(at + 1)) return null
  const scrubbed = inputWithoutFailed(input, failed, n)
  if (scrubbed === null) return null
  const query = spell(plane.entries.map(([k, v]) => [k, k === 'input' ? scrubbed : v] as const))
  return `${pq.slice(0, at + 1)}${query}${hash < 0 ? '' : pathAndQuery.slice(hash)}`
}

/**
 * recall-992d87b2df (public-veto links only): the batch request with every failed member's input removed; a failed
 * call served nothing, so its own input is no public sighting. `reply` is the caller's one lossless reply reading and
 * `procedures` the decoded batch member count. `null` (keep the whole request) unless the reply pairs every procedure
 * by position, >= 1 member failed, and the input (GET `input` query member, else the raw body) is a canonical JSON
 * text ({@link canonicalJsonValue}) keyed by canonical batch indices below `procedures`.
 */
export function trpcRequestWithoutFailedInputs(
  method: string,
  pathAndQuery: string,
  body: string | null,
  reply: unknown,
  procedures: number,
): FailedCallInputScrub | null {
  const failed = trpcFailedPositions(reply, procedures)
  if (failed === null || failed.size === 0) return null
  if (method === 'GET') {
    const q = queryWithoutFailed(pathAndQuery, failed, procedures)
    return q === null ? null : { kind: 'query', pathAndQuery: q }
  }
  const scrubbed = body === null ? null : inputWithoutFailed(body, failed, procedures)
  return scrubbed === null ? null : { kind: 'body', requestBody: scrubbed }
}
