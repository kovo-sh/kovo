/**
 * V10-P1 tRPC codec: `/<prefix>/trpc/<proc[,proc]>` (+ `?batch=1`), SuperJSON `{ json, meta }` unwrap, batch
 * sub-operations, and error envelopes (`data.code` / numeric codes / `httpStatus`) -> semantic outcomes, so a
 * `200`/`207` batch carrying `UNAUTHORIZED` is never a success. Pure, sync, zero I/O, static regex literals only.
 */
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-types.ts'
import {
  classifyErrorObject,
  isMessageReason,
  isRecord,
  isSubstantive,
  outcomeFromHttpStatus,
  parseJsonLoose,
  slotsFromRecord,
  valueTypeOf,
  worstOutcome,
} from './rest.ts'

const PROC_RE = /^[A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*$/
const MAX_BATCH = 32
/** tRPC's JSON-RPC-style numeric error codes -> outcome + tRPC code name (the denial reason: `-32001` is
 *  `UNAUTHORIZED`, so it folds unauthenticated / 401, never an authenticated 403 refusal). */
const NUMERIC_CODES: ReadonlyMap<number, readonly [SemanticOutcome, string]> = new Map([
  [-32001, ['denied', 'UNAUTHORIZED']],
  [-32003, ['denied', 'FORBIDDEN']],
  [-32004, ['not_found', 'NOT_FOUND']],
  [-32600, ['invalid', 'BAD_REQUEST']],
  [-32700, ['invalid', 'PARSE_ERROR']],
  [-32022, ['invalid', 'UNPROCESSABLE_CONTENT']],
  [-32012, ['invalid', 'PRECONDITION_FAILED']],
])

/**
 * The JSON-RPC-style numeric error code table read as an authorization denial: `-32003` an authenticated `forbidden`
 * refusal, `-32001` `unauthenticated`; any other code (validation `-32600` / `-32602`, parse `-32700`, not found, an
 * application range code) is no denial (`null`). Shared by the JSON-RPC typed denial envelope reader.
 */
export function numericRpcDenial(code: unknown): 'forbidden' | 'unauthenticated' | null {
  const hit = typeof code === 'number' && Number.isInteger(code) ? NUMERIC_CODES.get(code) : undefined
  if (hit === undefined || hit[0] !== 'denied') return null
  return hit[1] === 'FORBIDDEN' ? 'forbidden' : 'unauthenticated'
}

/**
 * A JSON-RPC `error` member whose integer `code` is an authorization denial of the numeric table, as a frame envelope
 * (`denied` with the table's code name: `FORBIDDEN` / `UNAUTHORIZED`); `null` for any other member.
 */
export function numericRpcDenialEnvelope(
  err: unknown,
): { readonly outcome: 'denied'; readonly denialReason: string } | null {
  const kind = isRecord(err) ? numericRpcDenial(err.code) : null
  if (kind === null) return null
  return { outcome: 'denied', denialReason: kind === 'forbidden' ? 'FORBIDDEN' : 'UNAUTHORIZED' }
}

/** Strip a SuperJSON `{ json, meta? }` wrapper; any other value passes through. */
function unwrapSuperJson(value: unknown): unknown {
  if (
    isRecord(value) &&
    'json' in value &&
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

/** Custom-mount tRPC by wire shape (only `batch` / `input` query keys): `batch=1|true` with an index-keyed input / body,
 *  or a GET `input` that is a SuperJSON `{ json, meta? }` document; the last segment is the procedure list. */
function wireShapeProcedures(req: ProtocolRequestView): string[] | null {
  const procs = (req.pathTemplate.split('/').filter(Boolean).at(-1) ?? '').split(',')
  if (
    procs.length > MAX_BATCH ||
    !procs.every(p => PROC_RE.test(p)) ||
    Object.keys(req.query).some(k => k !== 'batch' && k !== 'input')
  )
    return null
  const input = req.method === 'GET' ? parseJsonLoose(req.query.input) : req.bodyJson
  if (!isRecord(input)) return null
  const keys = Object.keys(input)
  if (req.query.batch === '1' || req.query.batch === 'true')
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

/** Router identity of a decoded tRPC request (`null` when the codec does not decode it): the codec's mount (`/api/trpc`,
 *  `/api/TRPC`, custom `/api/rpc`), case-folded like the codec's own `trpc` segment match, so a batch and a single call
 *  on one router share it whatever the procedure list; distinct mounts stay distinct. */
export function trpcRouterMountOf(req: ProtocolRequestView): string | null {
  const route = decodeTrpcRoute(req)
  return route ? `/${route.segs.slice(0, -1).join('/')}`.toLowerCase() : null
}

/** Decode a tRPC request: a `trpc/<procedure[,procedure...]>` path, else a custom mount pinned by its wire shape. */
export function decodeTrpcRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const route = decodeTrpcRoute(req)
  if (!route) return null
  const { segs, procs } = route
  const idx = segs.length - 2
  const isBatch = procs.length > 1 || req.query.batch === '1' || req.query.batch === 'true'
  // Position-preserving batch pathTemplate & opId so slot-swapped batches never bind across different procedures.
  const pathTemplate = `/${[...segs.slice(0, idx + 1), procs.join(',')].join('/')}`
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  // JSON input incl. bare primitives (`42`, `true`, `null`); `undefined` when absent / malformed.
  const rawInput =
    req.method === 'GET'
      ? parseJsonLoose(req.query.input)
      : (req.bodyJson ?? parseJsonLoose(req.bodyText))
  // An oversized batch keeps its exact identity but exposes no arg slots (fail closed, never truncated).
  const inputs: unknown[] =
    procs.length > MAX_BATCH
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
    opId: isBatch ? `trpc:batch:${procs.join(',')}` : `trpc:${procs[0]}`,
    isReadOperation: req.method === 'GET',
    ...(isBatch ? { isBatch: true, subOperations } : {}),
    // `fromEntries` creates own data properties: a wire `__proto__` key stays data, never a prototype mutation.
    args: Object.fromEntries(entries),
    argSlots,
    pathTemplate,
  }
}

interface OneDecode {
  readonly outcome: SemanticOutcome
  readonly reason?: string
  readonly substantive: boolean
  readonly data?: unknown
}

function decodeOne(item: unknown, status: number): OneDecode {
  const httpBase = outcomeFromHttpStatus(status)
  if (!isRecord(item))
    return { outcome: httpBase === 'ok' ? 'error' : httpBase, substantive: false }
  if (item.error !== undefined && item.error !== null) {
    const err = unwrapSuperJson(item.error)
    // Precedence: structured codes / statuses, then tRPC's numeric code, English message text last (a `-32001`
    // whose prose reads "not found" stays `denied`).
    const hit = classifyErrorObject(err)
    const code = isRecord(err) ? err.code : undefined
    const numeric =
      typeof code === 'number' && (!hit || isMessageReason(hit.reason))
        ? NUMERIC_CODES.get(code)
        : undefined
    if (numeric) return { outcome: numeric[0], reason: `trpc_${numeric[1]}`, substantive: false }
    if (hit) return { outcome: hit.outcome, reason: hit.reason, substantive: false }
    return {
      outcome: httpBase === 'ok' ? 'error' : httpBase,
      reason: 'trpc_error',
      substantive: false,
    }
  }
  if (isRecord(item.result)) {
    const data = unwrapSuperJson(item.result.data)
    return { outcome: httpBase === 'ok' ? 'ok' : httpBase, substantive: isSubstantive(data), data }
  }
  return {
    outcome: httpBase === 'ok' ? 'error' : httpBase,
    reason: 'unrecognized_envelope',
    substantive: false,
  }
}

/** Classify a tRPC response (single or batched, incl. `207` multi-status), fail-closed on unknown envelopes. */
export function decodeTrpcResponse(
  res: ProtocolResponseView,
  isBatch: boolean,
): CodecResponseDecode {
  if (res.json === undefined) {
    const base = outcomeFromHttpStatus(res.status)
    return {
      outcome: base === 'ok' ? 'error' : base,
      ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}),
      hasSubstantiveData: false,
    }
  }
  // tRPC batches answer 207 Multi-Status; per-item envelopes carry the real outcome.
  const status = isBatch && res.status === 207 ? 200 : res.status
  // v10 streaming batches answer `{"0":..,"1":..}` (gaps are non-envelopes). Non-canonical (`00`) or mixed digit keys
  // and > MAX_BATCH items fail closed: an element is never dropped or truncated.
  const json = res.json as Record<string, unknown>,
    keys = isBatch && isRecord(json) ? Object.keys(json) : []
  const digits = keys.filter(k => /^\d+$/.test(k)),
    n = digits.reduce((m, k) => Math.max(m, Number(k) + 1), 0)
  const items = Array.isArray(json)
    ? json
    : n > 0
      ? Array.from({ length: Math.min(n, MAX_BATCH + 1) }, (_, i) => json[i])
      : null
  if (
    (n > 0 && (digits.length < keys.length || digits.some(k => /^0\d/.test(k)))) ||
    (items && items.length > MAX_BATCH)
  ) {
    return { outcome: 'error', hasSubstantiveData: false }
  }
  const decoded = (items ?? [res.json]).map(it => decodeOne(it, status))
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  const payload = items ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: reason ?? `http_${res.status}` } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive),
    ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}
