/**
 * BH87 observed-operation leaf (pure kernel support): the ONE "two recorded requests name the same observed operation"
 * implementation. `bindEvidence`'s `operation` dimension (`evidence-binding.ts`) and the v8 family files (which cannot
 * import `evidence-binding.ts`: it reaches them through `composite-terminal.ts`, a runtime cycle) both decode and agree
 * through it. Pure and synchronous.
 */
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import { protocolOperationsAgree } from '../invariants/victim-setup-idor.ts'
import { normalizeHttpOrigin } from '../oracles/sca-corroborated-cve.ts'
import { repeatsJsonKey } from './json-leaves.ts'

/**
 * Codec sentinel opIds that name no observed operation: over-budget / ambiguous GraphQL documents, unidentified
 * persisted queries, unframeable or binary-only Engine.IO payloads, opaque WebSocket frames, and batch overflow tails (GraphQL, JSON-RPC, Socket.IO). Two requests sharing one never bind.
 * Pinned against the live decoder in `tests/evidence-binding-matrix.test.ts`.
 */
const OPAQUE_OPERATION_MARKERS: readonly string[] = [
  'gql:truncated',
  'gql:persisted:unknown',
  'gql:persisted:invalid',
  ']:overflow',
  ',+overflow',
  'engineio:malformed',
  'engineio:oversized',
  'engineio:binary',
  'msg:unknown',
]
const isOpaqueOperation = (opId: string): boolean =>
  opId === OVERSIZED_OP_ID || OPAQUE_OPERATION_MARKERS.some(marker => opId.includes(marker))

/** Host-recorded request fields under the fact-graph / oracle exchange naming (absent headers or body = none sent). */
export interface RecordedRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly requestBody?: unknown
}

/**
 * Every JSON-bearing text the codecs may parse from a recorded request: the raw wire body, each part of any multipart
 * envelope a declared content type frames (a superset of the codec's fields, e.g. a GraphQL `operations` envelope), and
 * each decoded query value (GET GraphQL `extensions`, tRPC `input`).
 */
function jsonCarriers(ex: RecordedRequest, wireBody: unknown): unknown[] {
  const q = ex.pathAndQuery.indexOf('?'),
    bodyText = typeof wireBody === 'string' ? wireBody : undefined
  const parts = Object.entries(ex.requestHeaders ?? {})
    .filter(([k, v]) => k.trim().toLowerCase() === 'content-type' && typeof v === 'string')
    .flatMap(([, ct]) => decodeMultipartEnvelope(ct, bodyText)?.parts ?? [])
  const query = q >= 0 ? [...new URLSearchParams(ex.pathAndQuery.slice(q + 1).split('#')[0])] : []
  return [wireBody, ...parts.map(p => p.rawBody), ...query.map(([, v]) => v)]
}

/**
 * The decoded request; `null` (unobserved) when any carrier of the wire text repeats a JSON key, on every transport: a
 * first-wins server may route on (or act on) the value the codec's last-wins fold shadowed.
 */
const observe = (ex: RecordedRequest, wireBody: unknown): DecodedRequest | null =>
  jsonCarriers(ex, wireBody).some(repeatsJsonKey)
    ? null
    : decodeProtocolRequest({
        origin: ex.origin,
        method: ex.method,
        path: ex.pathAndQuery,
        headers: ex.requestHeaders ?? undefined,
        body: ex.requestBody,
      })

/** Decode a host-recorded request whose `requestBody` is its wire body. */
export const requestOperation = (ex: RecordedRequest): DecodedRequest | null =>
  observe(ex, ex.requestBody)

/** A transcript entry's recorded request: its origin plus the step's method, target, headers and bodies. */
export interface RecordedStepEntry {
  readonly origin?: string | null | undefined
  readonly step: {
    readonly method: string
    readonly route?: string | null | undefined
    readonly pathAndQuery?: string | null | undefined
    readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
    readonly requestJson?: unknown
    readonly requestBody?: unknown
  }
}

/**
 * Decode a transcript entry: the decoded body (`requestJson ?? requestBody`) feeds the codec, while the repeated-key
 * check reads the wire text, which the host records in `requestBody` beside the folded `requestJson` exactly when it
 * repeats a key (BH67).
 */
export const entryOperation = ({ origin, step }: RecordedStepEntry): DecodedRequest | null =>
  observe(
    {
      origin: origin ?? '',
      method: step.method,
      pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
      requestHeaders: step.requestHeaders ?? null,
      requestBody: step.requestJson ?? step.requestBody,
    },
    typeof step.requestBody === 'string' ? step.requestBody : step.requestJson,
  )

/** A decoded request names an observed operation: it decoded and its opId is no codec sentinel. */
export const isObservedOperation = (d: DecodedRequest | null): d is DecodedRequest =>
  d !== null && !isOpaqueOperation(d.opId)

/** One origin: equal text, or equal after RFC 6454 normalisation (scheme / host case, default port). */
const originOf = (o: string): string => normalizeHttpOrigin(o) ?? o

/** Two observed operations agree: one transport, canonical operation key (REST: method + path template) and origin. */
export function operationsAgree(a: DecodedRequest, b: DecodedRequest): boolean {
  if (!protocolOperationsAgree(a, b)) return false
  return (
    a.transport === b.transport &&
    a.operationKey === b.operationKey &&
    originOf(a.key.origin) === originOf(b.key.origin)
  )
}

/** Two transcript entries name one observed operation ({@link isObservedOperation} and {@link operationsAgree}). */
export function sameEntryOperation(a: RecordedStepEntry, b: RecordedStepEntry): boolean {
  const x = entryOperation(a),
    y = entryOperation(b)
  return isObservedOperation(x) && isObservedOperation(y) && operationsAgree(x, y)
}

/** A host-signed v8 record; an unrecorded method takes the codec's default method. */
export type RecordOperation = Omit<RecordedStepEntry['step'], 'method'> & {
  readonly origin?: string | undefined
  readonly method?: string | undefined
}
const recordEntry = ({ origin, method, ...step }: RecordOperation): RecordedStepEntry => ({
  origin,
  step: { ...step, method: method ?? '' },
})
/** {@link sameEntryOperation} over two host-signed records. */
export const sameRecordOperation = (a: RecordOperation, b: RecordOperation): boolean =>
  sameEntryOperation(recordEntry(a), recordEntry(b))

/** One JSON value, a repeated key keeping its FIRST value (the reading a first-wins server acts on). Throws on bad JSON. */
function parseFirstWins(s: string): unknown {
  let i = 0
  const take = (re: RegExp): string => {
    re.lastIndex = i
    const m = re.exec(s)
    if (!m) throw new SyntaxError('json')
    i = re.lastIndex
    return m[0]
  }
  const value = (): unknown => {
    take(/\s*/y)
    const open = s[i]
    if (open !== '{' && open !== '[') return JSON.parse(take(/"(?:[^"\\]|\\.)*"|[-+.\w]+/y))
    i += 1
    const close = open === '{' ? '}' : ']',
      obj = new Map<string, unknown>(),
      arr: unknown[] = []
    take(/\s*/y)
    if (s[i] === close) i += 1
    else
      for (let sep = ','; sep !== close; sep = take(/\s*[,\]}]/y).trim()) {
        if (sep !== ',') throw new SyntaxError('json')
        if (open === '[') arr.push(value())
        else {
          const key = JSON.parse(take(/\s*"(?:[^"\\]|\\.)*"/y)) as string
          take(/\s*:/y)
          const v = value()
          if (!obj.has(key)) obj.set(key, v)
        }
      }
    return open === '{' ? Object.fromEntries(obj) : arr
  }
  const v = value()
  take(/\s*/y)
  if (i !== s.length) throw new SyntaxError('json')
  return v
}

/**
 * The parser readings of a wire body: a JSON text that repeats a key reads as its last-wins (`JSON.parse`) and its
 * first-wins re-serialisation, neither of which repeats a key; any other body (or undecodable text) is its own only
 * reading. A caller whose differential under test is the repeated key binds every reading through
 * {@link sameRecordOperation}, so the operation must not depend on which copy a parser keeps.
 */
export function parserReadings<T extends { readonly requestBody?: unknown }>(r: T): T[] {
  if (typeof r.requestBody !== 'string' || !repeatsJsonKey(r.requestBody)) return [r]
  try {
    const last = JSON.stringify(JSON.parse(r.requestBody)),
      first = JSON.stringify(parseFirstWins(r.requestBody))
    return [last, first].map(requestBody => ({ ...r, requestBody }))
  } catch {
    // Undecodable text: the only reading is the raw body, which still repeats a key, so it binds nothing.
    return [r]
  }
}
