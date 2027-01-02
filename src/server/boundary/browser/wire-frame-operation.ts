/**
 * The operation of one captured browser request, decoded once from its whole redacted body before the frame's body clip.
 * A clipped GraphQL document no longer parses, so a reader of the frame could only name it as a bare `POST /graphql`.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { wireTemplateIdentity } from '../../protocol/operation-key.ts'
import {
  canonicalArgShape,
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  inspectGraphqlRequestSlots,
  type DecodedRequest,
  type GraphqlSlotInfo,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import type { OpaqueOperationReason } from '../../protocol/operation-types.ts'
import { isRecord } from '../../protocol/wire-error.ts'
import { graphqlRootOutline } from './graphql-root-outline.ts'

export interface WireFrameOperation {
  /** `wireTemplateIdentity` of the request (`METHOD path[#<protocol opId>]`). */
  readonly operationKey: string
  readonly transport: string
  /** `canonicalArgShape` of the decoded arguments (`null`: past its bound). */
  readonly argShape: string | null
}

/** The captured request, already redacted: no raw secret can reach the key. */
export interface WireFrameRequest {
  readonly origin: string
  readonly method: string
  readonly url: string
  readonly headers: ReadonlyMap<string, string>
  /** The whole body, never a clipped one. */
  readonly body: string | null
}

/** The quoted document ends before any persisted hash in the signature. */
function matchesUnparsedDocument(slot: GraphqlSlotInfo | undefined, text: string): boolean {
  return (
    slot?.truncated === true &&
    slot.type !== 'persisted' &&
    slot.canonicalSignature.startsWith(`q:raw:${JSON.stringify(text)}`)
  )
}

/**
 * What discovery and the ledgers read of one recorded request as GraphQL. Only `exact` is the operation the server ran;
 * the kernel's own codec keeps everything `outlined` here opaque, so an outline names an operation and proves nothing.
 */
export type GraphqlDecodeOutcome =
  | { readonly kind: 'exact'; readonly slots: readonly GraphqlSlotInfo[] }
  /** The whole request was there, past a codec bound: its root selections, types and names are known, no argument is. */
  | {
      readonly kind: 'outlined'
      readonly reason: 'over_budget'
      /** Its `fidelity` stays opaque. */
      readonly decoded: DecodedRequest
      readonly slots: readonly GraphqlSlotInfo[]
      readonly namesNoObject: boolean
    }
  | { readonly kind: 'not_graphql' }
  /** GraphQL, or too large to tell, with no single reading; `slots`: what the codec still read of it. */
  | {
      readonly kind: 'opaque'
      readonly reason: OpaqueOperationReason
      readonly slots: readonly GraphqlSlotInfo[]
    }

export type OutlinedGraphqlRequest = Extract<GraphqlDecodeOutcome, { readonly kind: 'outlined' }>

/** The bound that kept the codec from reading the request (`null`: none did). */
function exceededBoundOf(decoded: DecodedRequest): 'graphql_truncated' | 'oversized_body' | null {
  const { fidelity } = decoded
  if (fidelity.kind === 'opaque' && fidelity.reason === 'graphql_truncated') return fidelity.reason
  const isUnread =
    decoded.transport === 'rest' &&
    decoded.bodyRead.kind === 'unread' &&
    decoded.bodyRead.reason === 'oversized'
  return isUnread ? 'oversized_body' : null
}

/** THE GraphQL reading of a complete recorded request, whose codec reading is `decoded`. */
export function graphqlDecodeOf(
  req: ProtocolRequestInput,
  decoded: DecodedRequest,
): GraphqlDecodeOutcome {
  const bound = exceededBoundOf(decoded)
  const outlined = bound === null ? null : outlineOf(req, bound)
  if (outlined !== null) return outlined
  if (decoded.transport === 'graphql') {
    const slots = inspectGraphqlRequestSlots(req) ?? []
    const { fidelity } = decoded
    return fidelity.kind === 'exact'
      ? { kind: 'exact', slots }
      : { kind: 'opaque', reason: fidelity.reason, slots }
  }
  return bound === null ? { kind: 'not_graphql' } : { kind: 'opaque', reason: bound, slots: [] }
}

/** The JSON text a body carries its envelopes in: the sole `operations` part of a multipart upload, or the body itself. */
function envelopeTextOf({ headers }: ProtocolRequestInput, body: string): string | null {
  if (!hasMediaType(headers, 'multipart/form-data')) return body
  const upload = decodeMultipartEnvelope(headerCI(headers, 'content-type'), body)
  if (upload?.boundarySource !== 'header') return null
  const [operations, ...copies] = upload.parts.filter(part => part.name === 'operations')
  return operations === undefined || copies.length > 0 ? null : operations.rawBody
}

/** A complete request past `bound`, read at root-selection depth (`null`: it is no one GraphQL request). */
function outlineOf(
  req: ProtocolRequestInput,
  bound: 'graphql_truncated' | 'oversized_body',
): OutlinedGraphqlRequest | null {
  const target = URL.parse(req.path, 'http://wire.invalid')
  if (target === null) return null
  const { searchParams } = target
  const { body } = req
  const bodyIsAbsent = body === undefined || body === null || body === ''
  // Of a body its caller parsed, the wire text is unknown.
  if (!bodyIsAbsent && typeof body !== 'string') return null
  const rawDocument = !bodyIsAbsent && hasMediaType(req.headers, 'application/graphql')
  let request = req
  if (!bodyIsAbsent) {
    // A rewritten carrier must never mask a conflict with a second document in the URL.
    if (searchParams.has('query') || Object.hasOwn(req.query ?? {}, 'query')) return null
    if (!rawDocument) {
      const text = envelopeTextOf(req, body)
      if (text === null) return null
      const wire = parseWireJsonText(text.trim())
      if (wire.kind !== 'unique' || !(isRecord(wire.value) || Array.isArray(wire.value)))
        return null
      request = { ...req, body: wire.value }
    }
  }
  const originalSlots = inspectGraphqlRequestSlots(request)
  if (originalSlots === null) return null

  let hasArgumentGroups = false
  const documentOf = (text: string, index: number): string => {
    if (!matchesUnparsedDocument(originalSlots[index], text)) return text
    const root = graphqlRootOutline(text)
    if (root === null) return text
    hasArgumentGroups ||= root.hasArgumentGroups
    return root.document
  }
  if (bodyIsAbsent) {
    const [query, ...copies] = searchParams.getAll('query')
    if (query === undefined || copies.length > 0 || Object.hasOwn(req.query ?? {}, 'query'))
      return null
    searchParams.set('query', documentOf(query, 0))
    request = { ...req, path: `${target.pathname}${target.search}` }
  } else if (rawDocument) {
    request = { ...req, body: documentOf(body, 0) }
  } else {
    const source = request.body
    const envelope = (env: unknown, index: number): unknown =>
      isRecord(env) && typeof env.query === 'string'
        ? { ...env, query: documentOf(env.query, index) }
        : env
    request = { ...req, body: Array.isArray(source) ? source.map(envelope) : envelope(source, 0) }
  }
  // Rewriting only the document leaves carrier conflicts and batch overflow opaque.
  const decoded = decodeProtocolRequest(request)
  if (decoded.transport !== 'graphql' || decoded.fidelity.kind !== 'exact') return null
  const slots = inspectGraphqlRequestSlots(request)
  if (slots === null) return null
  const args =
    !hasArgumentGroups && !decoded.isBatch ? decodeRequestArgsMeta(request, decoded) : null
  const namesNoObject = args !== null && args.decodeSucceeded && Object.keys(args.args).length === 0
  return {
    ...{ kind: 'outlined', reason: 'over_budget' },
    decoded: { ...decoded, fidelity: { kind: 'opaque', reason: bound } },
    slots,
    namesNoObject,
  }
}

/** GraphQL spec §7.1: execution results carry data, errors, or both, plus optional extensions. */
export const isGraphqlResult = (v: unknown): v is Readonly<Record<string, unknown>> =>
  isRecord(v) &&
  Object.keys(v).every(k => k === 'data' || k === 'errors' || k === 'extensions') &&
  (isRecord(v.data) || (Array.isArray(v.errors) && v.errors.length > 0))

export function graphqlSlotResultsOf(
  body: string,
  isBatch: boolean,
  slotCount: number,
): readonly Readonly<Record<string, unknown>>[] | null {
  const reading = creditReading(parseWireJsonText(body))
  if (reading === null || Array.isArray(reading.value) !== isBatch) return null
  const results: readonly unknown[] = Array.isArray(reading.value) ? reading.value : [reading.value]
  return results.length === slotCount && results.every(isGraphqlResult) ? results : null
}

export function wireFrameOperationOf(r: WireFrameRequest): WireFrameOperation {
  const req: ProtocolRequestInput = {
    origin: r.origin,
    method: r.method,
    path: r.url.startsWith(r.origin) ? r.url.slice(r.origin.length) || '/' : r.url,
    headers: Object.fromEntries(r.headers),
    body: r.body,
  }
  const whole = decodeProtocolRequest(req)
  const read = graphqlDecodeOf(req, whole)
  const decoded = read.kind === 'outlined' ? read.decoded : whole
  return {
    operationKey: wireTemplateIdentity({
      method: decoded.key.method,
      pathTemplate: decoded.key.pathTemplate,
      opId: decoded.opId,
    }),
    transport: decoded.transport,
    argShape: canonicalArgShape(decoded.args),
  }
}
