/**
 * The operation of one captured browser request, decoded once from its whole redacted body before the frame's body clip.
 * A clipped GraphQL document no longer parses, so a reader of the frame could only name it as a bare `POST /graphql`.
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { wireTemplateIdentity } from '../../protocol/operation-key.ts'
import {
  canonicalArgShape,
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  inspectGraphqlRequestSlots,
  type DecodedRequest,
  type GraphqlSlotInfo,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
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

/** A complete wire request read at root-selection depth, for discovery and recorded-wire joins. */
export function graphqlRequestByOutline(
  req: ProtocolRequestInput,
  { fidelity }: DecodedRequest,
): {
  readonly decoded: DecodedRequest
  readonly slots: readonly GraphqlSlotInfo[]
  readonly namesNoObject: boolean
} | null {
  if (fidelity.kind !== 'opaque') return null
  if (fidelity.reason !== 'graphql_truncated' && fidelity.reason !== 'oversized_body') return null
  let recovered = false
  let hasArgumentGroups = false
  const documentOf = (text: string): string => {
    const parsed = parseGraphqlExecutableDocument(text, null)
    if (parsed.ok) {
      // Large variables can trip the body limit even when the document itself fits.
      recovered ||= fidelity.reason === 'oversized_body'
      return text
    }
    if (!parsed.truncated) return text
    const root = graphqlRootOutline(text)
    if (root === null) return text
    recovered = true
    hasArgumentGroups ||= root.hasArgumentGroups
    return root.document
  }
  const target = URL.parse(req.path, 'http://wire.invalid')
  if (target === null) return null
  const { searchParams } = target
  const { body } = req
  let request: ProtocolRequestInput
  if (body === undefined || body === null || body === '') {
    const [query, ...copies] = searchParams.getAll('query')
    if (query === undefined || copies.length > 0 || Object.hasOwn(req.query ?? {}, 'query'))
      return null
    searchParams.set('query', documentOf(query))
    request = { ...req, path: `${target.pathname}${target.search}` }
  } else {
    // A rewritten carrier must never mask a conflict with a second document in the URL.
    if (searchParams.has('query') || Object.hasOwn(req.query ?? {}, 'query')) return null
    let next: unknown
    if (typeof body === 'string' && hasMediaType(req.headers, 'application/graphql')) {
      next = documentOf(body)
    } else {
      const wire = typeof body === 'string' ? parseWireJsonText(body.trim()) : null
      if (wire !== null && wire.kind !== 'unique') return null
      const source = wire?.value ?? body
      const envelope = (env: unknown): unknown =>
        isRecord(env) && typeof env.query === 'string'
          ? { ...env, query: documentOf(env.query) }
          : env
      next = Array.isArray(source) ? source.map(envelope) : envelope(source)
    }
    request = { ...req, body: next }
  }
  if (!recovered) return null
  const decoded = decodeProtocolRequest(request)
  if (decoded.transport !== 'graphql' || decoded.fidelity.kind !== 'exact') return null
  const slots = inspectGraphqlRequestSlots(request)
  if (slots === null) return null
  const args =
    !hasArgumentGroups && !decoded.isBatch ? decodeRequestArgsMeta(request, decoded) : null
  const namesNoObject = args !== null && args.decodeSucceeded && Object.keys(args.args).length === 0
  return { decoded: { ...decoded, fidelity }, slots, namesNoObject }
}

// GraphQL spec §7.1: execution results carry data, errors, or both, plus optional extensions.
const GRAPHQL_RESULT_KEYS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])

export const isGraphqlResult = (v: unknown): v is Readonly<Record<string, unknown>> =>
  isRecord(v) &&
  Object.keys(v).every(k => GRAPHQL_RESULT_KEYS.has(k)) &&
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
  }
  const whole = decodeProtocolRequest(r.body === null ? req : { ...req, body: r.body })
  const decoded = graphqlRequestByOutline({ ...req, body: r.body }, whole)?.decoded ?? whole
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
