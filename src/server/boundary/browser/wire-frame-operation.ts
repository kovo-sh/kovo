/**
 * The operation of one captured browser request, decoded once from its whole redacted body before the frame's body clip.
 * A clipped GraphQL document no longer parses, so a reader of the frame could only name it as a bare `POST /graphql`.
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { wireTemplateIdentity } from '../../protocol/operation-key.ts'
import {
  canonicalArgShape,
  decodeProtocolRequest,
  type DecodedRequest,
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

const outlinedEnvelope = (env: unknown): unknown =>
  isRecord(env) && typeof env.query === 'string'
    ? { ...env, query: graphqlRootOutline(env.query) ?? env.query }
    : env

/** The body with each GraphQL document cut to its root selections (`null`: it carries none). */
function outlinedBodyOf(req: ProtocolRequestInput, body: string): unknown {
  if (hasMediaType(req.headers, 'application/graphql')) return graphqlRootOutline(body)
  const wire = parseWireJsonText(body.trim())
  if (wire.kind !== 'unique') return null
  return Array.isArray(wire.value) ? wire.value.map(outlinedEnvelope) : outlinedEnvelope(wire.value)
}

/** A GraphQL request past the codec's or the parser's bound, read by its root selections; `null`: no exact reading. */
function decodedByOutline(
  req: ProtocolRequestInput,
  body: string,
  { fidelity }: DecodedRequest,
): DecodedRequest | null {
  if (fidelity.kind !== 'opaque') return null
  if (fidelity.reason !== 'graphql_truncated' && fidelity.reason !== 'oversized_body') return null
  const outlined = outlinedBodyOf(req, body)
  if (outlined === null) return null
  const decoded = decodeProtocolRequest({ ...req, body: outlined })
  return decoded.transport === 'graphql' && decoded.fidelity.kind === 'exact' ? decoded : null
}

export function wireFrameOperationOf(r: WireFrameRequest): WireFrameOperation {
  const req: ProtocolRequestInput = {
    origin: r.origin,
    method: r.method,
    path: r.url.startsWith(r.origin) ? r.url.slice(r.origin.length) || '/' : r.url,
    headers: Object.fromEntries(r.headers),
  }
  const whole = decodeProtocolRequest(r.body === null ? req : { ...req, body: r.body })
  const decoded = (r.body === null ? null : decodedByOutline(req, r.body, whole)) ?? whole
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
