/** SL2-04 SL2-04: the ONE GraphQL operation-kind view for the boundary and oracle planes (token parser, not regex). */
import { parseGraphqlDocument } from './codecs/graphql.ts'
import { decodeProtocolRequest, inspectGraphqlRequestSlots } from './operation-ir.ts'
import { lowerHeaders } from './operation-args.ts'
import type { ProtocolRequestInput, RequestStateEffect } from './operation-types.ts'
import { isRecord } from './wire-error.ts'
import { jsonReadingsOf, wireBodyOf } from './wire-payload.ts'

/** Every operation parses as a `query`, and a named operation must exist. */
function docIsRead(query: string, name: string | null): boolean {
  const doc = parseGraphqlDocument(query)
  return (
    !!doc &&
    doc.ops.length > 0 &&
    doc.ops.every(op => op.kind === 'query') &&
    (name === null || doc.ops.some(op => op.name === name))
  )
}

function envIsRead(env: unknown): boolean {
  if (
    !isRecord(env) ||
    env.mutation !== undefined ||
    env.subscription !== undefined ||
    typeof env.query !== 'string'
  )
    return false
  const { operationName: name, variables } = env
  if ((name != null && typeof name !== 'string') || (variables != null && !isRecord(variables)))
    return false
  return docIsRead(env.query, typeof name === 'string' && name ? name : null)
}

/** Read-only envelope, non-empty batch, or raw document; opaque/malformed/oversized/persisted-only fails closed. */
function isReadOnlyGraphqlPayload(text: string): boolean {
  const readings = jsonReadingsOf(wireBodyOf(text))
  // A selection set never opens with a string or list token: such text is a malformed JSON envelope.
  if (readings.length === 0) return !/^\s*(?:\[|\{\s*")/.test(text) && docIsRead(text, null)
  // A repeated key has two readings, and a server may run either document: no single read-only one.
  const [value] = readings
  if (readings.length > 1) return false
  return Array.isArray(value) ? value.length > 0 && value.every(envIsRead) : envIsRead(value)
}

/**
 * c60-79ae91156f: the ONE read-only GraphQL `POST` verdict for the boundary and oracle planes. The protocol codec reads
 * the whole request (path + URL `?query=` / `?extensions=` / `?operationName=` carriers + headers + body), so a read
 * body beside a conflicting URL carrier is never read-only; the token parser additionally holds the body strictly
 * (unbalanced / oversized / ambiguous documents fail closed). A non-envelope body the codec leaves on REST is re-read
 * as a raw `application/graphql` document, so every URL carrier still folds against the body it rides beside.
 */
export function isReadOnlyGraphqlPost(
  req: Omit<ProtocolRequestInput, 'method' | 'body'> & {
    readonly body: string | null | undefined
  },
): boolean {
  const { body } = req
  if (typeof body !== 'string' || !isReadOnlyGraphqlPayload(body)) return false
  const decoded = decodeProtocolRequest({ ...req, method: 'POST', body })
  if (decoded.transport === 'graphql') return decoded.isReadOperation
  if (decoded.transport !== 'rest') return false
  const headers = { ...lowerHeaders(req.headers), 'content-type': 'application/graphql' }
  const raw = decodeProtocolRequest({ ...req, method: 'POST', headers, body })
  return raw.transport === 'graphql' && raw.isReadOperation
}

/**
 * c60-dcb4c49ebf: the state effect of one `POST` over the whole wire request. A verified read-only GraphQL request
 * (`isReadOnlyGraphqlPost`) reads; a read-only GraphQL body the whole request does not keep a read (a conflicting URL
 * carrier, a codec truncation) is `unknown`; a GraphQL decode writes only through an untruncated mutation / subscription
 * slot (persisted-only, truncated, overflowed or conflicting slots are `unknown`). c60-59a598eac0: a body the codec left
 * unread (`oversized_body`) or that repeats a key (`json_duplicate_key`) may carry a GraphQL read whatever transport it
 * decoded as, so it is `unknown`; any other `POST` writes.
 */
export function graphqlPostStateEffect(
  req: Omit<ProtocolRequestInput, 'method' | 'body'> & { readonly body: string },
): RequestStateEffect {
  if (isReadOnlyGraphqlPost(req)) return 'read'
  if (isReadOnlyGraphqlPayload(req.body)) return 'unknown'
  const wire = { ...req, method: 'POST' }
  const decoded = decodeProtocolRequest(wire)
  if (
    decoded.fidelity.kind === 'opaque' &&
    (decoded.fidelity.reason === 'oversized_body' ||
      decoded.fidelity.reason === 'json_duplicate_key')
  )
    return 'unknown'
  if (decoded.transport !== 'graphql') return 'write'
  const writes = (inspectGraphqlRequestSlots(wire) ?? []).some(
    slot => !slot.truncated && (slot.type === 'mutation' || slot.type === 'subscription'),
  )
  return writes ? 'write' : 'unknown'
}
