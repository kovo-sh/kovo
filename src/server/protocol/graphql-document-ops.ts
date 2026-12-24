/** SL2-04 SL2-04: the ONE GraphQL operation-kind view for the boundary and oracle planes (token parser, not regex). */
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import { parseGraphqlDocument } from './codecs/graphql.ts'
import { isRecord, parseJsonLoose } from './codecs/rest.ts'
import { decodeProtocolRequest } from './operation-ir.ts'
import { lowerHeaders } from './operation-args.ts'
import type { ProtocolRequestInput } from './operation-types.ts'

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
function isReadOnlyGraphqlPayload(payload: unknown): boolean {
  let value = payload
  if (typeof value === 'string') {
    value = parseJsonLoose(value)
    // A selection set never opens with a string or list token: such text is a malformed JSON envelope.
    if (value === undefined)
      return !/^\s*(?:\[|\{\s*")/.test(payload as string) && docIsRead(payload as string, null)
  }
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
