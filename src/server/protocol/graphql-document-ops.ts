/** SL2-04 SL2-04: the ONE GraphQL operation-kind view for the boundary and oracle planes (token parser, not regex). */
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import { parseGraphqlDocument } from './codecs/graphql.ts'
import { isRecord, parseJsonLoose } from './codecs/rest.ts'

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
export function isReadOnlyGraphqlPayload(payload: unknown): boolean {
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
 * Root field names (aliases and inline fragments seen through, fragment spreads resolved) of every `mutation`
 * operation; `null` when the document does not parse (callers fail closed).
 */
export function graphqlMutationRootFields(query: string): string[] | null {
  const doc = parseGraphqlExecutableDocument(query, null)
  if (!doc.ok) return null
  return doc.operations.flatMap(op =>
    op.type === 'mutation' ? op.rootSelections.map(sel => sel.field) : [],
  )
}
