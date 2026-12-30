/**
 * The parameter names one request sent, per operation: query and body names apart, and GraphQL arguments by schema path.
 * It reads through the protocol codecs but not their `argSlots`, which merge the planes and stop at a slot bound. A
 * nested field of a REST body is named by its path (`meta.source`), as a spec declares it. No value leaves this module. Pure: zero I/O.
 */
import { assertNever } from '../../shared/run-status.ts'
import { parseGraphqlRequestView } from './codecs/graphql.ts'
import { decodeRestRequest } from './codecs/rest.ts'
import { graphqlRootArgsOf, jsonLeafPathsOf, UNREAD_PARAMS } from './graphql-root-args.ts'
import { toRequestView } from './operation-args.ts'
import type { ProtocolRequestInput, ProtocolRequestView } from './operation-types.ts'
import { paramNamesOf, type SentParams } from './param-name.ts'
import { isRecord } from './wire-error.ts'
import { queryPlaneOf } from './wire-payload.ts'

export type { ParamName, ParamPlane, SentParams } from './param-name.ts'

// @syntactic-regex: wire-grammar GraphQL-over-HTTP §5 request parameters — envelope member names, not a semantic wordlist
const GRAPHQL_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'query',
  'operationName',
  'variables',
  'extensions',
])

const fieldPathsOf = (fields: Readonly<Record<string, unknown>>): string[] =>
  Object.entries(fields).flatMap(([name, value]) => jsonLeafPathsOf(name, value))

/** The field paths of a REST body, and whether all of it was read. */
function bodyFieldsOf(view: ProtocolRequestView): {
  readonly names: readonly string[]
  readonly unread: boolean
} {
  // Decoded beside an empty query, `args` holds the body's own fields alone.
  const { args, bodyRead } = decodeRestRequest({ ...view, query: queryPlaneOf('exact', []) })
  switch (bodyRead.kind) {
    case 'none':
      return { names: [], unread: false }
    case 'fields':
      return { names: fieldPathsOf(args), unread: false }
    case 'document': {
      const items = Array.isArray(bodyRead.value) ? bodyRead.value : []
      return { names: items.filter(isRecord).flatMap(fieldPathsOf), unread: false }
    }
    case 'unread':
      return { names: fieldPathsOf(args), unread: true }
    default:
      return assertNever(bodyRead, 'RestBodyRead')
  }
}

/** The parameter names `req` sent: one entry for a REST request, one per root field call for a GraphQL one. */
export function sentParamsOf(req: ProtocolRequestInput): readonly SentParams[] {
  const view = toRequestView(req)
  const queryNames = view.query.pairs.map(([name]) => name)
  const isUnseen = view.query.kind === 'unseen_target'
  const graphql = parseGraphqlRequestView(view)
  if (graphql === null) {
    const body = bodyFieldsOf(view)
    const names = [...paramNamesOf('query', queryNames), ...paramNamesOf('body', body.names)]
    return [{ rootField: null, names, unread: body.unread || isUnseen }]
  }
  // A repeated JSON key has two readings, and a server may run either document.
  const isAmbiguous =
    graphql.conflict || graphql.overflow || isUnseen || view.body.kind === 'json_duplicate_key'
  const calls = isAmbiguous
    ? [UNREAD_PARAMS]
    : graphql.pairs.flatMap(({ env, truncated }) =>
        truncated || env.query === undefined
          ? [UNREAD_PARAMS]
          : graphqlRootArgsOf(env.query, env.variables, env.operationName ?? null),
      )
  const beside = paramNamesOf(
    'query',
    queryNames.filter(name => !GRAPHQL_ENVELOPE_KEYS.has(name)),
  )
  return beside.length === 0 ? calls : [...calls, { rootField: null, names: beside, unread: false }]
}
