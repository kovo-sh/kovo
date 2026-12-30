/**
 * The GraphQL root fields a repo's schema declares and no path is known to serve (`DeclaredGraphqlSurface.unplaced`), as
 * the `GQL` rows of `kovo-board open`. A schema names no URL, so each row carries the paths the run saw answer a GraphQL
 * request: raw facts to try from (Harness Law 3), never a binding. `board-frontier.ts` imports this, never the reverse.
 */
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalRouteTemplate } from '../../core/url/route-template.ts'
import { paramNamesOf } from '../../protocol/param-name.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { groupUnsentParamNames, parentsOf } from './param-frontier.ts'
import { is2xx } from './unproved-operations.ts'

/** One path that answered a GraphQL request. */
export interface GraphqlEndpoint {
  readonly origin: CanonicalOrigin
  readonly template: CanonicalRouteTemplate
}

export interface UnplacedGraphqlRow extends DeclaredGraphqlRow {
  /** Every path a GraphQL request was answered `2xx` on (`[]`: none seen). Advisory: none is known to serve this field. */
  readonly seenAt: readonly GraphqlEndpoint[]
}

/** The distinct paths a decoded GraphQL request was answered `2xx` on, in ledger order. */
function graphqlEndpointsOf(
  operations: readonly SurfaceOperationRecord[],
): readonly GraphqlEndpoint[] {
  const seen = new Map<string, GraphqlEndpoint>()
  for (const { identity, answers } of operations) {
    const { origin, operation } = identity
    if (!operation.opId.startsWith('gql:') || !answers.some(a => is2xx(a.status))) continue
    seen.set(`${origin} ${operation.template}`, { origin, template: operation.template })
  }
  return [...seen.values()]
}

/** Mutations, then queries, then subscriptions; document order within each. */
export function unplacedGraphqlRowsOf(
  unplaced: readonly DeclaredGraphqlRow[],
  operations: readonly SurfaceOperationRecord[],
): readonly UnplacedGraphqlRow[] {
  if (unplaced.length === 0) return []
  const seenAt = graphqlEndpointsOf(operations)
  return (['mutation', 'query', 'subscription'] as const).flatMap(opType =>
    unplaced.filter(row => row.opType === opType).map(row => ({ ...row, seenAt })),
  )
}

const shortNameOf = ({ opType, field }: Pick<DeclaredGraphqlRow, 'opType' | 'field'>): string =>
  `${opType} ${field}`

/** `mutation updateItem (schema/mutations.graphql:3)`: unique per row, as a file declares a root field once. */
export function unplacedGraphqlNameOf(
  row: Pick<DeclaredGraphqlRow, 'opType' | 'field' | 'declaringFile' | 'line'>,
): string {
  return `${shortNameOf(row)} (${row.declaringFile}:${row.line})`
}

/** The raw facts of a row: where GraphQL was answered, then its arguments, an object named by its fields alone. */
export function unplacedGraphqlCells(row: UnplacedGraphqlRow): readonly string[] {
  const seenAt = row.seenAt.map(({ origin, template }) => `POST ${template} @${origin}`)
  const objects = new Set(row.args.flatMap(arg => [...parentsOf(arg)]))
  const leafArgs = row.args.filter(arg => !objects.has(arg))
  const names = groupUnsentParamNames(paramNamesOf('graphql_arg', leafArgs))
  return [
    `graphqlSeenAt=${seenAt.join(',') || 'none'}`,
    ...(names.length > 0 ? [`unsentParams=${names.join(',')}`] : []),
  ]
}

/** The row `text` names in full, else every row its short `<opType> <field>` names: the caller refuses several. */
export function unplacedGraphqlNamed<T extends UnplacedGraphqlRow>(
  rows: readonly T[],
  text: string,
): readonly T[] {
  const name = text.trim()
  const exact = rows.filter(row => unplacedGraphqlNameOf(row) === name)
  return exact.length > 0 ? exact : rows.filter(row => shortNameOf(row) === name)
}
