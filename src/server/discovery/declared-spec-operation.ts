/**
 * One operation a repo document declares, whichever schema language wrote it, and the ONE template it is spelled with. An
 * OpenAPI route is placed on its declared server (`placeDeclaredRoute`). A GraphQL root field names no URL: until the wire
 * shows which path serves its schema, its transport is `unknown` and it stays attributed to the declaring file, never to a
 * guessed `/graphql`.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { RepoRelativePath } from '../core/path/repo-relative-path.ts'
import type { CanonicalRouteTemplate } from '../core/url/route-template.ts'
import type { PlacedDeclaredRoute } from './graph/world-graph-openapi.ts'
import { routeTemplateOf } from './route-ir/declared-spec-routes.ts'
import type { GraphqlSdlOperation } from './route-ir/graphql-sdl.ts'

export type GraphqlOpType = 'query' | 'mutation' | 'subscription'

export type GraphqlTransportBinding =
  | { readonly kind: 'observed'; readonly path: CanonicalRouteTemplate }
  | { readonly kind: 'unknown'; readonly declaringFile: RepoRelativePath }

export type DeclaredSpecOperation =
  | { readonly kind: 'openapi'; readonly route: PlacedDeclaredRoute }
  | {
      readonly kind: 'graphql_sdl'
      readonly transport: GraphqlTransportBinding
      readonly opType: GraphqlOpType
      readonly field: string
    }

export function graphqlOpTypeOf(type: GraphqlSdlOperation['type']): GraphqlOpType {
  switch (type) {
    case 'Query':
      return 'query'
    case 'Mutation':
      return 'mutation'
    case 'Subscription':
      return 'subscription'
    default:
      return assertNever(type, 'GraphqlSdlOperation type')
  }
}

/** The `#gql:<kind>:<field>` suffix a wire request for exactly this root field is keyed with. */
export const graphqlOperationSuffix = (opType: GraphqlOpType, field: string): string =>
  `#gql:${opType}:${field}`

/**
 * The operation's template as `primary` spells it: a route off `primary` keeps its origin, and a GraphQL operation whose
 * transport is unknown is its bare suffix.
 */
export function declaredTemplateOf(op: DeclaredSpecOperation, primary: string): string {
  switch (op.kind) {
    case 'openapi': {
      const origin = op.route.origin.toLowerCase()
      return `${origin === primary.toLowerCase() ? '' : origin}${routeTemplateOf(op.route.routePath)}`
    }
    case 'graphql_sdl': {
      const path = op.transport.kind === 'observed' ? op.transport.path : ''
      return `${path}${graphqlOperationSuffix(op.opType, op.field)}`
    }
    default:
      return assertNever(op, 'DeclaredSpecOperation')
  }
}
