/**
 * Canonical GraphQL operation-suffix split (`/graphql#gql:query:x`). Pure, zero I/O.
 */

/** GraphQL operation suffix (`#gql:...`) of a route path, or `''` for plain REST paths. */
export function graphqlOperationSuffixOf(path: string): string {
  const idx = path.indexOf('#gql:')
  return idx < 0 ? '' : path.slice(idx)
}

/** Transport path of a (possibly GraphQL operation-keyed) route path: `/graphql#gql:query:x` -> `/graphql`. */
export function graphqlTransportPathOf(path: string): string {
  const idx = path.indexOf('#gql:')
  return idx < 0 ? path : path.slice(0, idx)
}
