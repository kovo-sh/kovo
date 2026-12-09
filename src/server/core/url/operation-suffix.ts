/**
 * Canonical multiplexed-operation suffix extraction (`#gql:…`, `#trpc:…`, `#next-action:…`).
 * Pure, zero I/O.
 */
const OPERATION_SUFFIX_RE = /#(?:gql|trpc|next-action):[^\s#?]+/

/** Protocol operation suffix (`#gql:…` / `#trpc:…` / `#next-action:…`) of a route template, or `''` for plain REST. */
export function operationSuffixOfTemplate(path: string): string {
  return OPERATION_SUFFIX_RE.exec(path)?.[0] ?? ''
}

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
