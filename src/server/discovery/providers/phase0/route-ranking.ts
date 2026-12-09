import type { StaticExtractedRoute } from './types.ts'
import { mintOperationKey } from '../../../protocol/operation-key.ts'

/**
 * Canonical operation identity of a static route (`METHOD /path`, `POST /graphql#gql:query:x`,
 * `POST /settings#next-action:<id>`): multiplexed RPC operations sharing one transport path stay distinct.
 */
export function routeKey(route: Pick<StaticExtractedRoute, 'method' | 'pathTemplate'>): string {
  return mintOperationKey({ method: route.method, endpoint: route.pathTemplate })
}
