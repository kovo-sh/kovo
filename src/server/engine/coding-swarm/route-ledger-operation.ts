/**
 * The route ledger's operation identity: a route template carries its `#protocol-op` suffix, so GraphQL / tRPC / JSON-RPC
 * operations multiplexed on one URL are distinct routes, and a front-controller `POST` carries its dispatch query
 * (`dispatchQueryOf`). A bare template names only the transport (or a REST route).
 */
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import type { RouteHop } from './swarm-hop-tap.ts'

/** The `?dispatch` query of one operation or template (`''`: none). */
function dispatchIn(op: string): string {
  const { path } = splitOperationSuffix(op)
  const at = path.indexOf('?')
  return at < 0 ? '' : path.slice(at)
}

/** `template` with the dispatch query and protocol op the host stamped on its tapped hop (`undefined`: neither). */
export const hopTemplateOf = (template: string, hop: RouteHop | undefined): string =>
  hop === undefined
    ? template
    : withOperationSuffix(`${template}${dispatchIn(hop.opId)}`, splitOperationSuffix(hop.opId).opId)

/** The `METHOD /template` transport of one `METHOD /template[?dispatch][#protocol-op]` operation. */
export const transportOf = (op: string): string => splitOperationSuffix(op).path.split('?', 1)[0]!

/** `METHOD /shape` of one `METHOD /template` key (every id placeholder syntax folds to `{id}`). */
export function routeShapeKeyOf(op: string): string {
  const at = op.indexOf(' ')
  return `${op.slice(0, at)} ${normalizeRouteShape(op.slice(at + 1))}`
}

/** `METHOD /shape[?dispatch][#protocol-op]`: `routeShapeKeyOf` with the operation multiplexed on the transport kept. */
export const operationShapeKeyOf = (op: string): string =>
  withOperationSuffix(`${routeShapeKeyOf(op)}${dispatchIn(op)}`, splitOperationSuffix(op).opId)

/** Whether two operations share a method, a matching template and the exact dispatch + protocol op (none matches none). */
export const sameOperation = (a: string, b: string): boolean =>
  splitOperationSuffix(a).opId === splitOperationSuffix(b).opId &&
  dispatchIn(a) === dispatchIn(b) &&
  operationMatchesLeadRoute(a, b)
