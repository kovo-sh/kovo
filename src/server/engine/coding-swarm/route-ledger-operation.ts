/**
 * The route ledger's operation identity: a route template carries its `#protocol-op` suffix, so GraphQL / tRPC / JSON-RPC
 * operations multiplexed on one URL are distinct routes. A bare template names only the transport (or a REST route).
 */
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import type { RouteHop } from './swarm-hop-tap.ts'

/** `template` with the protocol op the host stamped on its tapped hop (`undefined`: no tapped hop, no op). */
export const hopTemplateOf = (template: string, hop: RouteHop | undefined): string =>
  hop === undefined ? template : withOperationSuffix(template, splitOperationSuffix(hop.opId).opId)

/** The `METHOD /template` transport of one `METHOD /template[#protocol-op]` operation. */
export const transportOf = (op: string): string => splitOperationSuffix(op).path

/** Whether two operations share a method, a matching template and the exact protocol op (none only matches none). */
export const sameOperation = (a: string, b: string): boolean =>
  splitOperationSuffix(a).opId === splitOperationSuffix(b).opId && operationMatchesLeadRoute(a, b)
