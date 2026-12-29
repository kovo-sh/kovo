/**
 * NON-KERNEL per-call view of a decoded operation (approval leases, investigator hints, role witnesses, wire rows), read
 * off the closed {@link DecodedOperation} union. Split from `operation-ir.ts` like `investigator-status.ts`, so callers
 * outside `src/server/protocol/` never import `./codecs/*` (`scripts/static-invariants/no-direct-codec-imports.mts`).
 */
import { assertNever } from '../../shared/run-status.ts'
import { rpcCallOpId, wireOpId } from './codecs/jsonrpc.ts'
import type { DecodedOperation } from './operation-types.ts'

export { correlateJsonRpcBatch } from './codecs/jsonrpc.ts'

/** The opId of a WebSocket conversation that sent no message: its upgrade request alone. */
export const WS_HANDSHAKE_OP_ID: string = wireOpId.handshake

/** Whether the request carries a batch envelope, so it is never one operation's witness. */
export function operationIsBatch(op: DecodedOperation): boolean {
  switch (op.transport) {
    case 'graphql':
    case 'trpc':
    case 'jsonrpc':
    case 'socketio':
      return op.isBatch
    case 'ws':
      return op.framing.kind === 'jsonrpc_ws' && op.framing.batchIntegrity !== 'single'
    case 'rest':
    case 'next-action':
      return false
    default:
      return assertNever(op)
  }
}

/** The op id of every call the request carries, in wire order; a request that is no batch names itself. */
export function operationCallIds(op: DecodedOperation): readonly string[] {
  switch (op.transport) {
    case 'graphql':
    case 'trpc':
    case 'socketio':
      return op.subOperations
    case 'jsonrpc':
      return op.isBatch ? op.calls.map(rpcCallOpId) : [op.opId]
    case 'ws':
      return op.framing.kind === 'jsonrpc_ws' && op.framing.batchIntegrity !== 'single'
        ? op.framing.calls.map(rpcCallOpId)
        : [op.opId]
    case 'rest':
    case 'next-action':
      return [op.opId]
    default:
      return assertNever(op)
  }
}
