/**
 * Single-operation identity, shared by the RBAC premise route binding
 * (`rbac-premise-helpers.ts`) and the clean-wire refusal (`clean-wire-refusal.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { operationKeySuffixOf } from '../../protocol/operation-key-serializer.ts'

/** Track 4B: an exchange's decoded operation identity (a `FactExchange` satisfies it). */
interface OperationIdentity {
  readonly transport: string
  readonly opId: string
  readonly isBatch: boolean
}
/**
 * Track 4B: one decoded operation addressed by its own `METHOD /path` key: a non-empty `opId` the canonical key elides
 * (`operationKeySuffixOf === ''`: REST, or a path-encoded procedure), never a batch. Multiplexed `#opId` keys (GraphQL,
 * JSON-RPC, framed transports) and the oversized-body sentinel never qualify.
 */
export const isSingleOperation = (op: OperationIdentity): boolean =>
  op.opId !== '' && operationKeySuffixOf(op.transport, op.opId) === '' && !op.isBatch
