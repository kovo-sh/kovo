/**
 * Single-operation identity + path-template slot grammar, shared by the RBAC premise route binding
 * (`rbac-premise-helpers.ts`) and the clean-wire refusal (`clean-wire-refusal.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { operationKeySuffixOf } from '../../protocol/operation-key-serializer.ts'

// @syntactic-regex: path-template slot name grammar (`\w+`)
const isWordToken = (s: string): boolean => /^\w+$/.test(s)
/** A path-template slot segment: `*`, `:name` or `{name}`. */
export const isSlotSegment = (s: string): boolean =>
  s === '*' ||
  (s.length > 1 && s.startsWith(':') && isWordToken(s.slice(1))) ||
  (s.length > 2 && s.startsWith('{') && s.endsWith('}') && isWordToken(s.slice(1, -1)))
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
