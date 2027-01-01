/**
 * ONE confirmed-finding identity for every confirmation path: `FindingSink.confirm` (kernel / matrix / script proofs)
 * and the replay-confirmation binding (`bindConfirmedFindingIdentity`). Both resolve the protocol opId through
 * {@link resolveConfirmedOpId} and hash through {@link confirmedFindingFingerprint}, so a multiplexed operation
 * (`POST /graphql#gql:mutation:x`, Server Action, JSON-RPC method) keys identically on both paths and distinct
 * operations sharing one URL never collapse into one fingerprint / dedup bucket. REST opIds are dropped, so REST
 * fingerprints stay byte-identical to the legacy `(origin, cwe, category, endpoint, method)` key, extended only by a
 * host-attested mutated input ({@link MutationIdentity}), so two injectable parameters of one route stay two findings,
 * and by the pairs that chose the handler (`confirmedDispatchOf`), so two actions of one script do too.
 */
import {
  computeFindingFingerprint,
  type MutatedInput,
  type MutationIdentity,
} from '../core/dedup/finding-fingerprint.ts'
import { decodeProtocolRequest, type ProtocolRequestInput } from '../protocol/operation-ir.ts'
import { protocolOpIdOf, splitOperationSuffix } from '../protocol/operation-key.ts'
import { assertNever } from '../../shared/run-status.ts'

export interface ConfirmedOpIdSource {
  /** Producer-declared protocol opId (already decoded upstream). Wins when protocol shaped. */
  readonly opId?: string | null | undefined
  /** Endpoint / route template; a protocol `#<opId>` suffix on it is honoured next. */
  readonly endpoint?: string | null | undefined
  /** Candidate confirmed requests (most authoritative first), decoded with the shared Operation IR decoder. */
  readonly requests?: readonly ProtocolRequestInput[] | undefined
}

/**
 * Protocol opId of a confirmed operation: declared opId, else endpoint `#<opId>` suffix, else the first candidate
 * request that decodes to a protocol operation; else `''` (REST).
 */
export function resolveConfirmedOpId(source: ConfirmedOpIdSource): string {
  const declared =
    protocolOpIdOf(source.opId) || protocolOpIdOf(splitOperationSuffix(source.endpoint).opId)
  if (declared) return declared
  for (const request of source.requests ?? []) {
    const decoded = protocolOpIdOf(decodeProtocolRequest(request).opId)
    if (decoded) return decoded
  }
  return ''
}

export interface ConfirmedFindingIdentityInput {
  readonly origin: string
  readonly cwe?: string | undefined
  readonly category?: string | null | undefined
  readonly endpoint: string
  readonly method: string | null
  /** Resolved protocol opId ({@link resolveConfirmedOpId}); `''` for REST. */
  readonly opId: string
  /** The pairs that chose the handler (`confirmedDispatchOf`); `''`: none. */
  readonly dispatch: string
  /** What the proof mutated; every arm but `input` hashes to the operation-wide key. */
  readonly mutation: MutationIdentity
}

function mutatedInputOf(mutation: MutationIdentity): MutatedInput | null {
  switch (mutation.kind) {
    case 'input':
      return mutation.input
    case 'whole_operation':
    case 'unrecorded':
      return null
    default:
      return assertNever(mutation)
  }
}

/** The fingerprint hash a confirmed finding row persists (dedup / supersede / SARIF partial fingerprint key). */
export function confirmedFindingFingerprint(input: ConfirmedFindingIdentityInput): string {
  return computeFindingFingerprint({
    origin: input.origin,
    ...(input.cwe !== undefined ? { cwe: input.cwe } : {}),
    ...(input.category !== undefined ? { category: input.category } : {}),
    endpoint: input.endpoint,
    method: input.method,
    ...(input.opId ? { opId: input.opId } : {}),
    dispatch: input.dispatch,
    mutated: mutatedInputOf(input.mutation),
  }).hash
}
