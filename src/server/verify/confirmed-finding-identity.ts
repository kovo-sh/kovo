/**
 * ONE confirmed-finding identity for every confirmation path: `FindingSink.confirm` (kernel / matrix / script proofs)
 * and the replay-confirmation binding (`bindConfirmedFindingIdentity`). Both resolve the protocol opId through
 * {@link resolveConfirmedOpId} and hash through {@link confirmedFindingFingerprint}, so a multiplexed operation
 * (`POST /graphql#gql:mutation:x`, Server Action, JSON-RPC method) keys identically on both paths and distinct
 * operations sharing one URL never collapse into one fingerprint / dedup bucket. REST opIds are dropped, so REST
 * fingerprints stay byte-identical to the legacy `(origin, cwe, category, endpoint, method)` key.
 */
import { computeFindingFingerprint } from '../core/dedup/finding-fingerprint.ts'
import { decodeProtocolRequest, type ProtocolRequestInput } from '../protocol/operation-ir.ts'
import { protocolOpIdOf, splitOperationSuffix } from '../protocol/operation-key.ts'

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
  }).hash
}
