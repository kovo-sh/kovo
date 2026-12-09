/**
 * R305-GRANT-01 run-wide grant threading (layer `verify`): projects the run-wide exchanges the host recorded before a
 * proof (sibling workers included) into the kernel's `priorRunGrants`. Only proof exchanges (same broker id, already in
 * the kernel transcript) and unattributed exchanges are dropped here; the confirmation kernel alone decides which entries
 * are effective grants issued by an owner-tenant persona other than the prober (`priorRunGrantVeto`).
 */
import type { RecordedRequestExchange } from '../compiler/trace-proof-compiler-types.ts'

export function priorRunGrantCandidates<T>(
  prior: readonly RecordedRequestExchange[] | undefined,
  proof: readonly { readonly exchangeId: string }[],
  toKernel: (ex: RecordedRequestExchange, seq: number) => T,
): { readonly priorRunGrants: readonly T[] } {
  if (!prior || prior.length === 0) return { priorRunGrants: [] }
  const proofIds = new Set(proof.map(ex => ex.exchangeId))
  const kept = prior.filter(ex => !proofIds.has(ex.exchangeId) && Boolean(ex.persona?.trim()))
  return { priorRunGrants: kept.map((ex, idx) => toKernel(ex, idx + 1)) }
}
