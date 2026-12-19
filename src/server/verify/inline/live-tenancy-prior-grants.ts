/**
 * R305-GRANT-01 run-wide grant threading (layer `verify`): projects the run-wide exchanges the host recorded before a
 * proof (sibling workers included) into the kernel's `priorRunGrants`. Only proof exchanges (same broker id, already in
 * the kernel transcript) are dropped here; the confirmation kernel alone decides which entries are effective grants issued
 * by an owner-tenant persona other than the prober (`priorRunGrantVeto`). FIX-C10V8-PRIOR-GRANTS-PUBLIC-MAXAGE0: persona-less
 * (anonymous, e.g. the Phase-0 `GET /`) replay-safe reads stay, projected with `actorPersona: null`, so the kernel's
 * `publicBeforeIssue` sees tokens an unauthenticated response rendered before any issuer acted. A persona-less unsafe-method
 * hop is no public render and drops as before: e.g. the host's credentialless replay of an earlier round's write probe,
 * which carries that round's own mutation canary and would read as a redeemer of it in the next round.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'

export function priorRunGrantCandidates<T>(
  prior: readonly RecordedRequestExchange[] | undefined,
  proof: readonly { readonly exchangeId: string }[],
  toKernel: (ex: RecordedRequestExchange, seq: number) => T,
): { readonly priorRunGrants: readonly T[] } {
  if (!prior || prior.length === 0) return { priorRunGrants: [] }
  const proofIds = new Set(proof.map(ex => ex.exchangeId))
  // A blank persona label is anonymous too: it reaches the projection with no persona (never a directory lookup).
  const kept = prior
    .filter(ex => !proofIds.has(ex.exchangeId))
    .filter(ex => Boolean(ex.persona?.trim()) || isReplaySafeReadMethod(ex.method))
    .map(({ persona, ...rest }): RecordedRequestExchange =>
      persona?.trim() ? { ...rest, persona } : rest,
    )
  return { priorRunGrants: kept.map((ex, idx) => toKernel(ex, idx + 1)) }
}
