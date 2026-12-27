/**
 * C96 M3 SC-4 settlement tap (`layer: verify`): the prove host core's kernel records every anonymous read evaluation and every
 * causal-proof evaluation a round's settlement phase makes, scoped by async context to that round (concurrent rounds
 * never share a sink; no module-global WeakMap couples them), so the quiet-window dry check
 * (`dryQuiesceEligibilityOf` in `prove-quiet-window.ts`) can re-judge the round's own race-rejected kernel input, and a
 * DB-bracket settlement's `db_row_diff_origin_not_quiesced` outcome is observable on its exact `CausalProofRequest`
 * (DBOP M2). A pure observer: the settlement reads the untouched kernel's verdict object as-is.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type {
  BoundKernel,
  CausalProofFacade,
  CausalProofFacadeResult,
  CausalProofRequest,
} from '../../kernel/index.ts'

type TenancyKernelInput = Parameters<BoundKernel['evaluateAnonymousPrivateRead']>[0]
type TenancyKernelVerdict = ReturnType<BoundKernel['evaluateAnonymousPrivateRead']>

/** One tenancy kernel evaluation a round's settlement made, as the untouched kernel returned it. */
export interface TappedTenancyEvaluation {
  readonly input: TenancyKernelInput
  readonly verdict: TenancyKernelVerdict
}

/** One causal-proof kernel evaluation a round's settlement made: the exact request and the kernel's own result. */
export interface TappedCausalEvaluation {
  readonly request: CausalProofRequest
  readonly result: CausalProofFacadeResult
}

/** One settling round's sinks (filled only inside its {@link tapSettlement} phase). */
export interface SettlementTap {
  readonly tenancy: TappedTenancyEvaluation[]
  readonly causal: TappedCausalEvaluation[]
}

/** A fresh, empty per-round sink. */
export const openSettlementTap = (): SettlementTap => ({ tenancy: [], causal: [] })

/** The settling round's sink (async-context scoped: concurrent rounds never share one). */
const settlementTap = new AsyncLocalStorage<SettlementTap>()

/**
 * C96 M3 SC-4: the host core's kernel with every tenancy and causal-proof evaluation made inside a
 * {@link tapSettlement} phase recorded into that phase's sink (verbatim delegation: the settlement reads the untouched
 * kernel's own verdict object; outside a tapped phase nothing is recorded). Bound once per core (stable identity).
 */
export function tappedSettlementKernel(kernel: BoundKernel): BoundKernel {
  const evaluateAnonymousPrivateRead: BoundKernel['evaluateAnonymousPrivateRead'] = input => {
    const verdict = kernel.evaluateAnonymousPrivateRead(input)
    settlementTap.getStore()?.tenancy.push({ input, verdict })
    return verdict
  }
  // The facade's overloads differ only in the narrower cross-tenant result type: one delegating body serves both.
  const evaluateCausalProof = ((request: CausalProofRequest): CausalProofFacadeResult => {
    const result = kernel.evaluateCausalProof(request)
    settlementTap.getStore()?.causal.push({ request, result })
    return result
  }) as CausalProofFacade
  return { ...kernel, evaluateAnonymousPrivateRead, evaluateCausalProof }
}

/** Run one round's settlement phase with its kernel evaluations recorded into `sink` (the dry checks' input). */
export function tapSettlement<T>(sink: SettlementTap, phase: () => T): T {
  return settlementTap.run(sink, phase)
}

/** Append one committed evaluation's isolated records to the enclosing phase's sink (none open: nothing is recorded). */
export function commitSettlementTap(records: SettlementTap): void {
  const sink = settlementTap.getStore()
  sink?.tenancy.push(...records.tenancy)
  sink?.causal.push(...records.causal)
}

/** The DB-row stage reject a quiet-window replay may clear (a concurrent mutator raced the bracket's seq span). */
export const DB_ROW_QUIESCE_RACE_REJECT = 'db_row_diff_origin_not_quiesced'

/** The round's tapped causal evaluations the kernel rejected as {@link DB_ROW_QUIESCE_RACE_REJECT}, verbatim. */
export function dbRowQuiesceRacesOf(tap: SettlementTap): readonly TappedCausalEvaluation[] {
  return tap.causal.filter(({ result }) => {
    if (result.ok) return false
    const miss = result.unsat
    // The DB-row stage rejects as the `typed_state_delta` primitive miss whose `reason` is its closed code.
    return (
      'kind' in miss &&
      miss.kind === 'primitive' &&
      miss.primitive === 'typed_state_delta' &&
      miss.reason === DB_ROW_QUIESCE_RACE_REJECT
    )
  })
}
