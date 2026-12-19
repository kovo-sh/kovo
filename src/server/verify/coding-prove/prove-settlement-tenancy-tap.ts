/**
 * C96 M3 SC-4 settlement tenancy tap (`layer: verify`): the prove host core's kernel records every tenancy evaluation a
 * round's settlement phase makes, scoped by async context to that round, so the quiet-window dry check
 * (`dryQuiesceEligibilityOf` in `prove-quiet-window.ts`) can re-judge the round's own race-rejected kernel input. A pure
 * observer: the settlement reads the untouched kernel's verdict object as-is.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { BoundKernel } from '../../kernel/index.ts'

type TenancyKernelInput = Parameters<BoundKernel['evaluateTenancyCanary']>[0]
type TenancyKernelVerdict = ReturnType<BoundKernel['evaluateTenancyCanary']>

/** One tenancy kernel evaluation a round's settlement made, as the untouched kernel returned it. */
export interface TappedTenancyEvaluation {
  readonly input: TenancyKernelInput
  readonly verdict: TenancyKernelVerdict
}

/** The settling round's tenancy evaluation sink (async-context scoped: concurrent rounds never share one). */
const settlementTenancyTap = new AsyncLocalStorage<TappedTenancyEvaluation[]>()

/**
 * C96 M3 SC-4: the host core's kernel with every tenancy evaluation made inside a {@link tapSettlementTenancy} phase
 * recorded into that phase's sink (verbatim delegation: the settlement reads the untouched kernel's own verdict object;
 * outside a tapped phase nothing is recorded). Bound once per core, so the core keeps its identity.
 */
export function tappedSettlementKernel(kernel: BoundKernel): BoundKernel {
  const evaluateTenancyCanary: BoundKernel['evaluateTenancyCanary'] = input => {
    const verdict = kernel.evaluateTenancyCanary(input)
    settlementTenancyTap.getStore()?.push({ input, verdict })
    return verdict
  }
  return { ...kernel, evaluateTenancyCanary }
}

/** Run one round's settlement phase with its tenancy evaluations recorded into `sink` (the dry check's input). */
export function tapSettlementTenancy<T>(sink: TappedTenancyEvaluation[], phase: () => T): T {
  return settlementTenancyTap.run(sink, phase)
}
