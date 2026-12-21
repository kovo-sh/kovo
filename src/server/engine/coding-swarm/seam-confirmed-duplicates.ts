/**
 * Duplicate-confirmation host fact (Harness Law 3: a raw host fact, never a cage).
 *
 * The run `FindingSink` canonically dedupes confirmed terminals on `(origin, template, method, cwe)` into ONE persisted
 * row, and the seam kernel port relays that persisted row id as the outcome's `receiptId`. A confirmed proof whose
 * `receiptId` this run already saw is therefore a re-proof of an already-confirmed finding: the outcome is returned
 * unchanged (still confirmed, still persisted, never refused) plus a one-line `duplicate_of_confirmed` hint so the
 * worker sees it is repeating itself and can pivot. Distinct rows (other routes / classes) never carry the hint.
 *
 * Per-run state: one counter per confirmed persisted row (bounded by the run's confirmed findings), released by
 * `dispose()` at bridge close.
 */
import { confirmedHostSideReceiptIdsOf } from '../../core/ports/host-side-confirmations.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'

interface ProofScriptKernel {
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
  runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome>
}

export interface ConfirmedDuplicateTracker {
  /**
   * Wrap `kernel.runProofScript` so a repeated confirmed receipt carries the `duplicate_of_confirmed` hint; host-side
   * confirmations (explore auto-matrix + auto refused-then-done rows) count toward the same per-row tally.
   */
  observeKernel<K extends ProofScriptKernel>(kernel: K): K
  dispose(): void
}

/** The one-line host fact a repeated confirmation carries (`count`: confirmations of this row in the run so far). */
export function duplicateOfConfirmedFact(oracle: string, route: string, count: number): string {
  return (
    `duplicate_of_confirmed: ${oracle} on ${route} was already confirmed earlier in this run (count=${count}); ` +
    'pivot to an unconfirmed route or oracle class'
  )
}

export function createConfirmedDuplicateTracker(
  bump: (name: string) => void,
): ConfirmedDuplicateTracker {
  // kovo-cap: physical: one entry per persisted confirmed finding row of the run, cleared at bridge close.
  const confirmations = new Map<string, number>()
  const count = (receiptId: string): number => {
    const n = (confirmations.get(receiptId) ?? 0) + 1
    confirmations.set(receiptId, n)
    return n
  }
  // Host-side rows carry no per-row hint channel: they are tallied (and counted when repeated) only.
  const tallyHostSide = (out: Parameters<typeof confirmedHostSideReceiptIdsOf>[0]): void => {
    for (const id of confirmedHostSideReceiptIdsOf(out))
      if (count(id) > 1) bump('kernel.confirmed_duplicate_of_confirmed.host_side')
  }
  const annotate = (input: ProofScriptInput, outcome: ProofScriptOutcome): ProofScriptOutcome => {
    tallyHostSide(outcome)
    const receiptId = outcome.receiptId
    if (!outcome.confirmed || receiptId === undefined || receiptId.length === 0) return outcome
    const n = count(receiptId)
    if (n === 1) return outcome
    bump('kernel.confirmed_duplicate_of_confirmed')
    const route = outcome.pathTemplate ?? input.opId ?? input.targetPath ?? `receipt ${receiptId}`
    const fact = duplicateOfConfirmedFact(outcome.oracle || input.oracle, route, n)
    return { ...outcome, hint: outcome.hint ? `${outcome.hint}\n${fact}` : fact }
  }
  return {
    observeKernel(kernel) {
      return {
        ...kernel,
        async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
          return annotate(input, await kernel.runProofScript(input))
        },
        async runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome> {
          const out = await kernel.runExploreScript(input)
          tallyHostSide(out)
          return out
        },
      }
    },
    dispose() {
      confirmations.clear()
    },
  }
}
