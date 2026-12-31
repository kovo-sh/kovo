/**
 * Duplicate-confirmation host fact (Harness Law 3: a raw host fact, never a cage).
 *
 * The run `FindingSink` canonically dedupes confirmed terminals on `(origin, template, method, cwe)` into ONE persisted
 * row, and the seam kernel port relays that persisted row id as the outcome's `receiptId`. A confirmed proof whose
 * `receiptId` this run already saw is therefore a re-proof of an already-confirmed finding: the outcome is returned
 * unchanged (still confirmed, still persisted, never refused) plus a one-line `duplicate_of_confirmed` hint so the
 * worker sees it is repeating itself. Distinct rows (other routes / classes) never carry the hint.
 *
 * Per-run state: one counter per confirmed persisted row (bounded by the run's confirmed findings), released by
 * `dispose()` at bridge close.
 */
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'

interface ProofScriptKernel {
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
}

export interface ConfirmedDuplicateTracker {
  /** Wrap `kernel.runProofScript` so a repeated confirmed receipt carries the `duplicate_of_confirmed` hint. */
  observeKernel<K extends ProofScriptKernel>(kernel: K): K
  dispose(): void
}

/** The one-line host fact a repeated confirmation carries (`count`: confirmations of this row in the run so far). */
export function duplicateOfConfirmedFact(oracle: string, route: string, count: number): string {
  return `duplicate_of_confirmed: ${oracle} on ${route} was already confirmed earlier in this run (count=${count})`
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
  const annotate = (input: ProofScriptInput, outcome: ProofScriptOutcome): ProofScriptOutcome => {
    const receiptId = outcome.receiptId
    if (!outcome.confirmed || receiptId === undefined || receiptId.length === 0) return outcome
    const n = count(receiptId)
    for (const c of outcome.additionalConfirmations ?? [])
      if (c.receiptId !== undefined) count(c.receiptId)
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
      }
    },
    dispose() {
      confirmations.clear()
    },
  }
}
