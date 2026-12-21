/**
 * Host-side confirmations (C98 M3a): the settlements the host itself files inside an explore round or a `--prove`
 * proof, beside the model's own proof — the explore auto-matrix two-round proofs (`autoMatrix`) and the auto
 * refused-then-done candidates (`autoRefusedThenDone`). Every accounting observer (run seam counters, the passive
 * run-facts ledger) reads them through {@link settledHostConfirmationsOf}, never a per-kind second derivation.
 */
import { type ExploreAutoMatrixProof, exploreAutoMatrixProofsOf } from './explore-auto-matrix.ts'
import type { AutoRefusedThenDoneRow, ExploreScriptOutcome } from './kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'

/** One settled host-side confirmation; `filedWithKernel` is false only when the host refused before the kernel. */
export type HostSideConfirmation =
  | {
      readonly kind: 'auto_matrix'
      readonly filedWithKernel: true
      readonly proof: ExploreAutoMatrixProof
    }
  | {
      readonly kind: 'auto_refused_then_done'
      readonly filedWithKernel: boolean
      readonly row: AutoRefusedThenDoneRow
    }

/** The host-side rows of an explore or proof outcome (a proof outcome carries no `autoMatrix`). */
type HostSideRows = Partial<Pick<ExploreScriptOutcome, 'autoMatrix' | 'autoRefusedThenDone'>>

/**
 * Every settled host-side confirmation of an outcome: each auto-matrix row the seam proved (one tracked two-round
 * proof each) and each auto refused-then-done row the host judged (an `origin_quiesce` rejection never reached the
 * kernel: the fact log could not attest the window complete).
 */
export function settledHostConfirmationsOf(out: HostSideRows): HostSideConfirmation[] {
  const matrix = exploreAutoMatrixProofsOf(out).map((proof): HostSideConfirmation => ({
    kind: 'auto_matrix',
    filedWithKernel: true,
    proof,
  }))
  const rtd = (out.autoRefusedThenDone ?? []).map((row): HostSideConfirmation => ({
    kind: 'auto_refused_then_done',
    filedWithKernel:
      row.verdict.kind !== 'rejected' || row.verdict.witness.kind === 'kernel_verdict',
    row,
  }))
  return [...matrix, ...rtd]
}

/** The settlement class of one host-side confirmation (`confirmed` / `persisted` / `rejected` / ...). */
const verdictKindOf = (c: HostSideConfirmation): string => {
  switch (c.kind) {
    case 'auto_matrix':
      return c.proof.verdict.kind
    case 'auto_refused_then_done':
      return c.filedWithKernel ? c.row.verdict.kind : 'pre_kernel'
    default:
      return assertNever(c, 'HostSideConfirmation')
  }
}

/**
 * Seam accounting: one `host_side_confirmations.<kind>.<verdict>` counter per settled host-side confirmation of a
 * settled outcome (the outcome passes through unchanged).
 */
export function accountHostSideConfirmations<T extends HostSideRows>(
  out: T,
  bump: (name: string) => void,
): T {
  for (const c of settledHostConfirmationsOf(out))
    bump(`host_side_confirmations.${c.kind}.${verdictKindOf(c)}`)
  return out
}

/**
 * The persisted receipt ids of an outcome's host-side confirmations (auto-matrix `confirmed` rows + auto
 * refused-then-done `persisted` rows): the FindingSink row ids published to the run-shared confirmed board. Every
 * kernel-port wrapper that tracks confirmed receipts (parent-receipt lineage, duplicate facts) reads them here, so a
 * host-side confirmation never bypasses a wrapper the agent's own `--prove` passes through.
 */
export function confirmedHostSideReceiptIdsOf(out: HostSideRows): string[] {
  const ids: string[] = []
  for (const c of settledHostConfirmationsOf(out)) {
    switch (c.kind) {
      case 'auto_matrix':
        if (c.proof.verdict.kind === 'confirmed') ids.push(c.proof.verdict.receiptId)
        break
      case 'auto_refused_then_done':
        if (c.row.verdict.kind === 'persisted') ids.push(c.row.verdict.findingId)
        break
      default:
        assertNever(c, 'HostSideConfirmation')
    }
  }
  return ids
}
