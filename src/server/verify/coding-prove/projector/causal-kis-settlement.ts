/**
 * DJBLH W1-A1 causal KIS settlement (`layer: verify`): the ONE settle hook every `evaluateCausalProof` family's
 * `oracles/<family>.projector.ts` shares. A projected `CausalProofRequest` (its ledger and cited arm ids placed by the
 * exchange-id builder, every nested citation sealed host custody) goes to the untouched kernel facade verbatim, and
 * its Kernel-Input Snapshot is captured by the existing causal codec (`captureCausalProofSnapshot`). A discharge relays
 * the kernel-minted verdict; a miss relays the kernel's own typed miss beside `confirmed: false`.
 */
import type { BoundKernel, CausalProofRequest } from '../../../kernel/index.ts'
import { captureCausalProofSnapshot } from '../../replay/kernel-input-snapshot.ts'
import type { KernelSettlement, ProjectionMeta } from './universal-fact-projector.ts'

/** Settle one projected causal request through `kernel.evaluateCausalProof` and capture its causal KIS. */
export function settleCausalProofKis(
  request: CausalProofRequest,
  kernel: BoundKernel,
  meta: ProjectionMeta,
): KernelSettlement {
  const result = kernel.evaluateCausalProof(request)
  return {
    kind: 'kis',
    snapshot: captureCausalProofSnapshot(request, result, meta),
    verdict: result.ok ? result.verdict : { ...result, confirmed: false },
  }
}
