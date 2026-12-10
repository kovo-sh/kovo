/**
 * Hosted `KovoScanRuntime` kernel port: the `kernel.prove` / proof-script / explore-script facade over the public
 * confirmation kernel (single-hop settlement lives in `verify/coding-prove/prove-single-hop.ts`; never mints verdicts).
 * Extracted from `kovo-scan-runtime-adapter.ts`.
 */
import type { ProofScriptOutcome } from '../core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { BoundKernel } from '../kernel/index.ts'
import type { CodingProveHost } from '../verify/coding-prove/index.ts'
import { settleSingleHopProve } from '../verify/coding-prove/prove-single-hop.ts'
import type { HostedKovoScanRuntime } from './kovo-scan-runtime-adapter.ts'

export function createRuntimeKernelPort(deps: {
  readonly runId: string
  readonly origin: string
  readonly factLog: HostFactLog
  readonly recordedIds: ReadonlySet<string>
  readonly kernel: BoundKernel
  readonly proveHost: CodingProveHost
  /** Coverage tap on the FINAL script verdict (the prove host's own 2-round settlement). */
  readonly onOutcome: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  readonly bump: (name: string, delta?: number) => void
}): HostedKovoScanRuntime['kernel'] {
  const { runId, origin, factLog, recordedIds, kernel, proveHost, bump } = deps
  return {
    listOracles: () => proveHost.listOracles(),
    runProofScript: async input => {
      // Static dry run: no round, no verdict, no coverage tap.
      if (input.dryRun === true) return proveHost.runProofScript(input, { dryRun: true })
      bump('kernel.prove_calls')
      // The host settles directly, bypassing the public prove() counter path.
      const { outcome, probeExchangeId } = await proveHost.runProofScriptDecisive(input)
      deps.onOutcome(outcome, probeExchangeId)
      bump(
        outcome.confirmed
          ? 'kernel.confirmed'
          : `kernel.rejected.${outcome.reasonCode ?? 'kernel_rejected'}`,
      )
      return outcome
    },
    // Zero-custody explore round (`kovo.round === 0`): never settles, never reaches the kernel or a finding.
    runExploreScript: input => proveHost.runExploreScript(input),
    async prove(input) {
      bump('kernel.prove_calls')
      // The shared single-hop primitive (seam parity); the hosted runtime relays its verdict and never persists.
      const settled = settleSingleHopProve(
        { runId, origin, factLog, kernel, isRecorded: id => recordedIds.has(id) },
        input,
      )
      bump(
        settled.kind === 'confirmed'
          ? 'kernel.confirmed'
          : `kernel.rejected.${settled.result.reasonCode}`,
      )
      return settled.result
    },
  }
}
