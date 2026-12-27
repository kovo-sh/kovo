/**
 * Terminal receipt settlement (`layer: verify`, synchronous, zero sends; the fallback of
 * `projector/builders/terminal.ts`): a round no richer arm owns, and that carries no OOB custody
 * (`projector/oob-custody-settlement.ts`), settles through the kernel's terminal oracle. The script's own return value is
 * never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import { kernelVulnClassOf, type ProveHostCore } from './prove-host-core.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import { baselineReadbackRejectFactsOf } from './prove-readback-shape-diff.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import type { ProofRoundEnvelope } from './prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import { settleTerminalOracle } from './prove-terminal-evidence.ts'

/** Settle a sealed terminal round on its receipt rule; `evaluate` is the `terminal` projector's kernel call. */
export function settleTerminalFallback(
  core: ProveHostCore,
  round: Pick<ProofRoundEnvelope, 'exchanges' | 'probeAdjudication'>,
  input: ProofScriptInput,
  evaluate: BoundKernel['evaluateTerminalOracle'],
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, round)
  const deps = {
    kernel: { ...core.kernel, evaluateTerminalOracle: evaluate },
    evidence: core.evidence,
    runId: core.runId,
    kernelVulnClassOf: (oracle: string) => kernelVulnClassOf(core, oracle),
  }
  const settled = settleTerminalOracle(deps, input, round.exchanges, pathTemplate)
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  return withRejectFacts(
    settled,
    baselineReadbackRejectFactsOf(settled.reasonCode, round.exchanges, modes),
  )
}
