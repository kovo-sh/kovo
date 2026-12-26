/**
 * Terminal / OOB settlement (`layer: verify`, synchronous, zero sends; the fallback of
 * `projector/builders/terminal.ts`): a round no richer arm owns settles through the kernel's terminal oracle, after the
 * host's OOB custody attestation (with host arms; a confirmed one is the causal kernel's verdict, relayed as is) and the auth-contract causal ablation replays its preparation sent
 * (`preparations/terminal.ts`). The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import { oobRoundDrainReject } from './oob/custody-session.ts'
import { withCausalUnsat } from './causal/producer-kit.ts'
import { kernelVulnClassOf, type ProveHostCore } from './prove-host-core.ts'
import { OOB_MINT_USAGE } from './oob/carrier-mint.ts'
import { type ProveOobRoundAttestation } from './oob/custody-session.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import { baselineReadbackRejectFactsOf } from './prove-readback-shape-diff.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { withSettledProbe } from './prove-receipt-probe.ts'
import type { ProofRoundEnvelope } from './prove-round-envelope.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import { confirmedSettlement } from './settlement-result.ts'
import { machineCode, rejectedSettlement, settleTerminalOracle } from './prove-terminal-evidence.ts'

/**
 * A rejected OOB custody attestation as the round's settlement. A kernel causal miss relays its typed UNSAT (an
 * obligation diff with its arm citations, or a primitive miss) verbatim onto the rejection, so it reaches the
 * structured rejection facts (`witness.kind: 'obligation' | 'primitive'`) instead of surviving only as hint prose; a
 * host gate, an unarmed round or a family gate miss carries neither.
 */
export function oobCustodyRejection(
  pathTemplate: string | undefined,
  oob: Extract<ProveOobRoundAttestation, { readonly kind: 'rejected' }>,
): RoundExecutionResult {
  const reasonCode = machineCode('oob_custody_rejected', oob.reasonCode)
  const rejection = rejectedSettlement(pathTemplate, reasonCode, oob.hint, 'oob_custody')
  const w = oob.witness
  return w.kind === 'settled' && !w.result.ok
    ? withCausalUnsat(rejection, w.result.unsat)
    : rejection
}

/** The causal kernel's OOB confirmation as the round's settlement, citing the exchanges and broker events it rests on. */
function oobConfirmation(
  pathTemplate: string | undefined,
  oracle: string,
  round: Pick<ProofRoundEnvelope, 'exchanges'>,
  { confirmation, oobEventIds }: Extract<ProveOobRoundAttestation, { readonly kind: 'attested' }>,
): RoundExecutionResult {
  const { witness, judgedExchangeIds, probeExchangeId } = confirmation
  const exchangeIds = round.exchanges
    .map(e => e.exchangeId)
    .filter(id => judgedExchangeIds.has(id))
  const receipt = { oracle, exchangeIds, oobEventIds: [...oobEventIds] }
  return withSettledProbe(
    confirmedSettlement(witness, pathTemplate, 'confirmed', receipt),
    probeExchangeId,
  )
}

/** Settle a sealed terminal round over its prepared OOB attestation; `evaluate` is the `terminal` projector's kernel call. */
export function settleTerminalFallback(
  core: ProveHostCore,
  round: Pick<ProofRoundEnvelope, 'exchanges' | 'probeAdjudication'>,
  input: ProofScriptInput,
  oob: ProveOobRoundAttestation,
  evaluate: BoundKernel['evaluateTerminalOracle'],
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, round)
  if (oob.kind === 'drain_rejected') {
    const [code, hint] = oobRoundDrainReject(oob.witness)
    const reasonCode = machineCode('oob_custody_rejected', code)
    return rejectedSettlement(pathTemplate, reasonCode, `${hint} ${OOB_MINT_USAGE}`, 'oob_custody')
  }
  if (oob.kind === 'rejected') return oobCustodyRejection(pathTemplate, oob)
  if (oob.kind === 'attested') {
    core.onCounter?.('coding_prove.oob.causal_direct_settled')
    return oobConfirmation(pathTemplate, input.oracle, round, oob)
  }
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
