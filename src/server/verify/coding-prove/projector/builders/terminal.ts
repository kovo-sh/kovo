/**
 * `terminal` custody builder (`layer: verify`, synchronous, zero sends), also the settlement of an unrouted oracle no
 * per-oracle module claims (`prepared-arm-settlement.ts` `settleTerminalArm`): the same-surface revocation mode settles
 * through causal kernel `evaluateCausalProof` (`prove-temporal-revocation-settlement.ts`), a planted
 * v8 round through its persona-bounded causal adapter (`prove-v8-adapter-wiring.ts`), a cross-site browser route
 * through its per-oracle handler over the round's `kovo.crossSite` recordings (`prove-cross-site-settlement.ts`),
 * `economic_conservation` race twins through the live conservation producer (`prove-conservation-producer.ts`), an
 * out-of-band round through its causal verdict (`projector/oob-custody-settlement.ts`), every other round through the
 * kernel's terminal oracle on its receipt rule (`settleFallback`) and `judgeKernelWithKis`. Every host leg those rounds need
 * was already sent (`preparations/terminal.ts`).
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { assertNever } from '../../../../run-status.ts'
import { raceTwinsGapOf, settleEconomicConservation } from '../../prove-conservation-producer.ts'
import type { TemporalRoundAblation } from '../../prove-causal-temporal-producer.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import type { OobCustodyAttestation } from '../../oob/custody-session.ts'
import {
  settleCrossSiteRound,
  type CrossSiteRoundDrain,
} from '../../prove-cross-site-settlement.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { kernelVulnClassOf, oracleModeContractsOf } from '../../prove-oracle-routing.ts'
import { baselineReadbackRejectFactsOf } from '../../prove-readback-shape-diff.ts'
import type { ProofRoundEnvelope } from '../../prove-round-envelope.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { settleTemporalSameSurface } from '../../prove-temporal-revocation-settlement.ts'
import { settleTerminalOracle } from '../../prove-terminal-evidence.ts'
import {
  settlePersonaBoundedRound,
  type PreparedPersonaBounded,
} from '../../prove-v8-adapter-wiring.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'
import { captureRecordedRound } from '../recorded-round-capture.ts'
import { evaluateTerminalCall, terminalCallOf } from '../../../replay/kis-recorded-call-capsules.ts'
import { settleOobCustodyRound } from '../oob-custody-settlement.ts'

/** Which settlement the host prepared the round for; `terminal_receipt`: no richer arm and no OOB custody owns it. */
export type TerminalEvidence =
  | { readonly kind: 'temporal_same_surface'; readonly ablation: TemporalRoundAblation }
  | { readonly kind: 'v8_persona_bounded'; readonly round: PreparedPersonaBounded }
  | { readonly kind: 'cross_site'; readonly drained: CrossSiteRoundDrain }
  | { readonly kind: 'live_conservation' }
  | { readonly kind: 'oob_attestation'; readonly attestation: OobCustodyAttestation }
  | { readonly kind: 'terminal_receipt' }

export const settle: ProjectorSettle<TerminalEvidence> = ({
  core,
  state,
  input,
  prepared,
  envelope,
}) => {
  switch (prepared.kind) {
    case 'temporal_same_surface':
      return settleTemporalSameSurface(core, state, input, prepared.ablation)
    case 'v8_persona_bounded':
      return settlePersonaBoundedRound(core, envelope, prepared.round)
    case 'cross_site':
      return settleCrossSiteRound(core, state, input, prepared.drained)
    case 'live_conservation':
      return settleEconomicConservation(core, state, input)
    case 'oob_attestation':
      return withRejectFacts(
        settleOobCustodyRound(core, envelope, input, prepared.attestation),
        raceTwinsGapOf(input, state),
      )
    case 'terminal_receipt':
      return withRejectFacts(
        settleFallback(core, state, envelope, input),
        raceTwinsGapOf(input, state),
      )
    default:
      return assertNever(prepared, 'TerminalEvidence')
  }
}

/** Settle a round no richer arm owns on the terminal oracle's receipt rule (the script's return value is never read). */
function settleFallback(
  core: ProveHostCore,
  state: RoundState,
  envelope: ProofRoundEnvelope,
  input: ProofScriptInput,
): RoundExecutionResult {
  const probe = roundProbeOf(envelope)
  const evaluateTerminalOracle: ProveHostCore['kernel']['evaluateTerminalOracle'] = (
    factLog,
    pointerRef,
    policy = {},
  ) => {
    const call = { factLog, pointerRef, policy }
    return judgeKernelWithKis(core, {
      family: 'terminal',
      evaluate: () => evaluateTerminalCall(core.kernel, call),
      veto: () => null,
      capture: ({ kind, verdict }) =>
        captureRecordedRound(core, state, {
          oracle: input.oracle,
          mode: input.mode,
          probeId: probe?.exchangeId,
          stands: kind === 'standing',
          call: () => terminalCallOf(call),
          result: verdict.result,
        }),
    }).verdict.verdict
  }
  const deps = {
    kernel: { ...core.kernel, evaluateTerminalOracle },
    evidence: core.evidence,
    runId: core.runId,
    kernelVulnClassOf: (oracle: string) => kernelVulnClassOf(core, oracle),
  }
  const { exchanges } = envelope
  const settled = settleTerminalOracle(deps, input, exchanges, inferPathTemplate(input, envelope))
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  return withRejectFacts(
    settled,
    baselineReadbackRejectFactsOf(settled.reasonCode, exchanges, modes),
  )
}
