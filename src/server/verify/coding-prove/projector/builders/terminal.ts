/**
 * `terminal` custody builder (`layer: verify`, synchronous, zero sends), also the settlement of an unrouted oracle no
 * per-oracle module claims (`prepared-arm-settlement.ts` `settleTerminalArm`): the same-surface revocation mode settles
 * through causal kernel `evaluateCausalProof` (`prove-temporal-revocation-settlement.ts`), a cross-site browser route
 * through its per-oracle handler over the round's `kovo.crossSite` recordings (`prove-cross-site-settlement.ts`),
 * `economic_conservation` race twins through the live conservation producer (`prove-conservation-producer.ts`), every
 * other round through the terminal / OOB fallback (`prove-terminal-settlement.ts`) and `judgeKernelWithKis`. Every
 * host leg those rounds need was already sent (`preparations/terminal.ts`).
 */
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import {
  settleEconomicConservation,
  settlesLiveConservation,
} from '../../prove-conservation-producer.ts'
import { settleCrossSiteRound, settlesCrossSite } from '../../prove-cross-site-settlement.ts'
import { roundProbeOf } from '../../prove-round-state.ts'
import {
  settlesTemporalSameSurface,
  settleTemporalSameSurface,
} from '../../prove-temporal-revocation-settlement.ts'
import { settleTerminalFallback } from '../../prove-terminal-settlement.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

export const settle: ProjectorSettle = ({ core, state, input, prepared, envelope }) => {
  if (settlesTemporalSameSurface(input)) return settleTemporalSameSurface(core, state, input)
  if (settlesCrossSite(input)) return settleCrossSiteRound(core, state, input)
  if (settlesLiveConservation(input, state)) return settleEconomicConservation(core, state, input)
  if (prepared.kind !== 'oob_attestation')
    throw new Error(`terminal settled without its OOB attestation (${prepared.kind})`)
  const probe = roundProbeOf(envelope)
  return settleTerminalFallback(
    core,
    envelope,
    input,
    prepared.attestation,
    (factLog, pointerRef, policyContext = {}) =>
      judgeKernelWithKis(core, {
        family: 'terminal',
        evaluate: () => core.kernel.evaluateTerminalOracle(factLog, pointerRef, policyContext),
        veto: () => null,
        capture: () => ({ kind: 'direct', probeIds: probe ? [probe.exchangeId] : [] }),
      }).verdict,
  )
}
