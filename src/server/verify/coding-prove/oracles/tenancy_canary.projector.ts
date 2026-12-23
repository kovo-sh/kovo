/**
 * DJBLH W0-D `tenancy_canary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `TenancyCanaryInput` slot table for the universal fact projector, settled through the untouched kernel and captured
 * by the existing tenancy KIS codec. The live settlement assembles every `evaluateTenancyCanary` input here
 * (`prove-tenancy-kernel-input.ts`): the canary claims are the ones it bound, else the pure fact sealer attributes the mint
 * ledger to the placed anchor and probe. The transcript is the WHOLE recorded round, slot exchanges included: the kernel
 * looks the owner mint's own exchange up there (`victim_mint_exchange_missing` without it).
 */
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../../kernel/index.ts'
import type { WithRunGrantCustody } from '../../../kernel/causal/run-grant-custody-input.ts'
import { anchorsVictimSetup } from '../../replay/kernel-input-snapshot-hydrator.ts'
import { captureTenancyCanarySnapshot } from '../../replay/kernel-input-snapshot.ts'
import {
  sealCanaryCustody,
  type CanaryClaims,
  type CanaryClaimSource,
} from '../projector/pure-fact-sealer.ts'
import { defineSlotProjector, type CustodyOf } from '../projector/universal-fact-projector.ts'

type Input = WithRunGrantCustody<TenancyCanaryInput>
type HostCustody = Omit<CustodyOf<Input, TenancyCanaryExchange>, keyof CanaryClaims> & {
  readonly canaryClaims: CanaryClaimSource
}

export const projector = defineSlotProjector<
  'tenancy_canary',
  Input,
  TenancyCanaryExchange,
  HostCustody
>({
  family: 'tenancy_canary',
  slots: {
    victimSetupExchange: { kind: 'one', required: false, transcript: 'keep' },
    attackerBaselineExchange: { kind: 'one', required: false, transcript: 'keep' },
    beforeReadExchange: { kind: 'one', required: false, transcript: 'keep' },
    probeExchange: { kind: 'one', required: true, transcript: 'keep' },
    afterReadExchange: { kind: 'one', required: false, transcript: 'keep' },
    controlExchanges: { kind: 'many', transcript: 'keep' },
    anonExchanges: { kind: 'anon_controls', transcript: 'keep' },
    transcript: { kind: 'derived_transcript' },
    priorRunGrants: { kind: 'many', transcript: 'exclude' },
  },
  sdkAliases: {
    setup: 'victimSetupExchange',
    before: 'beforeReadExchange',
    probe: 'probeExchange',
    after: 'afterReadExchange',
    control: 'controlExchanges',
  },
  seal: (host, slots) => {
    const slot = anchorsVictimSetup(host.mode) ? 'victimSetupExchange' : 'beforeReadExchange'
    return sealCanaryCustody(host, { slot, exchange: slots[slot] }, slots.probeExchange)
  },
  settle: (input, kernel, meta) => {
    const verdict = kernel.evaluateTenancyCanary(input)
    const snapshot = captureTenancyCanarySnapshot(input, verdict, {
      ...meta,
      ...(input.bindingLedger ? { bindingLedger: input.bindingLedger } : {}),
      runGrantCustody: input.runGrantCustody,
    })
    return { kind: 'kis', snapshot, verdict }
  },
})
