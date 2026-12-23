/**
 * DJBLH W0-D `tenancy_canary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `TenancyCanaryInput` slot table for the universal fact projector, settled through the untouched kernel and captured
 * by the existing tenancy KIS codec. The host supplies its mint ledger only: the owner and mutation
 * canaries are attributed to the placed anchor and probe by the pure fact sealer.
 */
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../../kernel/index.ts'
import type { WithRunGrantCustody } from '../../../kernel/causal/run-grant-custody-input.ts'
import { anchorsVictimSetup } from '../../replay/kernel-input-snapshot-hydrator.ts'
import { captureTenancyCanarySnapshot } from '../../replay/kernel-input-snapshot.ts'
import { sealCanaryCustody, type CanaryClaims } from '../projector/pure-fact-sealer.ts'
import { defineSlotProjector, type CustodyOf } from '../projector/universal-fact-projector.ts'

type Input = WithRunGrantCustody<TenancyCanaryInput>
type HostCustody = Omit<CustodyOf<Input, TenancyCanaryExchange>, keyof CanaryClaims>

export const projector = defineSlotProjector<
  'tenancy_canary',
  Input,
  TenancyCanaryExchange,
  HostCustody
>({
  family: 'tenancy_canary',
  slots: {
    victimSetupExchange: { kind: 'one', required: false, transcript: 'exclude' },
    attackerBaselineExchange: { kind: 'one', required: false, transcript: 'keep' },
    beforeReadExchange: { kind: 'one', required: false, transcript: 'exclude' },
    probeExchange: { kind: 'one', required: true, transcript: 'exclude' },
    afterReadExchange: { kind: 'one', required: false, transcript: 'exclude' },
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
