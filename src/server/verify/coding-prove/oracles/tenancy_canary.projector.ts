/**
 * DJBLH W0-D `tenancy_canary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `TenancyCanaryInput` slot table for the universal fact projector, settled through the untouched kernel and captured
 * by the existing tenancy KIS codec. Data only: which exchange-typed kernel field each arm fills and whether the
 * derived transcript keeps it.
 */
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../../kernel/index.ts'
import type { WithRunGrantCustody } from '../../../kernel/causal/run-grant-custody-input.ts'
import { captureTenancyCanarySnapshot } from '../../replay/kernel-input-snapshot.ts'
import { defineSlotProjector } from '../projector/universal-fact-projector.ts'

type Input = WithRunGrantCustody<TenancyCanaryInput>

export const projector = defineSlotProjector<'tenancy_canary', Input, TenancyCanaryExchange>({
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
    anonControl: 'anonExchanges',
  },
  settle: (input, kernel, meta) => ({
    kind: 'kis',
    snapshot: captureTenancyCanarySnapshot(input, kernel.evaluateTenancyCanary(input), {
      ...meta,
      ...(input.bindingLedger ? { bindingLedger: input.bindingLedger } : {}),
      runGrantCustody: input.runGrantCustody,
    }),
  }),
})
