/**
 * DJBLH W1-A1 `flow_canary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `FlowCanaryInput` holds the round as one host `factLog` and names the seed, the probe and the anon control by
 * exchange id; the canary, its host mint ledger and the host-attested prober identities are sealed host custody. The
 * untouched kernel's verdict is returned verbatim (no KIS codec yet). Data only.
 */
import type { FlowCanaryFact, FlowCanaryInput } from '../../../kernel/index.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineIdSlotProjector<
  'flow_canary',
  FlowCanaryInput,
  FlowCanaryFact,
  'seedExchangeId' | 'probeExchangeId' | 'anonControlExchangeId',
  'factLog'
>({
  family: 'flow_canary',
  ids: {
    seedExchangeId: { kind: 'one', required: true },
    probeExchangeId: { kind: 'one', required: true },
    anonControlExchangeId: { kind: 'one', required: true },
  },
  transcript: 'factLog',
  sdkAliases: {
    setup: 'seedExchangeId',
    probe: 'probeExchangeId',
    anonControl: 'anonControlExchangeId',
  },
  settle: (input, kernel) => ({ kind: 'direct', verdict: kernel.evaluateFlowCanary(input) }),
})
