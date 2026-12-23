/**
 * DJBLH W1-A1 `flow_canary` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `FlowCanaryInput` holds the round as one host `factLog` and names the seed, the probe and the anon control by
 * exchange id; the canary, its host mint ledger and the prober's identity attestation are sealed host custody. The
 * untouched kernel's verdict is returned verbatim (no KIS codec yet). Data only.
 *
 * c60-8832cfae23 (R3-05): the custody carries the probe persona's `ProberIdentityAttestation` (required, produced by
 * `proberIdentityAttestationOf(factLog, persona)` off the run fact log), never a free-form id list. An `attested` one
 * whose persona is the probe's principal becomes the kernel's `probeIdentifiers`; an `unattested` one, or one attesting
 * another persona, leaves `probeIdentifiers` absent, so every owner share grant fails closed in the kernel.
 */
import type { ProberIdentityAttestation } from '../../../kernel/causal/run-grant-custody-input.ts'
import type { FlowCanaryFact, FlowCanaryInput } from '../../../kernel/index.ts'
import { defineIdSlotProjector } from '../projector/exchange-id-projector.ts'

/** The projector's kernel-input view: the kernel input with the prober identity as a host attestation. */
type Input = Omit<FlowCanaryInput, 'probeIdentifiers'> & {
  readonly proberIdentity: ProberIdentityAttestation
}

/** The kernel's `probeIdentifiers` of one projected round (absent unless the probe's own persona is attested). */
function kernelInputOf({ proberIdentity, ...input }: Input): FlowCanaryInput {
  const probe = input.factLog.find(f => f.exchangeId === input.probeExchangeId)
  if (proberIdentity.kind !== 'attested' || probe?.principalId !== proberIdentity.persona)
    return input
  return { ...input, probeIdentifiers: [...proberIdentity.identities] }
}

export const projector = defineIdSlotProjector<
  'flow_canary',
  Input,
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
  },
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateFlowCanary(kernelInputOf(input)),
  }),
})
