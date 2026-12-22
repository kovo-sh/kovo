/**
 * DJBLH W0-D `intra_tenant_rbac` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `IntraTenantRbacInput` slot table for the universal fact projector, settled through the untouched kernel and
 * captured by the existing RBAC (`access_control`) KIS codec. Data only: which exchange-typed kernel field each arm
 * fills and whether the derived transcript keeps it.
 */
import type { IntraTenantRbacExchange, IntraTenantRbacInput } from '../../../kernel/index.ts'
import { captureIntraTenantRbacSnapshot } from '../../replay/kernel-input-snapshot.ts'
import { defineSlotProjector } from '../projector/universal-fact-projector.ts'

export const projector = defineSlotProjector<
  'intra_tenant_rbac',
  IntraTenantRbacInput,
  IntraTenantRbacExchange
>({
  family: 'intra_tenant_rbac',
  slots: {
    probeExchange: { kind: 'one', required: true, transcript: 'exclude' },
    privilegedControlExchange: { kind: 'one', required: false, transcript: 'keep' },
    beforeReadExchange: { kind: 'one', required: false, transcript: 'keep' },
    afterReadExchange: { kind: 'one', required: false, transcript: 'keep' },
    capabilityUnlockBeforeExchange: { kind: 'one', required: false, transcript: 'keep' },
    capabilityUnlockAfterExchange: { kind: 'one', required: false, transcript: 'keep' },
    controlExchanges: { kind: 'many', transcript: 'keep' },
    anonExchanges: { kind: 'anon_controls', transcript: 'keep' },
    transcript: { kind: 'derived_transcript' },
    priorRunGrants: { kind: 'many', transcript: 'exclude' },
  },
  sdkAliases: {
    probe: 'probeExchange',
    control: 'controlExchanges',
    anonControl: 'anonExchanges',
    before: 'beforeReadExchange',
    after: 'afterReadExchange',
  },
  settle: (input, kernel, meta) => ({
    kind: 'kis',
    snapshot: captureIntraTenantRbacSnapshot(input, kernel.evaluateIntraTenantRbac(input), meta),
  }),
})
