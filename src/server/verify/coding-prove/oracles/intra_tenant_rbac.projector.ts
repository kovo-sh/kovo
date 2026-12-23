/**
 * DJBLH W0-D `intra_tenant_rbac` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `IntraTenantRbacInput` slot table for the universal fact projector, settled through the untouched kernel and
 * captured by the existing RBAC (`access_control`) KIS codec. The host supplies its live premise ledger:
 * the probe operation's premise and the tenant it is claimed over are resolved by the pure fact sealer. The live
 * settlement (`prove-rbac-settlement.ts`) assembles its kernel input here over the WHOLE recorded round, probe included.
 */
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../../kernel/index.ts'
import { captureIntraTenantRbacSnapshot } from '../../replay/kernel-input-snapshot.ts'
import { sealPremiseCustody, type PremiseClaims } from '../projector/pure-fact-sealer.ts'
import { defineSlotProjector, type CustodyOf } from '../projector/universal-fact-projector.ts'

type HostCustody = Omit<
  CustodyOf<IntraTenantRbacInput, IntraTenantRbacExchange>,
  keyof PremiseClaims
> & { readonly premiseLedger: readonly IntraTenantRolePremise[] }

export const projector = defineSlotProjector<
  'intra_tenant_rbac',
  IntraTenantRbacInput,
  IntraTenantRbacExchange,
  HostCustody
>({
  family: 'intra_tenant_rbac',
  slots: {
    probeExchange: { kind: 'one', required: true, transcript: 'keep' },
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
    before: 'beforeReadExchange',
    after: 'afterReadExchange',
  },
  seal: (host, slots) => sealPremiseCustody(host, slots.probeExchange),
  settle: (input, kernel, meta) => {
    const verdict = kernel.evaluateIntraTenantRbac(input)
    return { kind: 'kis', snapshot: captureIntraTenantRbacSnapshot(input, verdict, meta), verdict }
  },
})
