/**
 * DJBLH W1-A0 `field_scope_rls` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `evaluateFieldScopeRls` input is a host-built evidence fact graph + claim, so it settles through the graph builder (every
 * field is sealed host custody, no worker arm fills it) and the untouched kernel's verdict is returned verbatim (no
 * KIS codec captures this family yet). Data only.
 */
import type { BoundKernel } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

/** The facade's own input: the differential-mask claim or the ABBA membership witness, over one fact graph. */
type Input = Parameters<BoundKernel['evaluateFieldScopeRls']>[0]

export const projector = defineGraphProjector<
  'field_scope_rls',
  Input,
  never,
  ReturnType<BoundKernel['evaluateFieldScopeRls']>
>({
  family: 'field_scope_rls',
  inputs: { graph: 'required', claim: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({ kind: 'direct', verdict: kernel.evaluateFieldScopeRls(input) }),
})
