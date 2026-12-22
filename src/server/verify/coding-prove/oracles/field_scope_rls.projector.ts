/**
 * DJBLH W1-A0 `field_scope_rls` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `FieldScopeRlsInput` is a host-built evidence fact graph + claim, so it settles through the graph builder (every
 * field is sealed host custody, no worker arm fills it) and the untouched kernel's verdict is returned verbatim (no
 * KIS codec captures this family yet). Data only.
 */
import type { FieldScopeRlsInput } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<'field_scope_rls', FieldScopeRlsInput>({
  family: 'field_scope_rls',
  inputs: { graph: 'required', claim: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({ kind: 'direct', verdict: kernel.evaluateFieldScopeRls(input) }),
})
