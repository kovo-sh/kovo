/**
 * DJBLH W1-A1 `identity_binding` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `IdentityBindingInput` is a host-built evidence fact graph + claim, so it settles through the graph builder (every
 * field is sealed host custody) and the untouched kernel's verdict is returned verbatim (no KIS codec yet). Data only.
 */
import type { BoundKernel, IdentityBindingInput } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'identity_binding',
  IdentityBindingInput,
  never,
  ReturnType<BoundKernel['evaluateIdentityBindingOracle']>
>({
  family: 'identity_binding',
  inputs: { graph: 'required', claim: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateIdentityBindingOracle(input),
  }),
})
