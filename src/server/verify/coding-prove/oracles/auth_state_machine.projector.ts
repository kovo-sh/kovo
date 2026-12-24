/**
 * DJBLH W1-A1 `auth_state_machine` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `AuthStateMachineInput` is a host-built evidence fact graph + claim (baseline, transition, control and
 * readback cited by exchange id inside the sealed claim), so every field is sealed host custody. Settled by the
 * untouched kernel and returned verbatim (no KIS codec captures this family yet). Data only.
 */
import { evaluateAuthStateMachineOracle } from '../../../kernel/index.ts'
import type { AuthStateMachineInput } from '../../../kernel/oracles/auth-state-machine.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'auth_state_machine',
  AuthStateMachineInput,
  never,
  ReturnType<typeof evaluateAuthStateMachineOracle>
>({
  family: 'auth_state_machine',
  inputs: { graph: 'required', claim: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateAuthStateMachineOracle(input) }),
})
