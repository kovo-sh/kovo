/**
 * DJBLH W1-A1 `protocol_state` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): one
 * protocol-state request names its sub-oracle (`csrf_bypass`, `serial_twin_race`, `mixed_op_race`,
 * `authority_twin_mass_assign`, `step_up_bypass`, `forced_session_invalidation`, `credential_redemption`) and
 * carries that sub-oracle's host-recorded arms, batches and premises, so every field is sealed host custody. Settled
 * by the untouched kernel and returned verbatim (no KIS codec captures this family yet). Data only.
 */
import { evaluateProtocolStateOracle } from '../../../kernel/index.ts'
import type { ProtocolStateOracleRequest } from '../../../kernel/oracles/protocol-state.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'protocol_state',
  ProtocolStateOracleRequest,
  never,
  ReturnType<typeof evaluateProtocolStateOracle>
>({
  family: 'protocol_state',
  inputs: { oracle: 'required', input: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateProtocolStateOracle(input) }),
})
