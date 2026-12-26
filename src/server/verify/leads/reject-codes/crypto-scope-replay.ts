import type { CryptoScopeReplayCausalReject } from '../../../kernel/causal/adapters/crypto-scope-replay-adapter.ts'
import type { CryptoScopeReplayRejectCode } from '../../../kernel/oracles/family-6.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * `cryptographic_scope_replay` kernel literals (`kernel/oracles/family-6.ts` `cryptoScopeError`): the bound source and
 * replay never crossed a scope boundary (the source and the replay share one scope, or the source is a differently
 * routed mint request), so the kernel never judged a replay. A script binding fix, never a refutation and never an
 * unchanged re-run.
 */
const KERNEL = {
  // LKD W0d `adaptCryptoScopeReplay`: an arm the script bound wrongly or never sent is a script fix; an arm on another
  // persona's wire is an integrity fault; an undeclared privilege or a shared tenant leaves nothing to re-send.
  scope_replay_arm_other_persona: 'script_defect',
  actor_persona_unbound: 'script_defect',
  victim_persona_unbound: 'script_defect',
  persona_privilege_opaque: 'inconclusive',
  actor_shares_victim_tenant: 'inconclusive',
  scope_replay_issuance_unserved: 'flash_suppliable',
  scope_replay_source_unserved: 'flash_suppliable',
  scope_replay_source_other_origin: 'flash_suppliable',
  scope_replay_source_other_value: 'flash_suppliable',
  scope_replay_tamper_not_refused: 'inconclusive',
  scope_replay_tamper_not_isolated: 'flash_suppliable',
  scope_replay_tamper_other_origin: 'flash_suppliable',
  scope_replay_tamper_precedes_issuance: 'flash_suppliable',
  scope_replay_precedes_issuance: 'flash_suppliable',
  scope_replay_use_precedes_issuance: 'flash_suppliable',
  scope_replay_value_not_issued: 'flash_suppliable',
  scope_replay_request_not_whole: 'inconclusive',
  same_principal_not_replay: 'flash_suppliable',
  same_tenant_and_scope_not_replay: 'flash_suppliable',
} as const satisfies Record<
  CryptoScopeReplayRejectCode | CryptoScopeReplayCausalReject,
  NonRefutedRejectClass
>

export const CRYPTO_SCOPE_REPLAY_REJECT_CODES: OracleRejectCodes = {
  registry: 'crypto-scope-replay',
  kernel: KERNEL,
  host: {},
  refuted: {},
}
