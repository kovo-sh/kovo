import type { CryptoScopeReplayRejectCode } from '../../../kernel/oracles/family-6.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * `cryptographic_scope_replay` kernel literals (`kernel/oracles/family-6.ts` `cryptoScopeError`): the bound source and
 * replay never crossed a scope boundary (the source and the replay share one scope, or the source is a differently
 * routed mint request), so the kernel never judged a replay. A script binding fix, never a refutation and never an
 * unchanged re-run.
 */
const KERNEL = {
  same_principal_not_replay: 'flash_suppliable',
  same_tenant_and_scope_not_replay: 'flash_suppliable',
} as const satisfies Record<CryptoScopeReplayRejectCode, NonRefutedRejectClass>

export const CRYPTO_SCOPE_REPLAY_REJECT_CODES: OracleRejectCodes = {
  registry: 'crypto-scope-replay',
  kernel: KERNEL,
  host: {},
  refuted: {},
}
