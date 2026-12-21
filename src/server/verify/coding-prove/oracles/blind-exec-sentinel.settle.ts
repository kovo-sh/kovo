/**
 * `blind_exec_sentinel` route settlement (`layer: verify`): the host-minted sentinel's out-of-band custody judged by
 * the causal `blind_exec` kernel family (`prove-blind-exec-settlement.ts` -> `prove-causal-blind-exec-producer.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleBlindExecSentinel } from '../prove-blind-exec-settlement.ts'

export const settle: RouteSettle = ({ core, state, input }) =>
  settleBlindExecSentinel(core, state, input)
