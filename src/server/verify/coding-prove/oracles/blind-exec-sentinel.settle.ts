/**
 * `blind_exec_sentinel` route settlement (`layer: verify`): the host-minted sentinel's out-of-band custody judged by
 * the untouched blind-exec kernel (`prove-blind-exec-settlement.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleBlindExecSentinel } from '../prove-blind-exec-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input }) =>
  settleBlindExecSentinel(core, state, input)
