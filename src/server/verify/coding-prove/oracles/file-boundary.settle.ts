/**
 * `file_boundary` route settlement (`layer: verify`): the exhaustive (mode, host capability) gate and per-mode kernel
 * input assembly live in `prove-file-boundary-settlement.ts`; the verdict relay in `file-boundary/relay.obligation.ts`.
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleFileBoundary } from '../prove-file-boundary-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input }) =>
  settleFileBoundary(core, state, input)
