/**
 * `browser_exec` route settlement (`layer: verify`): attested browser execution only
 * (`prove-browser-exec-settlement.ts`); an `xss_*` oracle never falls through to a weaker single-hop settlement.
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import { settleHostBrowserExecRound } from '../prove-browser-exec-settlement.ts'

export const settle: RouteSettle = async ({ core, state, input }) =>
  settleHostBrowserExecRound(core, state, input)
