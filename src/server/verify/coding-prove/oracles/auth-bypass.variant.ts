/**
 * `auth_bypass` variant of the `missing_authentication` host preparation (`layer: verify`, CWE-287): the host sends the
 * bare anonymous ablation and the wrong-value replays the kernel reads beside the script's denied control
 * (`prove-auth-contract-arms.ts`); the builder then settles the recorded round (`projector/auth-bypass-settlement.ts`).
 */
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import { AUTH_BYPASS_ORACLE } from '../projector/auth-bypass-settlement.ts'
import { ensureAuthContractCausalArms } from '../prove-auth-contract-arms.ts'

/** Whether the arm was routed from this route; its host legs are then recorded on the round. */
export async function prepareAuthBypassVariant(ctx: RouteSettlementContext): Promise<boolean> {
  if (ctx.plan.route.canonical !== AUTH_BYPASS_ORACLE) return false
  await ensureAuthContractCausalArms(ctx.core, ctx.state, ctx.input)
  return true
}
