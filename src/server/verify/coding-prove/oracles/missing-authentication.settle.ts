/**
 * `missing_authentication` route settlement (`layer: verify`): the settlement kind's canonical routes
 * `xff_ratelimit_bypass` and `app_stated_limits` settle through their own route modules, every other canonical route of
 * the kind through the CWE-306 kernel (`prove-missing-auth-settlement.ts`). `anti_abuse_parity` is its own auto-armer
 * sub-route arm (`anti-abuse-parity.settle.ts`), so it never reaches this arm.
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import {
  APP_STATED_LIMITS_ORACLE,
  settleAppStatedLimitsRound,
} from '../prove-app-stated-limits-route.ts'
import { settleMissingAuthentication } from '../prove-missing-auth-settlement.ts'
import { settleXffRateLimitRound, XFF_RATELIMIT_ORACLE } from '../prove-xff-ratelimit-route.ts'

export const settle: RouteSettle = async ({ core, state, input, plan }) => {
  if (plan.route.canonical === XFF_RATELIMIT_ORACLE)
    return settleXffRateLimitRound(core, state, input)
  if (plan.route.canonical === APP_STATED_LIMITS_ORACLE)
    return settleAppStatedLimitsRound(core, state, input)
  return settleMissingAuthentication(core, state, input)
}
