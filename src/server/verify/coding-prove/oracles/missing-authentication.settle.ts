/**
 * `missing_authentication` route settlement (`layer: verify`): the settlement kind's canonical routes
 * `anti_abuse_parity` (`anti-abuse-parity.variant.ts`, the credential-burst parity kernel orders its own burst ->
 * control -> readback bracket), `exported_artifact_download` (`exported-artifact-download.variant.ts`, the causal
 * exported-artifact producer sends its own anonymous / other-tenant controls), `xff_ratelimit_bypass` and
 * `app_stated_limits` settle through their own route modules; `missing_authentication --mode read` (an anonymous
 * private-object read) through the `tenancy_canary` read kernel's CWE-306 arm (`prove-missing-auth-read-settlement.ts`);
 * every other round through the CWE-306 anonymous-create kernel (`prove-missing-auth-settlement.ts`).
 */
import type { RouteSettle } from '../oracle-module-contract.ts'
import {
  APP_STATED_LIMITS_ORACLE,
  settleAppStatedLimitsRound,
} from '../prove-app-stated-limits-route.ts'
import {
  MISSING_AUTH_READ_MODE,
  settleMissingAuthenticationRead,
} from '../prove-missing-auth-read-settlement.ts'
import { settleMissingAuthentication } from '../prove-missing-auth-settlement.ts'
import { settleXffRateLimitRound, XFF_RATELIMIT_ORACLE } from '../prove-xff-ratelimit-route.ts'
import { settleAntiAbuseParityVariant } from './anti-abuse-parity.variant.ts'
import { settleExportedArtifactDownloadVariant } from './exported-artifact-download.variant.ts'

export const settle: RouteSettle = async ctx => {
  const parity = settleAntiAbuseParityVariant(ctx)
  if (parity !== null) return parity
  const exported = settleExportedArtifactDownloadVariant(ctx)
  if (exported !== null) return exported
  const { core, state, input, plan } = ctx
  if (plan.route.canonical === XFF_RATELIMIT_ORACLE)
    return settleXffRateLimitRound(core, state, input)
  if (plan.route.canonical === APP_STATED_LIMITS_ORACLE)
    return settleAppStatedLimitsRound(core, state, input)
  if (input.mode === MISSING_AUTH_READ_MODE) return settleMissingAuthenticationRead(ctx)
  return settleMissingAuthentication(core, state, input)
}
