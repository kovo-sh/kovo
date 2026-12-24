/**
 * `missing_authentication` custody builder (`layer: verify`, synchronous, zero sends). The settlement kind's canonical
 * routes each settle what their preparation sealed (`preparations/missing-authentication.ts`): `anti_abuse_parity`
 * (`projector/anti-abuse-settlement.ts`) and `exported_artifact_download` (`projector/exported-artifact-settlement.ts`);
 * `xff_ratelimit_bypass` and `app_stated_limits` settle the recorded transcript through their own route modules
 * ({@link recordedRouteOf}); every other round through the CWE-306 anonymous-create kernel
 * (`prove-missing-auth-settlement.ts`). A `--mode read` round never reaches this builder: it is the tenancy read
 * kernel's (`prepared-arm-settlement.ts`).
 */
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import {
  APP_STATED_LIMITS_ORACLE,
  settleAppStatedLimitsRound,
} from '../../prove-app-stated-limits-route.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { settleAnonymousCreate } from '../../prove-missing-auth-settlement.ts'
import { resolveOracleRoute } from '../../prove-oracle-routing.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { settleXffRateLimitRound, XFF_RATELIMIT_ORACLE } from '../../prove-xff-ratelimit-route.ts'
import { settlePreparedAntiAbuse } from '../anti-abuse-settlement.ts'
import { settlePreparedExportedArtifact } from '../exported-artifact-settlement.ts'

type RecordedRoute = (
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
) => RoundExecutionResult

/** The canonical routes whose whole kernel input is the round as the script recorded it. */
const RECORDED_ROUTES: ReadonlyMap<string, RecordedRoute> = new Map([
  [XFF_RATELIMIT_ORACLE, settleXffRateLimitRound],
  [APP_STATED_LIMITS_ORACLE, settleAppStatedLimitsRound],
])

/** The recorded-transcript settlement of `input`'s canonical route (`null`: the route needs host preparation). */
export const recordedRouteOf = (input: Pick<ProofScriptInput, 'oracle'>): RecordedRoute | null =>
  RECORDED_ROUTES.get(resolveOracleRoute(input.oracle)?.canonical ?? '') ?? null

export const settle: ProjectorSettle = ({ core, state, input, prepared }) => {
  switch (prepared.kind) {
    case 'anti_abuse':
      return settlePreparedAntiAbuse(core, prepared.round)
    case 'exported_artifact':
      return settlePreparedExportedArtifact(core, prepared.artifact)
    case 'anonymous_create':
      return settleAnonymousCreate(core, prepared.create)
    default: {
      const recorded = recordedRouteOf(input)
      if (recorded !== null) return recorded(core, state, input)
      throw new Error(`missing_authentication settled without its sealed round (${prepared.kind})`)
    }
  }
}
