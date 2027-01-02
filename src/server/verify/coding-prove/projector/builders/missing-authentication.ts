/**
 * `missing_authentication` custody builder (`layer: verify`, synchronous, zero sends). The settlement kind's canonical
 * routes each settle what their preparation sealed (`preparations/missing-authentication.ts`): `anti_abuse_parity`
 * (`projector/anti-abuse-settlement.ts`) and `exported_artifact_download` (`projector/exported-artifact-settlement.ts`);
 * `auth_bypass` through the denied-control causal adapter (`projector/auth-bypass-settlement.ts`);
 * `xff_ratelimit_bypass` and `app_stated_limits` settle the recorded transcript through their own route modules
 * ({@link recordedRouteOf}); every other round through the CWE-306 anonymous-create kernel
 * (`prove-missing-auth-settlement.ts`). A `--mode read` round commits the tenancy read kernel's evaluations.
 */
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import {
  APP_STATED_LIMITS_ORACLE,
  settleAppStatedLimitsRound,
} from '../../prove-app-stated-limits-route.ts'
import type { ArmedAuthContract } from '../../prove-auth-contract-arms.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import {
  settleAnonymousCreate,
  type PreparedAnonymousCreate,
} from '../../prove-missing-auth-settlement.ts'
import { resolveOracleRoute } from '../../prove-oracle-routing.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { settleXffRateLimitRound, XFF_RATELIMIT_ORACLE } from '../../prove-xff-ratelimit-route.ts'
import { settleAuthBypassRound } from '../auth-bypass-settlement.ts'
import { settlePreparedAntiAbuse, type PreparedAntiAbuse } from '../anti-abuse-settlement.ts'
import {
  settlePreparedExportedArtifact,
  type PreparedExportedArtifact,
} from '../exported-artifact-settlement.ts'
import type { SealedRound } from '../judge-buffer.ts'
import { assertNever } from '../../../../run-status.ts'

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

/** What the host readied for the round's canonical route. */
export type MissingAuthenticationEvidence =
  | { readonly kind: 'anti_abuse'; readonly round: PreparedAntiAbuse }
  | { readonly kind: 'exported_artifact'; readonly artifact: PreparedExportedArtifact }
  | { readonly kind: 'auth_bypass'; readonly armed: ArmedAuthContract }
  | { readonly kind: 'recorded'; readonly route: RecordedRoute }
  | { readonly kind: 'tenancy_read'; readonly round: SealedRound }
  | { readonly kind: 'anonymous_create'; readonly create: PreparedAnonymousCreate }

export const settle: ProjectorSettle<MissingAuthenticationEvidence> = ({
  core,
  state,
  input,
  prepared,
  envelope,
}) => {
  switch (prepared.kind) {
    case 'anti_abuse':
      return settlePreparedAntiAbuse(core, prepared.round)
    case 'exported_artifact':
      return settlePreparedExportedArtifact(core, state, prepared.artifact)
    case 'auth_bypass':
      return settleAuthBypassRound(core, state, envelope, prepared.armed)
    case 'recorded':
      return prepared.route(core, state, input)
    case 'tenancy_read':
      return prepared.round.commit()
    case 'anonymous_create':
      return settleAnonymousCreate(core, prepared.create)
    default:
      return assertNever(prepared, 'MissingAuthenticationEvidence')
  }
}
