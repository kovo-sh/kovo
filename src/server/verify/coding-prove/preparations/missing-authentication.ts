/**
 * Host preparation of `missing_authentication` (`layer: verify`), per canonical route of the settlement kind:
 *   - `anti_abuse_parity`: the token readback bracket and the form-login drive (`oracles/anti-abuse-parity.variant.ts`);
 *   - `exported_artifact_download`: the anonymous / other-tenant controls (`oracles/exported-artifact-download.variant.ts`);
 *   - `auth_bypass`: the bare anonymous ablation and wrong-value replays (`oracles/auth-bypass.variant.ts`);
 *   - `xff_ratelimit_bypass`, `app_stated_limits`: nothing, the recorded transcript is the whole kernel input;
 *   - `--mode read` (an anonymous private-object read): the tenancy read settlement (`prove-missing-auth-read-settlement.ts`);
 *   - every other round: the DB row-insert bracket of a refused anonymous create (`prove-missing-auth-settlement.ts`).
 */
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import { prepareAntiAbuseParityVariant } from '../oracles/anti-abuse-parity.variant.ts'
import { prepareAuthBypassVariant } from '../oracles/auth-bypass.variant.ts'
import { prepareExportedArtifactDownloadVariant } from '../oracles/exported-artifact-download.variant.ts'
import {
  recordedRouteOf,
  type MissingAuthenticationEvidence,
} from '../projector/builders/missing-authentication.ts'
import {
  MISSING_AUTH_READ_MODE,
  prepareMissingAuthenticationRead,
} from '../prove-missing-auth-read-settlement.ts'
import { prepareAnonymousCreate } from '../prove-missing-auth-settlement.ts'

export const prepare: ArmPrepare<MissingAuthenticationEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await evidenceOf(ctx),
})

async function evidenceOf(ctx: RouteSettlementContext): Promise<MissingAuthenticationEvidence> {
  const round = await prepareAntiAbuseParityVariant(ctx)
  if (round !== null) return { kind: 'anti_abuse', round }
  const artifact = await prepareExportedArtifactDownloadVariant(ctx)
  if (artifact !== null) return { kind: 'exported_artifact', artifact }
  const armed = await prepareAuthBypassVariant(ctx)
  if (armed !== null) return { kind: 'auth_bypass', armed }
  const route = recordedRouteOf(ctx.input)
  if (route !== null) return { kind: 'recorded', route }
  if (ctx.input.mode === MISSING_AUTH_READ_MODE)
    return { kind: 'tenancy_read', round: await prepareMissingAuthenticationRead(ctx) }
  return { kind: 'anonymous_create', create: await prepareAnonymousCreate(ctx) }
}
