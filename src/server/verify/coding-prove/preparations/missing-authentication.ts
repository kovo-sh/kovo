/**
 * Host preparation of `missing_authentication` (`layer: verify`), per canonical route of the settlement kind:
 *   - `anti_abuse_parity`: the token readback bracket and the form-login drive (`oracles/anti-abuse-parity.variant.ts`);
 *   - `exported_artifact_download`: the anonymous / other-tenant controls (`oracles/exported-artifact-download.variant.ts`);
 *   - `xff_ratelimit_bypass`, `app_stated_limits`: nothing, the recorded transcript is the whole kernel input;
 *   - `--mode read` (an anonymous private-object read): the tenancy read kernel's round, settled there;
 *   - every other round: the DB row-insert bracket of a refused anonymous create (`prove-missing-auth-settlement.ts`).
 */
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { prepareAntiAbuseParityVariant } from '../oracles/anti-abuse-parity.variant.ts'
import { prepareExportedArtifactDownloadVariant } from '../oracles/exported-artifact-download.variant.ts'
import { recordedRouteOf } from '../projector/builders/missing-authentication.ts'
import { MISSING_AUTH_READ_MODE } from '../prove-missing-auth-read-settlement.ts'
import { prepareAnonymousCreate } from '../prove-missing-auth-settlement.ts'

export const prepare: ArmPrepare = async ctx => {
  const variant =
    (await prepareAntiAbuseParityVariant(ctx)) ??
    (await prepareExportedArtifactDownloadVariant(ctx))
  if (variant !== null) return variant
  if (recordedRouteOf(ctx.input) !== null) return { kind: 'transcript' }
  if (ctx.input.mode === MISSING_AUTH_READ_MODE) return { kind: 'tenancy_read' }
  return { kind: 'anonymous_create', create: await prepareAnonymousCreate(ctx) }
}
