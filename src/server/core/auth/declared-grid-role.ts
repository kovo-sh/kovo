/**
 * The declared grid role of an operator-configured persona (`layer: core`, pure). Kept beside, not inside, the
 * kernel-reachable `declared-role-rank.ts`: host persona projection only, never read by the confirmation kernel.
 */
import { isPlatformScopeToken } from './declared-role-rank.ts'

/**
 * The ONE grid role of an operator-configured persona, shared by the live seam (`projectV9Principals`) and the retest
 * projection (`provePersonasOfGrant`): the canonical `superadmin` when the host attests platform scope — the typed
 * vault/seed `platformScope` flag (never the wire) or a structural platform-scope role label — so a tenant-scoped
 * `admin` / `owner` privilege never shadows it; else the declared privilege, the role label, or the classifier tier.
 */
export function declaredGridRoleOf(
  p: {
    readonly platformScope?: boolean | null
    readonly privilege?: string | null
    readonly roleLabel?: string | null
  },
  elevated: boolean,
): string {
  if (p.platformScope === true || isPlatformScopeToken(p.roleLabel)) return 'superadmin'
  return p.privilege || p.roleLabel?.trim() || (elevated ? 'owner' : 'member')
}
