
import type { GridPrincipal } from './proxy-grid.ts'

/**
 * C5-P1 single definition of live arm-only personas: every ACTIVE principal the scope policy withholds from
 * `allowedPrincipalIds` (the live seam's home-tenant owning high-privilege personas). They are admitted ONLY on non-probe
 * arms (`http_send` `arm: "setup" | "control"`, `run_experiment` victim_setup / privileged_control / readback arms).
 */
export function armOnlyPrincipalIdsOf(principals: readonly GridPrincipal[], allowedPrincipalIds: readonly string[] | undefined): string[] {
  if (!allowedPrincipalIds || allowedPrincipalIds.length === 0) return []
  const allowSet = new Set(allowedPrincipalIds)
  return principals.filter(p => p.authState === 'active' && p.privilegeTier !== 'anon' && !allowSet.has(p.id)).map(p => p.id)
}
