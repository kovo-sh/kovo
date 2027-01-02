/**
 * Runs repository, layer 5 of the class chain behind `RunsRepository` (`./runs.ts`): the role of each origin in the
 * approved attack surface.
 */
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import { assetOriginForProject, supportOriginForProject } from '../../../domain.ts'
import { normalizeScopeOrigin, originRoles, type OriginRole } from '../../core/scope/policy.ts'
import type { Run } from '../store-session.ts'
import { RunsStepsAuditRepository } from './runs-steps-audit.ts'

export abstract class RunsSurfaceRepository extends RunsStepsAuditRepository {
  /**
   * Assign an origin to one of the three tiers. The legacy approved-candidate allowlist is the
   * target tier, so promoting/demoting is expressed as an edit to `approved` plus the role lists.
   */
  setOriginRole(run: Run, origin: string, role: OriginRole): Run {
    if (!originRoles.includes(role)) throw new Error('Unknown origin role.')
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        const project = this.projects.project(currentRun.projectId)
        const validator = role === 'target' ? assetOriginForProject : supportOriginForProject
        const validated = validator(project).parse(origin)
        const normalized = normalizeScopeOrigin(validated) ?? validated
        const candidate = currentRun.candidates.find(
          item => normalizeScopeOrigin(item.origin) === normalized,
        )
        const approved = new Set(currentRun.approved)
        if (role === 'target') {
          if (!candidate) {
            throw new Error(
              'Add the host to the run inventory before approving it as a target origin.',
            )
          }
          approved.add(candidate.id)
        } else if (candidate) {
          approved.delete(candidate.id)
        }
        const without = (list: readonly string[] | undefined) =>
          [...(list ?? [])].filter(item => normalizeScopeOrigin(item) !== normalized)
        const updated = this.updateRun(currentRun.id, {
          approved: [...approved],
          authOrigins:
            role === 'auth'
              ? [...new Set([...without(currentRun.authOrigins), normalized])]
              : without(currentRun.authOrigins),
          assetOrigins:
            role === 'asset'
              ? [...new Set([...without(currentRun.assetOrigins), normalized])]
              : without(currentRun.assetOrigins),
        })
        const declined = new Set(this.getDeclinedOrigins(currentRun.id))
        if (role === 'target') {
          declined.delete(normalized)
        } else {
          declined.add(normalized)
        }
        this.writeDeclinedOrigins(currentRun.id, declined)
        this.session.event(
          currentRun.id,
          'scope.origin_role',
          hiddenText`Origin ${hideSecrets(normalized, [])} assigned the ${role} role.`,
          {
            origin: normalized,
            role,
          },
        )
        return updated
      },
      { behavior: 'immediate' },
    )
  }
}
