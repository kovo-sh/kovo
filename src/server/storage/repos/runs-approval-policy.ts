/**
 * Runs repository, layer 6 of the class chain behind `RunsRepository` (`./runs.ts`): approval policy, and
 * candidate-host / dynamic-origin admission.
 */
import { eq } from 'drizzle-orm'
import {
  assetOriginForProject,
  isLabProject,
  type ApprovalPolicy,
  type Candidate,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { Run } from '../store-session.ts'
import { RunsSurfaceRepository } from './runs-surface.ts'

export abstract class RunsApprovalPolicyRepository extends RunsSurfaceRepository {
  setApprovalPolicy(run: Run, approvalPolicy: ApprovalPolicy) {
    this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        if (['complete', 'stopped', 'failed'].includes(currentRun.status)) {
          throw new Error('Cannot change approval policy after a run has ended.')
        }
        const previous = currentRun.approvalPolicy ?? 'auto_review'
        this.updateRun(currentRun.id, { approvalPolicy })
        this.session.event(
          currentRun.id,
          'approval.policy_changed',
          `Tier 3 approval policy switched from ${previous} to ${approvalPolicy}.`,
          {
            previous,
            approvalPolicy,
          },
        )
        this.session.message(
          currentRun.id,
          currentRun.coordinatorId,
          'kovo',
          `Tier 3 approval policy updated to ${approvalPolicy}.`,
        )
      },
      { behavior: 'immediate' },
    )
  }

  suggestCandidateHost(run: Run, origin: string, source: string, thirdParty = false) {
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        if (currentRun.candidates.some(candidate => candidate.origin === origin)) {
          return { added: false, origin }
        }
        const asset = this.projects.saveCandidate(
          currentRun.projectId,
          {
            origin,
            source: redact(source),
            thirdParty,
          },
          false,
        )
        const discovery = this.workerList(currentRun.id).find(
          worker => worker.phase === 'discovery' && worker.assetId === null,
        )
        const sourceEv =
          discovery && this.recordInventory(currentRun, discovery, 'Candidate source', [asset])
        const candidate = sourceEv ? { ...asset, sourceEvidenceId: sourceEv.id } : asset
        this.updateRun(currentRun.id, { candidates: [...currentRun.candidates, candidate] })
        this.session.event(
          currentRun.id,
          'asset.candidate',
          `Worker suggested candidate host ${origin} (unapproved until scope approval).`,
          {
            id: asset.id,
            origin: asset.origin,
            source: redact(source),
            thirdParty,
            sourceEvidenceId: sourceEv?.id,
          },
        )
        return {
          added: true,
          id: asset.id,
          origin: asset.origin,
        }
      },
      { behavior: 'immediate' },
    )
  }

  /** Whether `origin` is one of the project's registered faked vendor hosts (`domain/lab-vendor-routes.ts`). */
  private isLabVendorOrigin(projectId: string, origin: string): boolean {
    const row = this.session.db
      .select({ routes: tables.projects.labVendorRoutes })
      .from(tables.projects)
      .where(eq(tables.projects.id, projectId))
      .get()
    const routes = row?.routes
    if (routes === undefined || routes.kind !== 'gate') return false
    const url = URL.parse(origin)
    return (
      url !== null && url.protocol === 'https:' && routes.hosts.some(h => h.host === url.hostname)
    )
  }

  /**
   * Canonical server-side gate for every dynamic/automatic scope admission (local-lab
   * runner boot, etc.). Enforces operator-declined persistence (`R2-H-5`),
   * refuses third-party origins, bumps `scopeRevision`, and emits `asset.auto_admitted`.
   */
  admitDynamicOrigin(input: {
    runId: string
    origin: string
    source: string
    thirdParty?: boolean
    anchor?: string | null
    reason?: string
  }): {
    admitted: boolean
    reason:
      | 'admitted'
      | 'already_approved'
      | 'declined_by_operator'
      | 'third_party'
      | 'lab_vendor_host'
      | 'run_ended'
      | 'invalid_origin'
    candidate?: Candidate
    scopeRevision: number
  } {
    return this.session.transaction(
      () => {
        const run = this.run(input.runId)
        if (['complete', 'stopped', 'failed'].includes(run.status)) {
          return { admitted: false, reason: 'run_ended', scopeRevision: run.scopeRevision }
        }
        const normalizedOrigin = normalizeScopeOrigin(input.origin)
        if (!normalizedOrigin) {
          return { admitted: false, reason: 'invalid_origin', scopeRevision: run.scopeRevision }
        }
        const project = this.projects.project(run.projectId)
        // A faked vendor page of the project's lab is navigable through the lab gate, never a scan target.
        if (isLabProject(project) && this.isLabVendorOrigin(project.id, normalizedOrigin)) {
          return { admitted: false, reason: 'lab_vendor_host', scopeRevision: run.scopeRevision }
        }
        try {
          assetOriginForProject(project).parse(normalizedOrigin)
        } catch {
          return { admitted: false, reason: 'invalid_origin', scopeRevision: run.scopeRevision }
        }

        this.suggestCandidateHost(run, normalizedOrigin, input.source, Boolean(input.thirdParty))
        const withCand = this.run(run.id)
        const cand = withCand.candidates.find(
          c => (normalizeScopeOrigin(c.origin) ?? c.origin) === normalizedOrigin,
        )
        if (!cand) {
          return {
            admitted: false,
            reason: 'invalid_origin',
            scopeRevision: withCand.scopeRevision,
          }
        }
        if (input.thirdParty || cand.thirdParty) {
          return {
            admitted: false,
            reason: 'third_party',
            candidate: cand,
            scopeRevision: withCand.scopeRevision,
          }
        }
        if (this.isOriginDeclined(withCand.id, normalizedOrigin)) {
          return {
            admitted: false,
            reason: 'declined_by_operator',
            candidate: cand,
            scopeRevision: withCand.scopeRevision,
          }
        }
        if (withCand.approved.includes(cand.id)) {
          return {
            admitted: false,
            reason: 'already_approved',
            candidate: cand,
            scopeRevision: withCand.scopeRevision,
          }
        }

        const nextScopeRevision = withCand.scopeRevision + 1
        this.updateRun(withCand.id, {
          approved: [...withCand.approved, cand.id],
          scopeRevision: nextScopeRevision,
        })
        this.session.event(
          withCand.id,
          'asset.auto_admitted',
          `Auto-admitted host ${cand.origin} at scope revision ${nextScopeRevision}.`,
          {
            id: cand.id,
            origin: cand.origin,
            source: redact(input.source),
            anchor: input.anchor ?? null,
            reason: input.reason ?? 'dynamic_scope_admission',
            scopeRevision: nextScopeRevision,
          },
        )
        return {
          admitted: true,
          reason: 'admitted',
          candidate: cand,
          scopeRevision: nextScopeRevision,
        }
      },
      { behavior: 'immediate' },
    )
  }
}
