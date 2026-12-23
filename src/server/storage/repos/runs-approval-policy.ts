/**
 * Runs repository, layer 7 of the class chain behind `RunsRepository` (`./runs.ts`): approval policy,
 * similar-endpoint / bulk approvals, approved-pattern removal, and candidate-host / dynamic-origin
 * admission.
 */
import { eq } from 'drizzle-orm'
import {
  assetOriginForEnvironment,
  type ApprovalPolicy,
  type ApprovedEndpointPattern,
  type Candidate,
  type DnsSource,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { Run } from '../store-session.ts'
import {
  commitStaleApprovalCancelOnThrow,
  grantUnscopedRouteLease,
} from './runs-approval-decisions.ts'
import { deriveDefaultEnvironmentMode } from './runs-lifecycle.ts'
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
        const project = this.projects.project(currentRun.projectId)
        const derivedEnvironmentMode = !this.hasExplicitEnvironmentMode(currentRun.id)
          ? deriveDefaultEnvironmentMode(
              project.environment,
              currentRun.capabilityTier,
              approvalPolicy,
            )
          : undefined
        this.updateRun(currentRun.id, {
          approvalPolicy,
          ...(derivedEnvironmentMode !== undefined &&
          derivedEnvironmentMode !== currentRun.environmentMode
            ? { environmentMode: derivedEnvironmentMode }
            : {}),
        })
        let autoApprovedCount = 0
        if (approvalPolicy === 'yolo') {
          const now = Date.now()
          const pending = this.listApprovalRequests(currentRun.id, 'pending')
          for (const req of pending) {
            if (req.scopeRevision !== currentRun.scopeRevision) {
              this.session.db
                .update(tables.approvalRequests)
                .set({ status: 'canceled', decidedAt: now })
                .where(eq(tables.approvalRequests.id, req.id))
                .run()
              continue
            }
            this.session.db
              .update(tables.approvalRequests)
              .set({
                status: 'approved',
                decidedBy: 'auto-yolo',
                decidedAt: now,
                riskLevel: 'low',
                policyNote:
                  'Auto-approved when operator switched Tier 3 policy to YOLO autonomous mode.',
              })
              .where(eq(tables.approvalRequests.id, req.id))
              .run()
            autoApprovedCount += 1
            // kovo-cap: render:event-message path preview
            this.session.event(
              currentRun.id,
              'approval.auto_approved',
              `Auto-approved ${req.method} ${req.origin}${req.pathAndQuery.slice(0, 80)} via YOLO policy switch.`,
              {
                approvalId: req.id,
                assignmentId: req.assignmentId,
                decidedBy: 'auto-yolo',
              },
            )
          }
        }
        this.session.event(
          currentRun.id,
          'approval.policy_changed',
          `Tier 3 approval policy switched from ${previous} to ${approvalPolicy}.`,
          {
            previous,
            approvalPolicy,
            autoApprovedCount,
          },
        )
        this.session.message(
          currentRun.id,
          currentRun.coordinatorId,
          'kovo',
          `Tier 3 approval policy updated to ${approvalPolicy}${autoApprovedCount > 0 ? ` (${autoApprovedCount} pending ${autoApprovedCount === 1 ? 'request' : 'requests'} auto-approved)` : ''}.`,
        )
      },
      { behavior: 'immediate' },
    )
  }

  approveSimilarEndpoint(run: Run, approvalId: string) {
    const staleHost = {
      session: this.session,
      run: (id: string) => this.run(id),
      getApprovalRequest: (runId: string, id: string) => this.getApprovalRequest(runId, id),
    }
    commitStaleApprovalCancelOnThrow(staleHost, () =>
      this.session.transaction(
        () => {
          const currentRun = this.run(run.id)
          const existing = this.getApprovalRequest(currentRun.id, approvalId)
          this.applyRouteOrPrefixApproval(currentRun, existing, {
            mode: 'route',
            allowAlreadyApproved: true,
            now: Date.now(),
          })
        },
        { behavior: 'immediate' },
      ),
    )
  }

  /**
   * Operator "Approve all pending": acts ONLY on `approvalIds` (the cards the operator saw). Rows created
   * after the client's snapshot are left pending, and a listed row already past `expiresAt` is skipped
   * (the run actor settles it to `expired`) — the bulk action never widens beyond the visible set.
   */
  approveAllPending(run: Run, approvalIds: readonly string[]): number {
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        const now = Date.now()
        const visible = new Set(approvalIds)
        const pending = this.listApprovalRequests(currentRun.id, 'pending').filter(req =>
          visible.has(req.id),
        )
        let approvedCount = 0
        let leaseWithheldCount = 0
        let lapsedCount = 0
        for (const req of pending) {
          if (req.scopeRevision !== currentRun.scopeRevision) {
            this.session.db
              .update(tables.approvalRequests)
              .set({ status: 'canceled', decidedAt: now })
              .where(eq(tables.approvalRequests.id, req.id))
              .run()
            continue
          }
          if (req.expiresAt <= now) {
            lapsedCount += 1
            continue
          }
          // Same fail-closed lease gate as unscoped `decide_approval`: ineligible cards approve once.
          const leaseWithheld = grantUnscopedRouteLease(this, currentRun, req)
          if (leaseWithheld) leaseWithheldCount += 1
          this.session.db
            .update(tables.approvalRequests)
            .set({
              status: 'approved',
              decidedBy: 'operator',
              decidedAt: now,
              policyNote: `Batch-approved by operator (Approve all pending)${leaseWithheld ? `; no route lease (${leaseWithheld})` : ''}.`,
            })
            .where(eq(tables.approvalRequests.id, req.id))
            .run()
          approvedCount += 1
        }
        this.session.event(
          currentRun.id,
          'approval.batch_approved',
          `Operator batch-approved ${approvedCount} pending Tier 3 ${approvedCount === 1 ? 'request' : 'requests'}` +
            (lapsedCount > 0 ? ` (${lapsedCount} past expiry left for settlement).` : '.'),
          { approvedCount, leaseWithheldCount },
        )
        if (approvedCount > 0) {
          this.session.message(
            currentRun.id,
            currentRun.coordinatorId,
            'kovo',
            `Batch-approved ${approvedCount} pending Tier 3 ${approvedCount === 1 ? 'probe' : 'probes'}.`,
          )
        }
        return approvedCount
      },
      { behavior: 'immediate' },
    )
  }

  removeApprovedPattern(
    run: Run,
    input: {
      origin: string
      method: string
      pathPattern: string
      scopeRevision?: number | undefined
    },
  ): ApprovedEndpointPattern[] {
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        const normalizedOrigin = normalizeScopeOrigin(input.origin) ?? input.origin.trim()
        const normalizedMethod = input.method.trim().toUpperCase()
        const normalizedPattern = input.pathPattern.trim()
        const targetScopeRevision = input.scopeRevision ?? currentRun.scopeRevision

        const matchingLeases = this.listApprovalLeases(currentRun.id, 'active').filter(
          lease =>
            (normalizeScopeOrigin(lease.origin) ?? lease.origin.trim()) === normalizedOrigin &&
            lease.method.trim().toUpperCase() === normalizedMethod &&
            lease.routePattern.trim() === normalizedPattern &&
            lease.scopeRevision === targetScopeRevision,
        )
        for (const lease of matchingLeases) {
          this.revokeApprovalLease(
            currentRun,
            lease.id,
            'Approved endpoint pattern removed by operator.',
          )
        }

        if (matchingLeases.length === 0) {
          throw new Error('Approved endpoint pattern not found.')
        }
        const remaining = this.syncProjectedPatterns(currentRun.id, currentRun.scopeRevision)
        this.session.event(
          currentRun.id,
          'approval.pattern_removed',
          `Removed approved endpoint pattern ${normalizedMethod} ${normalizedOrigin}${normalizedPattern}.`,
          {
            origin: normalizedOrigin,
            method: normalizedMethod,
            pathPattern: normalizedPattern,
            removedCount: matchingLeases.length,
          },
        )
        return remaining
      },
      { behavior: 'immediate' },
    )
  }

  suggestCandidateHost(
    run: Run,
    origin: string,
    source: string,
    thirdParty = false,
    dnsSource?: DnsSource | null,
  ) {
    return this.session.transaction(
      () => {
        // Only classifier-backed callers (DNS evidence) may refresh a stored classification; bare worker suggestions never do.
        const reclassified =
          dnsSource !== undefined &&
          this.projects.reconcileRunCandidateClassification(run.id, origin, {
            thirdParty,
            dnsSource,
          }).changed
        const currentRun = this.run(run.id)
        if (currentRun.candidates.some(candidate => candidate.origin === origin)) {
          return { added: false, origin, ...(reclassified ? { reclassified: true as const } : {}) }
        }
        const asset = this.projects.saveCandidate(
          currentRun.projectId,
          {
            origin,
            source: redact(source),
            thirdParty,
            ...(dnsSource !== undefined ? { dnsSource } : {}),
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
          ...(reclassified ? { reclassified: true as const } : {}),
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
   * Canonical server-side gate for every dynamic/automatic scope admission (Phase-0 subdomain
   * auto-admit, local-lab runner boot, etc.). Enforces operator-declined persistence (`R2-H-5`),
   * refuses third-party origins, bumps `scopeRevision`, and emits `asset.auto_admitted`.
   */
  admitDynamicOrigin(input: {
    runId: string
    origin: string
    source: string
    thirdParty?: boolean
    dnsSource?: DnsSource | null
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
        try {
          assetOriginForEnvironment(project.environment).parse(normalizedOrigin)
        } catch {
          return { admitted: false, reason: 'invalid_origin', scopeRevision: run.scopeRevision }
        }
        // A faked vendor page of the project's lab is navigable through the lab gate, never a scan target.
        if (
          project.environment === 'local-lab' &&
          this.isLabVendorOrigin(project.id, normalizedOrigin)
        ) {
          return { admitted: false, reason: 'lab_vendor_host', scopeRevision: run.scopeRevision }
        }

        this.suggestCandidateHost(
          run,
          normalizedOrigin,
          input.source,
          Boolean(input.thirdParty),
          input.dnsSource,
        )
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
