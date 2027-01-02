/**
 * Runs repository, layer 9 of the class chain behind `RunsRepository` (`./runs.ts`): worker discovery,
 * scope revisions with transitive revocation of derived artifacts (workers, digests, board
 * messages), and goal revisions.
 */
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { OnWorker } from '../assignment-machine.ts'
import { On } from '../run-machine.ts'
import { OnStep } from '../step-machine.ts'
import { and, eq, inArray } from 'drizzle-orm'
import {
  assetOriginForProject,
  canReviewScope,
  isLabProject,
  type CapabilityTier,
  type RunCommand,
} from '../../../domain.ts'
import { workerSubjectOf } from '../../../shared/worker-subject.ts'
import { hiddenText } from '../../core/redact/hidden-text.ts'
import { redact } from '../../redact.ts'
import { availableReviewChecks } from '../../review-plan.ts'
import * as tables from '../schema.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { inventoryTitle, type Run } from '../store-session.ts'
import { RunsArtifactsRepository } from './runs-artifacts.ts'

/** Only live assignments are canceled; `failed` / `complete` / `canceled` rows keep their terminal outcome. */
export abstract class RunsScopeRepository extends RunsArtifactsRepository {
  protected discover(run: Run) {
    if (run.phase !== 'consent' || run.status !== 'waiting')
      throw new Error('Discovery has already started.')
    const project = this.projects.project(run.projectId)
    this.session.event(run.id, 'discovery.consented', 'Discovery consent recorded.', {
      actorId: this.session.workspace.actorId,
      seeds: project.seeds,
    })
    const assets = this.session.db
      .select()
      .from(tables.projectAssets)
      .where(eq(tables.projectAssets.projectId, run.projectId))
      .all()
    // The rows come in the order of their addresses, and the first approved one is the run's target (`runPrimaryOriginOf`). In a
    // lab that is the app, its seed: never the gateway or API beside it, whose name may sort first.
    const isApp = (asset: { origin: string }) =>
      isLabProject(project) && project.seeds.includes(asset.origin)
    const inventory = [...assets.filter(isApp), ...assets.filter(asset => !isApp(asset))]
    this.send(run.id, On.Approve({ phase: 'discovery' }))
    const worker = this.makeWorker(
      run,
      'discovery',
      undefined,
      'Asset inventory',
      'Review supplied project records and attribute the candidate origins.',
    )
    const initial = this.recordInventory(run, worker, inventoryTitle, inventory)
    unwrapOrThrow(
      this.sendWorker(worker.id, OnWorker.Finish(), {
        outcome: 'Reviewed supplied project records.',
      }),
      no => new Error(no),
    )
    this.session.message(
      run.id,
      worker.id,
      'worker',
      hiddenText`Recorded ${inventory.length} candidates from supplied project records.`,
      undefined,
      [initial.id],
    )
    this.send(run.id, On.Ask({ phase: 'review' }))
    this.updateRun(run.id, {
      candidates: inventory.map(asset => ({ ...asset, sourceEvidenceId: initial.id })),
    })
    this.session.event(
      run.id,
      'discovery.complete',
      'Discovery complete. Review scope and capability tier to continue.',
    )
    this.session.message(
      run.id,
      run.coordinatorId,
      'kovo',
      hiddenText`Review the candidate hosts, capability tier, and personas before approving assessment.`,
    )
  }

  // --- Transitive Scope Revocation ---

  private applyTransitiveRevocation(
    run: Run,
    approvedIds: readonly string[],
    approvedOrigins: ReadonlySet<string>,
    scopeRevision: number,
  ) {
    const approvedIdSet = new Set(approvedIds)
    // Benign auth/asset hops remain valid provenance after a target origin is revoked.
    const provenanceOrigins = this.provenanceOriginsFor(run)
    const provenanceAllowed = (origin: string) =>
      approvedOrigins.has(origin) || provenanceOrigins.has(normalizeScopeOrigin(origin) ?? origin)
    const allFacts = this.session.db
      .select()
      .from(tables.facts)
      .where(eq(tables.facts.runId, run.id))
      .all()
    const allSteps = this.session.db
      .select()
      .from(tables.chainSteps)
      .where(eq(tables.chainSteps.runId, run.id))
      .all()
    const allAssignments = this.workerList(run.id)
    const allEdges = this.findings.listGraphEdges(run.id)

    // Build downstream propagation graph: upstream node key -> downstream node keys
    const downstream = new Map<string, Set<string>>()
    const addLink = (fromKey: string, toKey: string) => {
      let set = downstream.get(fromKey)
      if (!set) {
        set = new Set()
        downstream.set(fromKey, set)
      }
      set.add(toKey)
    }

    for (const edge of allEdges) {
      const fromKey = `${edge.fromKind}:${edge.fromId}`
      const toKey = `${edge.toKind}:${edge.toId}`
      if (edge.edgeKind === 'depends_on' || edge.edgeKind === 'derived_from') {
        // from depends on to -> taint flows from `to` to `from`
        addLink(toKey, fromKey)
      } else if (
        edge.edgeKind === 'yields' ||
        edge.edgeKind === 'spawns' ||
        edge.edgeKind === 'proves'
      ) {
        // from produces/spawns/proves to -> taint flows from `from` to `to`
        addLink(fromKey, toKey)
      }
    }

    // Also incorporate explicit foreign-key dependency links
    for (const step of allSteps) {
      const stepKey = `step:${step.id}`
      for (const fId of step.dependsOnFactIds) addLink(`fact:${fId}`, stepKey)
      for (const sId of step.dependsOnStepIds) addLink(`step:${sId}`, stepKey)
    }
    for (const worker of allAssignments) {
      const wKey = `assignment:${worker.id}`
      for (const fId of worker.parentFactIds) addLink(`fact:${fId}`, wKey)
      const subject = workerSubjectOf(worker)
      if (subject.kind === 'plan_step') addLink(`step:${subject.stepId}`, wKey)
    }
    for (const fact of allFacts) {
      addLink(`assignment:${fact.assignmentId}`, `fact:${fact.id}`)
    }

    const taintedNodes = new Set<string>()
    const queue: string[] = []
    const enqueue = (key: string) => {
      if (taintedNodes.has(key)) return
      taintedNodes.add(key)
      queue.push(key)
    }

    // Seed with directly affected facts, steps, assignments
    for (const fact of allFacts) {
      if (
        !approvedOrigins.has(fact.origin) ||
        fact.sourceOrigins.some(o => !provenanceAllowed(o))
      ) {
        enqueue(`fact:${fact.id}`)
      }
    }
    for (const step of allSteps) {
      if (
        step.sourceOrigins.some(o => !provenanceAllowed(o)) ||
        step.targetAssetIds.some(aid => !approvedIdSet.has(aid))
      ) {
        enqueue(`step:${step.id}`)
      }
    }
    for (const worker of allAssignments) {
      if (worker.phase === 'discovery') continue
      const touchesUnapproved =
        (worker.assetId !== null && !approvedIdSet.has(worker.assetId)) ||
        worker.sourceOrigins.some(o => !provenanceAllowed(o)) ||
        this.findings.brokerOrigins(worker).some(o => !provenanceAllowed(o))
      if (touchesUnapproved) enqueue(`assignment:${worker.id}`)
    }

    // BFS transitive propagation
    while (queue.length) {
      const current = queue.shift()!
      const neighbors = downstream.get(current)
      if (!neighbors) continue
      for (const next of neighbors) enqueue(next)
    }

    const taintedFactIds: string[] = []
    const taintedStepIds: string[] = []
    const canceledAssignmentIds: string[] = []

    for (const key of taintedNodes) {
      const [kind, itemId] = key.split(':')
      if (itemId === undefined) continue
      if (kind === 'fact') taintedFactIds.push(itemId)
      else if (kind === 'step') taintedStepIds.push(itemId)
      else if (kind === 'assignment') canceledAssignmentIds.push(itemId)
    }

    if (taintedFactIds.length) {
      this.session.db
        .update(tables.facts)
        .set({ tainted: true })
        .where(and(eq(tables.facts.runId, run.id), inArray(tables.facts.id, taintedFactIds)))
        .run()
    }

    for (const { id } of allSteps)
      if (taintedStepIds.includes(id))
        unwrapOrThrow(this.sendStep(id, OnStep.RevokeScope()), no => new Error(no))

    // Work that had already ended keeps its end.
    for (const { id } of allAssignments)
      if (canceledAssignmentIds.includes(id))
        this.sendWorker(id, OnWorker.Cancel(), { outcome: 'Scope revoked.' })

    const boardTaint = this.taintBoardMessagesForRevokedOrigins(run.id, approvedOrigins)

    if (taintedFactIds.length || taintedStepIds.length || canceledAssignmentIds.length) {
      const posts = boardTaint.taintedMessageIds.length
      const tainted = hiddenText`${taintedFactIds.length} facts, ${taintedStepIds.length} steps, ${posts} board posts`
      this.session.event(
        run.id,
        'scope.revoked',
        hiddenText`Scope revision ${scopeRevision} tainted ${tainted}, and canceled ${canceledAssignmentIds.length} assignments.`,
        { scopeRevision, taintedFactIds, taintedStepIds, canceledAssignmentIds, ...boardTaint },
      )
    }
  }

  protected setScope(run: Run, cmd: Extract<RunCommand, { action: 'scope' }>) {
    const { assetIds, expectedScopeRevision, saveProject } = cmd
    if (run.scopeRevision !== expectedScopeRevision) {
      throw new Error('Scope changed since you opened this review.')
    }
    if (!canReviewScope(run.phase, run.status)) {
      throw new Error('Scope changes are unavailable in this phase.')
    }
    const approved = [...new Set(assetIds)]
    if (approved.some(id => !run.candidates.some(asset => asset.id === id))) {
      throw new Error('Select assets from this run’s inventory.')
    }
    const project = this.projects.project(run.projectId)
    const originValidator = assetOriginForProject(project)
    for (const id of approved) {
      const asset = run.candidates.find(c => c.id === id)
      if (asset) originValidator.parse(asset.origin)
    }
    if (run.phase === 'review' && approved.length === 0) {
      throw new Error('Approve at least one host to start assessment.')
    }

    const capabilityTier: CapabilityTier = cmd.capabilityTier ?? run.capabilityTier

    // Validate approved persona IDs belong to this project
    const approvedPersonaIds =
      cmd.approvedPersonaIds !== undefined
        ? [...new Set(cmd.approvedPersonaIds)]
        : run.approvedPersonaIds
    if (approvedPersonaIds.length) {
      if (capabilityTier < 2) {
        throw new Error('Persona credentials require Capability Tier 2 or Tier 3.')
      }
      const validIds = new Set(this.session.listProjectPersonas(run.projectId).map(p => p.id))
      if (approvedPersonaIds.some(pid => !validIds.has(pid))) {
        throw new Error('Select personas registered in this project.')
      }
    }

    const scopeRevision = run.scopeRevision + 1
    const removed = run.approved.filter(id => !approved.includes(id))
    const added = approved.filter(id => !run.approved.includes(id))
    const approvedOrigins = new Set(
      run.candidates.filter(a => approved.includes(a.id)).map(a => a.origin),
    )

    const phase =
      run.phase === 'review'
        ? 'threat_model'
        : added.length && run.phase === 'verification'
          ? 'investigation'
          : run.phase

    const plan = run.reviewPlan
    let reviewPlan = plan
    if (plan?.status === 'ready' && added.length) {
      const priorAssets = run.candidates.filter(asset => run.approved.includes(asset.id))
      const priorChecks = priorAssets.length ? availableReviewChecks(priorAssets) : []
      const currentChecks = availableReviewChecks(
        run.candidates.filter(asset => approved.includes(asset.id)),
      )
      if (currentChecks.some(check => !priorChecks.includes(check))) {
        reviewPlan = {
          status: 'pending',
          goalMessageId: plan.goalMessageId,
          previous: { checks: plan.checks, source: plan.source },
        }
      }
    }

    if (run.phase === 'review') this.send(run.id, On.Approve({ phase }))
    else if (phase !== run.phase) this.send(run.id, On.Enter({ phase }))
    const updated = this.updateRun(run.id, {
      approved,
      scopeRevision,
      reviewPlan,
      capabilityTier,
      approvedPersonaIds,
      ...(cmd.approvalPolicy !== undefined ? { approvalPolicy: cmd.approvalPolicy } : {}),
      ...(cmd.budgetUsd !== undefined ? { budgetUsd: cmd.budgetUsd } : {}),
      ...(cmd.budgetRequests !== undefined ? { budgetRequests: cmd.budgetRequests } : {}),
      ...(cmd.maxRpsPerOrigin !== undefined ? { maxRpsPerOrigin: cmd.maxRpsPerOrigin } : {}),
    })

    // R2-H-5: Persist operator-declined/excluded origins so Phase-0 auto-admission can never
    // override scope-review deselection; an explicit re-approval in a later setScope clears it.
    const declinedSet = new Set(this.getDeclinedOrigins(run.id))
    const approvedSet = new Set(approved)
    for (const asset of updated.candidates) {
      const norm = this.normalizeDeclinedOrigin(asset.origin)
      if (!norm) continue
      if (approvedSet.has(asset.id)) {
        declinedSet.delete(norm)
      } else {
        declinedSet.add(norm)
      }
    }
    const declinedOrigins = this.writeDeclinedOrigins(run.id, declinedSet)

    if (saveProject) {
      this.session.db
        .update(tables.projects)
        .set({
          defaultScope: run.candidates
            .filter(asset => approved.includes(asset.id))
            .map(asset => asset.origin),
        })
        .where(eq(tables.projects.id, run.projectId))
        .run()
    }

    if (removed.length) {
      this.applyTransitiveRevocation(updated, approved, approvedOrigins, scopeRevision)
    }

    this.session.event(
      run.id,
      'scope.approved',
      hiddenText`Recorded scope revision ${scopeRevision} (Tier ${capabilityTier}).`,
      {
        actorId: this.session.workspace.actorId,
        scopeRevision,
        capabilityTier,
        approvedPersonaIds,
        approved: updated.candidates
          .filter(asset => approved.includes(asset.id))
          .map(asset => asset.origin),
        excluded: updated.candidates
          .filter(asset => !approved.includes(asset.id))
          .map(asset => asset.origin),
        declinedOrigins,
        removed,
        added,
      },
    )
    const hosts = approved.length === 1 ? hiddenText`host` : hiddenText`hosts`
    this.session.message(
      run.id,
      run.coordinatorId,
      'kovo',
      hiddenText`Scope revision ${scopeRevision} approved for ${approved.length} ${hosts} at Tier ${capabilityTier}.`,
    )
  }

  protected revise(run: Run, input: string) {
    if (run.phase === 'complete') throw new Error('Create a new run to change a completed goal.')
    const goal = redact(input)
    const revision = run.goalRevision + 1
    const phase = ['investigation', 'verification'].includes(run.phase) ? 'threat_model' : run.phase
    if (run.reviewPlan?.status === 'pending') {
      this.session.message(
        run.id,
        run.coordinatorId,
        'kovo',
        hiddenText`This goal was superseded by a revision.`,
        run.reviewPlan.goalMessageId,
      )
    }
    const goalMessageId = this.session.message(
      run.id,
      run.coordinatorId,
      'operator',
      `Revised goal: ${goal}`,
    )
    if (phase !== run.phase) this.send(run.id, On.Enter({ phase }))
    this.updateRun(run.id, {
      goal,
      goalRevision: revision,
      reviewPlan: { status: 'pending', goalMessageId },
    })
    for (const assignment of this.workerList(run.id)) {
      if (assignment.goalRevision === run.goalRevision && assignment.phase !== 'discovery') {
        // Work that had already ended keeps its end.
        this.sendWorker(assignment.id, OnWorker.Cancel(), {
          outcome: 'Superseded by a goal revision.',
        })
      }
    }
    this.sendOpenSteps(run.id, OnStep.ReviseGoal())
    this.session.event(run.id, 'goal.revised', hiddenText`Goal revision ${revision} recorded.`, {
      actorId: this.session.workspace.actorId,
      revision,
      goal,
    })
  }
}
