/**
 * Runs repository, layer 4 of the class chain behind `RunsRepository` (`./runs.ts`): steps (the operator's
 * follow-ups), run status transitions, and the append-only, hash-chained `tenant_audit_log`.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq, inArray, sql } from 'drizzle-orm'
import type { OwaspCategory } from '../../../domain.ts'
import { isOpenStep } from '../../../step-status.ts'
import { type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { applyRunStatusCoTransitions } from './lifecycle-persistence.ts'
import { redact, redactZdrJsonValue } from '../../redact.ts'
import { isTerminalRunStatus } from '../../run-status.ts'
import * as tables from '../schema.ts'
import {
  TenantIsolationError,
  computeTenantAuditHash,
  normalizeTenantId,
  type AppendTenantAuditLogInput,
  type ChainStep,
  type RawTenantAuditRow,
  type Run,
  type TenantAuditLogEntry,
  type TenantAuditOutcome,
} from '../store-session.ts'
import { decodeRows, isRow, sqlNullable, sqlNumber, sqlText, type RowCodec } from './decode-row.ts'
import { own } from '../../interlock/owner.ts'
import { accountOf } from '../../../shared/unfinished-checks.ts'
import {
  eventFor,
  loadRun,
  On,
  Phase,
  run,
  Run as RunState,
  saveRun,
  statusOf,
} from '../run-machine.ts'
import {
  loadStep,
  type NoStep,
  OnStep,
  Step,
  step,
  stepStatusOf,
  UNANSWERED_BECAUSE,
} from '../step-machine.ts'
import { RunsEventsRepository } from './runs-events.ts'
import { SQLITE_CONSTRAINT_UNIQUE } from '../store-facade-migrations.ts'

const tenantAuditCodec: RowCodec<RawTenantAuditRow> = {
  source: 'tenant_audit_log',
  columns: {
    seq: sqlNumber,
    id: sqlText,
    tenant_id: sqlText,
    run_id: sqlNullable(sqlText),
    actor: sqlText,
    action: sqlText,
    resource_kind: sqlText,
    resource_id: sqlNullable(sqlText),
    outcome: sqlText,
    detail: sqlText,
    prev_hash: sqlText,
    entry_hash: sqlText,
    created_at: sqlNumber,
  },
}

/** True when `error` (or any error in its `.cause` chain) carries SQLite's typed `SQLITE_CONSTRAINT_UNIQUE` code. */
function isSqliteUniqueViolation(error: unknown): boolean {
  const seen = new Set<unknown>()
  for (let cur: unknown = error; cur && typeof cur === 'object' && !seen.has(cur);) {
    seen.add(cur)
    const rec = cur as { errcode?: unknown; cause?: unknown }
    if (rec.errcode === SQLITE_CONSTRAINT_UNIQUE) return true
    cur = rec.cause
  }
  return false
}
export abstract class RunsStepsAuditRepository extends RunsEventsRepository {
  listChainSteps(runId: string, goalRevision?: number): ChainStep[] {
    this.assertTenantRun(runId)
    if (goalRevision !== undefined)
      return this.runLists.goalChainSteps().all({ runId, goalRevision })
    return this.session.db
      .select()
      .from(tables.chainSteps)
      .where(eq(tables.chainSteps.runId, runId))
      .orderBy(asc(tables.chainSteps.seq), desc(tables.chainSteps.priority))
      .all()
  }

  /** Stores a follow-up of the operator, as a message that the model is to answer and a step with the id of that message. */
  addChainStep(
    run: Run,
    input: {
      title: string
      hypothesis: string
      category?: OwaspCategory | string
      priority?: number
      targetAssetIds: string[]
      skills?: string[]
      dependsOnFactIds?: string[]
      dependsOnStepIds?: string[]
      sourceOrigins?: string[]
    },
  ): ChainStep {
    const depFactIds = [...new Set(input.dependsOnFactIds ?? [])]
    const depStepIds = [...new Set(input.dependsOnStepIds ?? [])]
    return this.session.transaction(
      () => {
        const currentRun = this.run(run.id)
        const maxSeqRow = this.session.db
          .select({ value: sql<number>`COALESCE(MAX(${tables.chainSteps.seq}), 0)` })
          .from(tables.chainSteps)
          .where(eq(tables.chainSteps.runId, currentRun.id))
          .get()
        const origins = new Set<string>(input.sourceOrigins ?? [])
        for (const assetId of input.targetAssetIds) {
          const asset = currentRun.candidates.find(c => c.id === assetId)
          if (asset) origins.add(asset.origin)
        }
        const depFacts = depFactIds.length
          ? this.session.db
              .select()
              .from(tables.facts)
              .where(
                and(eq(tables.facts.runId, currentRun.id), inArray(tables.facts.id, depFactIds)),
              )
              .all()
          : []
        for (const f of depFacts) for (const o of [f.origin, ...f.sourceOrigins]) origins.add(o)
        const now = Date.now()
        const created = this.session.db
          .insert(tables.chainSteps)
          .values({
            id: this.session.message(
              currentRun.id,
              currentRun.coordinatorId,
              'operator',
              input.hypothesis,
            ),
            runId: currentRun.id,
            goalRevision: currentRun.goalRevision,
            scopeRevision: currentRun.scopeRevision,
            seq: Number(maxSeqRow?.value ?? 0) + 1,
            // Redact the full text first: truncating first can split a secret past the redactor.
            // kovo-cap: render:chain step title/hypothesis display width
            title: redact(input.title).slice(0, 200),
            hypothesis: redact(input.hypothesis).slice(0, 1200),
            category: input.category ?? 'misconfig-exposure',
            priority: Math.max(0, Math.min(100, Math.round(input.priority ?? 50))),
            targetAssetIds: [...new Set(input.targetAssetIds)],
            skills: [...new Set(input.skills ?? [])],
            dependsOnFactIds: depFactIds,
            dependsOnStepIds: depStepIds,
            status: stepStatusOf(Step.Waiting()),
            sourceOrigins: [...origins],
            createdAt: now,
            updatedAt: now,
          })
          .returning()
          .get()
        const needs = [
          ...depFactIds.map(toId => ({ toKind: 'fact' as const, toId })),
          ...depStepIds.map(toId => ({ toKind: 'step' as const, toId })),
        ]
        for (const to of needs)
          this.findings.addGraphEdge(currentRun.id, {
            fromKind: 'step',
            fromId: created.id,
            ...to,
            edgeKind: 'depends_on',
          })
        this.session.event(
          currentRun.id,
          'chain_step.created',
          `Follow-up #${created.seq}: ${created.title}`,
          {
            stepId: created.id,
            seq: created.seq,
            priority: created.priority,
            category: created.category,
          },
        )
        return created
      },
      { behavior: 'immediate' },
    )
  }

  /** The one writer of a step's `status`. */
  private readonly steps = own(step, {
    store: this.session,
    table: 'chain_steps',
    columns: ['status'],
    save: s => [stepStatusOf(s)],
    load: loadStep,
    born: [Step.Waiting()],
    deletable: ['Waiting', 'Answered', 'Unanswered', 'Canceled', 'Revoked'],
    together: () => {},
  })

  /** Tells a step what happened. When that ends the wait without the model, the operator reads why under the follow-up. */
  sendStep(stepId: string, event: OnStep): Result<Step, NoStep> {
    return this.session.transaction(
      () => {
        const row = this.session.db
          .select()
          .from(tables.chainSteps)
          .where(eq(tables.chainSteps.id, stepId))
          .get()
        if (!row) throw new Error('Chain step not found.')
        const { coordinatorId } = this.run(row.runId)
        const answer = this.steps.send(stepId, event)
        if (!answer.ok || stepStatusOf(answer.value) === row.status) return answer
        this.session.db
          .update(tables.chainSteps)
          .set({ updatedAt: Date.now() })
          .where(eq(tables.chainSteps.id, stepId))
          .run()
        // The chat writes the other two: the model's own answer, and that it was not reached.
        if (isOpenStep(row) && event.kind !== 'Answer' && event.kind !== 'Fail')
          this.session.message(
            row.runId,
            coordinatorId,
            'kovo',
            UNANSWERED_BECAUSE[event.kind],
            stepId,
          )
        return answer
      },
      { behavior: 'immediate' },
    )
  }

  /** Tells every step of the run that still waits for the model. Returns how many there were. */
  protected sendOpenSteps(runId: string, event: OnStep): number {
    const open = this.listChainSteps(runId).filter(isOpenStep)
    for (const { id } of open) unwrapOrThrow(this.sendStep(id, event), no => new Error(no))
    return open.length
  }

  /** The one writer of a run's `status`, `phase` and `unfinished_checks`. Its workers, steps, board and approvals change with it. */
  private readonly owner = own(run, {
    store: this.session,
    table: 'runs',
    columns: ['status', 'phase', 'unfinished_checks'],
    save: saveRun,
    load: loadRun,
    born: [RunState.Waiting({ phase: Phase.consent })],
    deletable: ['Waiting', 'Paused', 'OverBudget', 'Stopped', 'Failed', 'Complete'],
    together: (id, from, to) => {
      if (from.kind === to.kind) return
      applyRunStatusCoTransitions(
        {
          client: this.session.client,
          sendWorkers: (runId, event, outcome) => this.sendWorkers(runId, event, outcome),
          event: (runId, kind, message, detail) => this.session.event(runId, kind, message, detail),
          endSteps: runId => this.sendOpenSteps(runId, OnStep.RunEnded()),
        },
        { id, status: statusOf(from) },
        statusOf(to),
      )
      // Once anybody can read that the run is over, a power cut must not take back the end, its report, what was found before or
      // the stored answers that it rests on.
      if (isTerminalRunStatus(statusOf(to))) this.session.forceBlobsAtCommit(id)
    },
  })

  send(runId: string, event: On): Run {
    this.assertTenantRun(runId)
    const answer = this.owner.send(runId, event)
    if (!answer.ok) throw new Error(answer.error)
    return this.run(runId)
  }

  setStatus(run: Run, status: Exclude<Run['status'], 'complete'>) {
    this.send(run.id, eventFor(status))
  }

  /** Ends the run as complete, with what its own count of proof attempts says it lost. */
  finishRun(runId: string): void {
    this.send(runId, On.Finish({ unfinished: accountOf(this.run(runId).proofAttempts) }))
  }

  /** Fail closed if `tenantId` does not own `runId`, recording a denied audit entry. */
  assertRunTenantAccess(runId: string, tenantId: string, actor = 'operator'): void {
    const requested = normalizeTenantId(tenantId)
    if (this.session.tenantId && requested !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, requested, runId)
    }
    const owner = this.session.effectiveRunTenant(runId)
    if (owner === null) throw new Error(`Unknown run ${runId}`)
    if (owner !== requested) {
      this.appendTenantAuditLog({
        tenantId: requested,
        runId,
        actor,
        action: 'tenant.access_denied',
        resourceKind: 'run',
        resourceId: runId,
        outcome: 'denied',
        detail: { reason: 'Cross-tenant run access rejected.' },
      })
      throw new TenantIsolationError(requested, owner, runId)
    }
  }

  /** Append a hash-chained, PII/secret-scrubbed entry to the immutable `tenant_audit_log`. */
  appendTenantAuditLog(input: AppendTenantAuditLogInput): TenantAuditLogEntry {
    const tenantId = normalizeTenantId(input.tenantId)
    if (this.session.tenantId && tenantId !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, tenantId, 'tenant_audit_log')
    }
    const now = input.now ?? Date.now()
    const id = randomUUID()
    const actor = (input.actor || 'system').trim().slice(0, 128)
    const action = (input.action || 'unknown').trim().slice(0, 128)
    const resourceKind = (input.resourceKind || 'system').trim().slice(0, 64)
    const resourceId = input.resourceId ?? null
    const runId = input.runId ?? null
    const scrubbedDetail = redactZdrJsonValue(input.detail ?? {}) as Record<string, unknown>
    const detailJson = JSON.stringify(scrubbedDetail)

    const maxAttempts = 6
    for (let attempt = 1; ; attempt += 1) {
      try {
        return this.session.transaction(
          () => {
            const prevRow = this.session.client
              .prepare(
                'SELECT entry_hash FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1',
              )
              .get(tenantId) as { entry_hash: string } | undefined
            const prevHash = prevRow?.entry_hash ?? 'GENESIS'
            const entryHash = computeTenantAuditHash({
              id,
              tenantId,
              runId,
              actor,
              action,
              resourceKind,
              resourceId,
              outcome: input.outcome,
              detailJson,
              prevHash,
              createdAt: now,
            })

            const inserted = this.session.client
              .prepare(
                `INSERT INTO tenant_audit_log
             (id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              )
              .run(
                id,
                tenantId,
                runId,
                actor,
                action,
                resourceKind,
                resourceId,
                input.outcome,
                detailJson,
                prevHash,
                entryHash,
                now,
              )

            return {
              seq: Number(inserted.lastInsertRowid),
              id,
              tenantId,
              runId,
              actor,
              action,
              resourceKind,
              resourceId,
              outcome: input.outcome,
              detail: scrubbedDetail,
              prevHash,
              entryHash,
              createdAt: now,
            }
          },
          { behavior: 'immediate' },
        )
      } catch (error) {
        // Concurrent appenders racing on the (tenant_id, prev_hash) chain link surface as a typed UNIQUE violation.
        if (!isSqliteUniqueViolation(error) || attempt >= maxAttempts) throw error
      }
    }
  }

  /** Query append-only audit log entries strictly scoped to `tenantId`. */
  listTenantAuditLog(
    tenantId: string,
    options: { runId?: string; limit?: number } = {},
  ): TenantAuditLogEntry[] {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'tenant_audit_log')
    }
    const limit = Math.max(1, Math.min(1000, Math.trunc(options.limit ?? 200)))
    const raws = options.runId
      ? this.session.client
          .prepare(
            'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? AND run_id = ? ORDER BY seq ASC LIMIT ?',
          )
          .all(normalized, options.runId, limit)
      : this.session.client
          .prepare(
            'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq ASC LIMIT ?',
          )
          .all(normalized, limit)
    return decodeRows(tenantAuditCodec, raws).map(row => ({
      seq: row.seq,
      id: row.id,
      tenantId: row.tenant_id,
      runId: row.run_id,
      actor: row.actor,
      action: row.action,
      resourceKind: row.resource_kind,
      resourceId: row.resource_id,
      outcome: row.outcome as TenantAuditOutcome,
      detail: JSON.parse(row.detail) as Record<string, unknown>,
      prevHash: row.prev_hash,
      entryHash: row.entry_hash,
      createdAt: row.created_at,
    }))
  }

  /** Verify the cryptographic hash chain of all audit log entries for `tenantId`. */
  verifyTenantAuditLogChain(tenantId: string): {
    valid: boolean
    count: number
    brokenAtSeq?: number
  } {
    const normalized = normalizeTenantId(tenantId)
    if (this.session.tenantId && normalized !== this.session.tenantId) {
      throw new TenantIsolationError(this.session.tenantId, normalized, 'tenant_audit_log')
    }
    const rows = this.session.client
      .prepare(
        'SELECT seq, id, tenant_id, run_id, actor, action, resource_kind, resource_id, outcome, detail, prev_hash, entry_hash, created_at FROM tenant_audit_log WHERE tenant_id = ? ORDER BY seq ASC',
      )
      .all(normalized)
    let expectedPrev = 'GENESIS'
    for (const row of rows) {
      // A tampered column storage class is a broken link, reported like any other mismatch.
      if (!isRow(tenantAuditCodec, row) || row.prev_hash !== expectedPrev) {
        return { valid: false, count: rows.length, brokenAtSeq: Number(row.seq) }
      }
      const recomputed = computeTenantAuditHash({
        id: row.id,
        tenantId: row.tenant_id,
        runId: row.run_id,
        actor: row.actor,
        action: row.action,
        resourceKind: row.resource_kind,
        resourceId: row.resource_id,
        outcome: row.outcome,
        detailJson: row.detail,
        prevHash: row.prev_hash,
        createdAt: row.created_at,
      })
      if (recomputed !== row.entry_hash) {
        return { valid: false, count: rows.length, brokenAtSeq: Number(row.seq) }
      }
      expectedPrev = row.entry_hash
    }
    return { valid: true, count: rows.length }
  }
}
