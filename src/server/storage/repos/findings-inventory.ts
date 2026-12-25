/**
 * Findings repository, layer 6 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * BOLA follow-up inventories (endpoint params), second-order
 * canaries, lab telemetry, and benchmark runs.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq } from 'drizzle-orm'
import type { BenchmarkFunnel, FailureTaxonomyBucket, ParamLocation } from '../../../domain.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import * as tables from '../schema.ts'
import type { BenchmarkRunRow, EndpointParamRow, SecondOrderCanaryRow } from '../store-session.ts'
import { FindingsRemediationRepository } from './findings-remediation.ts'

export abstract class FindingsInventoryRepository extends FindingsRemediationRepository {
  upsertEndpointParam(input: {
    runId: string
    endpointId: string
    name: string
    location: ParamLocation
    inferredType?: string | null
    isCsrf?: boolean
    isObjectId?: boolean
    source: string
  }): EndpointParamRow {
    const now = Date.now()
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.endpointParams)
          .where(
            and(
              eq(tables.endpointParams.endpointId, input.endpointId),
              eq(tables.endpointParams.name, input.name),
              eq(tables.endpointParams.location, input.location),
            ),
          )
          .get()
        if (existing) {
          return this.session.db
            .update(tables.endpointParams)
            .set({
              inferredType: input.inferredType ?? existing.inferredType,
              isCsrf: existing.isCsrf || Boolean(input.isCsrf),
              isObjectId: existing.isObjectId || Boolean(input.isObjectId),
              source: input.source,
            })
            .where(eq(tables.endpointParams.id, existing.id))
            .returning()
            .get()!
        }
        return this.session.db
          .insert(tables.endpointParams)
          .values({
            id: randomUUID(),
            runId: input.runId,
            endpointId: input.endpointId,
            name: input.name,
            location: input.location,
            inferredType: input.inferredType ?? null,
            isCsrf: Boolean(input.isCsrf),
            isObjectId: Boolean(input.isObjectId),
            source: input.source,
            createdAt: now,
          })
          .returning()
          .get()
      },
      { behavior: 'immediate' },
    )
  }

  listEndpointParams(runId: string, endpointId?: string): EndpointParamRow[] {
    const where = endpointId
      ? and(
          eq(tables.endpointParams.runId, runId),
          eq(tables.endpointParams.endpointId, endpointId),
        )
      : eq(tables.endpointParams.runId, runId)
    return this.session.db
      .select()
      .from(tables.endpointParams)
      .where(where)
      .orderBy(asc(tables.endpointParams.createdAt))
      .all()
  }

  insertSecondOrderCanary(input: {
    runId: string
    assignmentId: string
    marker: string
    injectedOrigin: string
    injectedEndpoint: string
    injectedParam: string
    injectedPersona?: string | null
  }): SecondOrderCanaryRow {
    this.assertTenantRun(input.runId)
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.secondOrderCanaries)
          .where(eq(tables.secondOrderCanaries.marker, input.marker))
          .get()
        if (existing) {
          if (existing.runId === input.runId) return existing
          throw new Error('Second-order canary marker collision across runs.')
        }
        return this.session.db
          .insert(tables.secondOrderCanaries)
          .values({
            id: randomUUID(),
            runId: input.runId,
            assignmentId: input.assignmentId,
            marker: input.marker,
            injectedOrigin: input.injectedOrigin,
            injectedEndpoint: redact(input.injectedEndpoint),
            injectedParam: redact(input.injectedParam),
            injectedPersona: input.injectedPersona ?? null,
            surfacedOrigin: null,
            surfacedEndpoint: null,
            surfacedPersona: null,
            surfacedExchangeId: null,
            status: 'planted',
            createdAt: Date.now(),
            surfacedAt: null,
          })
          .returning()
          .get()
      },
      { behavior: 'immediate' },
    )
  }

  insertBenchmarkRun(input: {
    id?: string
    suite: string
    gitSha: string
    modelRoutingConfig?: Record<string, unknown>
    targetsTotal: number
    confirmedCount: number
    falsePositiveCount: number
    funnelCounts: BenchmarkFunnel
    failureTaxonomy: Record<FailureTaxonomyBucket, number>
    totalCostUsd?: number
    durationMs?: number
  }): BenchmarkRunRow {
    const cleanRouting = input.modelRoutingConfig ? redactJsonValue(input.modelRoutingConfig) : {}
    const nonNegInt = (v: number | undefined) =>
      typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.round(v)) : 0
    const nonNegNum = (v: number | undefined) =>
      typeof v === 'number' && Number.isFinite(v) ? Math.max(0, v) : 0
    return this.session.db
      .insert(tables.benchmarkRuns)
      .values({
        id: input.id ?? randomUUID(),
        suite: input.suite,
        gitSha: input.gitSha,
        modelRoutingConfig: cleanRouting,
        targetsTotal: nonNegInt(input.targetsTotal),
        confirmedCount: nonNegInt(input.confirmedCount),
        falsePositiveCount: nonNegInt(input.falsePositiveCount),
        funnelCounts: input.funnelCounts,
        failureTaxonomy: input.failureTaxonomy,
        totalCostUsd: nonNegNum(input.totalCostUsd),
        durationMs: nonNegInt(input.durationMs),
        createdAt: Date.now(),
      })
      .returning()
      .get()
  }

  listBenchmarkRuns(suite?: string, limit = 50): BenchmarkRunRow[] {
    const capped =
      typeof limit === 'number' && Number.isFinite(limit)
        ? Math.min(Math.max(1, Math.round(limit)), 500)
        : 50
    const query = suite
      ? this.session.db
          .select()
          .from(tables.benchmarkRuns)
          .where(eq(tables.benchmarkRuns.suite, suite))
      : this.session.db.select().from(tables.benchmarkRuns)
    return query.orderBy(desc(tables.benchmarkRuns.createdAt)).limit(capped).all()
  }

  getLatestBenchmarkRun(suite: string): BenchmarkRunRow | null {
    return (
      this.session.db
        .select()
        .from(tables.benchmarkRuns)
        .where(eq(tables.benchmarkRuns.suite, suite))
        .orderBy(desc(tables.benchmarkRuns.createdAt))
        .limit(1)
        .get() ?? null
    )
  }
}
