/**
 * Findings repository, layer 6 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * BOLA follow-up inventories (endpoint params, API dependencies, resource samples), second-order
 * canaries, lab telemetry, and benchmark runs.
 */
import { randomUUID } from 'node:crypto'
import { and, asc, desc, eq } from 'drizzle-orm'
import type {
  BenchmarkFunnel,
  FailureTaxonomyBucket,
  ParamLocation,
  SecondOrderCanaryStatus,
} from '../../../domain.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import {
  collectionPathFor,
  isOpaqueResourceId,
  type ResourceSampleRow,
} from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import type {
  ApiDependencyRow,
  BenchmarkRunRow,
  EndpointParamRow,
  LabTelemetryRow,
  SecondOrderCanaryRow,
} from '../store-session.ts'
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

  recordApiDependency(input: {
    runId: string
    producerEndpointId: string
    consumerEndpointId: string
    resourceKey: string
    sampleResourceIdHash?: string | null
    personaHandle?: string | null
    observedTransitions?: readonly string[]
    testedBola?: boolean
  }): ApiDependencyRow {
    const safeHash = input.sampleResourceIdHash
      ? redact(input.sampleResourceIdHash).slice(0, 64)
      : null
    const now = Date.now()
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.apiDependencies)
          .where(
            and(
              eq(tables.apiDependencies.runId, input.runId),
              eq(tables.apiDependencies.producerEndpointId, input.producerEndpointId),
              eq(tables.apiDependencies.consumerEndpointId, input.consumerEndpointId),
              eq(tables.apiDependencies.resourceKey, input.resourceKey),
            ),
          )
          .get()
        if (existing) {
          const mergedTransitions = [
            ...new Set([...existing.observedTransitions, ...(input.observedTransitions ?? [])]),
          ]
          return this.session.db
            .update(tables.apiDependencies)
            .set({
              sampleResourceIdHash: safeHash ?? existing.sampleResourceIdHash,
              personaHandle: input.personaHandle ?? existing.personaHandle,
              observedTransitions: mergedTransitions,
              testedBola: existing.testedBola || Boolean(input.testedBola),
            })
            .where(eq(tables.apiDependencies.id, existing.id))
            .returning()
            .get()!
        }
        return this.session.db
          .insert(tables.apiDependencies)
          .values({
            id: randomUUID(),
            runId: input.runId,
            producerEndpointId: input.producerEndpointId,
            consumerEndpointId: input.consumerEndpointId,
            resourceKey: input.resourceKey,
            sampleResourceIdHash: safeHash,
            personaHandle: input.personaHandle ?? null,
            observedTransitions: [...new Set(input.observedTransitions ?? [])],
            testedBola: Boolean(input.testedBola),
            createdAt: now,
          })
          .returning()
          .get()
      },
      { behavior: 'immediate' },
    )
  }

  listApiDependencies(runId: string): ApiDependencyRow[] {
    return this.session.db
      .select()
      .from(tables.apiDependencies)
      .where(eq(tables.apiDependencies.runId, runId))
      .orderBy(asc(tables.apiDependencies.createdAt))
      .all()
  }

  markApiDependencyTestedBola(id: string): ApiDependencyRow {
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.apiDependencies)
          .where(eq(tables.apiDependencies.id, id))
          .get()
        if (!existing) throw new Error('API dependency not found.')
        this.session.requireRun(existing.runId)
        return this.session.db
          .update(tables.apiDependencies)
          .set({ testedBola: true })
          .where(eq(tables.apiDependencies.id, id))
          .returning()
          .get()!
      },
      { behavior: 'immediate' },
    )
  }

  recordResourceSample(input: {
    runId: string
    ownerPersona: string
    resourceKey: string
    resourceId: string
    origin: string
    endpoint: string
    method: string
    mediaType?: string | null
    authenticated?: boolean
    /**
     * Collection the identifier belongs to. Defaults to the endpoint's collection so
     * `/invoices` and `/orders` keep separate ids for the same `id` field name.
     */
    collectionPath?: string
  }): ResourceSampleRow | null {
    const rawId = input.resourceId.trim()
    if (!rawId || rawId.length > 128) return null
    const redacted = redact(rawId)
    // Never persist credentials or token-like values as BOLA replay samples.
    const sample =
      redacted === rawId && isOpaqueResourceId(rawId, { keyed: true }) ? rawId : '[redacted]'
    const resourceKey = input.resourceKey.trim().slice(0, 128) || 'id'
    const origin = input.origin.trim()
    const endpoint = redact(input.endpoint).slice(0, 2048)
    const method = input.method.trim().toUpperCase() || 'GET'
    const collectionRaw = (input.collectionPath ?? collectionPathFor(endpoint))
      .split('?')[0]!
      .split('#')[0]!
      .trim()
    const collectionPath = collectionRaw
      ? (collectionRaw.startsWith('/') ? collectionRaw : `/${collectionRaw}`).slice(0, 512)
      : ''
    const t = tables.resourceSamples
    const now = Date.now()
    const fields = {
      resourceId: sample,
      endpoint,
      method,
      mediaType: input.mediaType ?? null,
      authenticated: Boolean(input.authenticated),
      updatedAt: now,
    }
    return this.session.transaction(
      () =>
        this.session.db
          .insert(t)
          .values({
            id: randomUUID(),
            runId: input.runId,
            ownerPersona: input.ownerPersona,
            resourceKey,
            collectionPath,
            origin,
            createdAt: now,
            ...fields,
          })
          .onConflictDoUpdate({
            target: [t.runId, t.ownerPersona, t.origin, t.collectionPath, t.resourceKey],
            set: fields,
            // A redacted sample never overwrites a replayable one already stored for the same key.
            ...(sample === '[redacted]' ? { setWhere: eq(t.resourceId, '[redacted]') } : {}),
          })
          .returning()
          .get() ??
        this.session.db
          .select()
          .from(t)
          .where(
            and(
              eq(t.runId, input.runId),
              eq(t.ownerPersona, input.ownerPersona),
              eq(t.origin, origin),
              eq(t.collectionPath, collectionPath),
              eq(t.resourceKey, resourceKey),
            ),
          )
          .get() ??
        null,
      { behavior: 'immediate' },
    )
  }

  listResourceSamples(runId: string): ResourceSampleRow[] {
    const t = tables.resourceSamples
    return this.session.db
      .select()
      .from(t)
      .where(eq(t.runId, runId))
      .orderBy(asc(t.collectionPath), asc(t.resourceKey), asc(t.createdAt))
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

  markSecondOrderCanarySurfaced(
    id: string,
    details: {
      surfacedOrigin: string
      surfacedEndpoint: string
      surfacedPersona?: string | null
      surfacedExchangeId?: string | null
      status?: 'surfaced' | 'verified'
    },
  ): SecondOrderCanaryRow {
    return this.session.transaction(
      () => {
        const existing = this.session.db
          .select()
          .from(tables.secondOrderCanaries)
          .where(eq(tables.secondOrderCanaries.id, id))
          .get()
        if (!existing) throw new Error('Second-order canary not found.')
        this.session.requireRun(existing.runId)
        const updated = this.session.db
          .update(tables.secondOrderCanaries)
          .set({
            surfacedOrigin: details.surfacedOrigin,
            surfacedEndpoint: redact(details.surfacedEndpoint),
            surfacedPersona: details.surfacedPersona ?? null,
            surfacedExchangeId: details.surfacedExchangeId ?? null,
            status: details.status ?? 'surfaced',
            surfacedAt: Date.now(),
          })
          .where(eq(tables.secondOrderCanaries.id, id))
          .returning()
          .get()!
        this.session.event(
          updated.runId,
          'second_order_canary.surfaced',
          `Second-order canary surfaced on ${updated.surfacedOrigin}${updated.surfacedEndpoint ?? ''}.`,
          {
            canaryId: updated.id,
            marker: updated.marker,
            injectedOrigin: updated.injectedOrigin,
            injectedEndpoint: updated.injectedEndpoint,
            surfacedOrigin: updated.surfacedOrigin,
            surfacedEndpoint: updated.surfacedEndpoint,
            surfacedPersona: updated.surfacedPersona,
            status: updated.status,
          },
        )
        return updated
      },
      { behavior: 'immediate' },
    )
  }

  listSecondOrderCanaries(runId: string, status?: SecondOrderCanaryStatus): SecondOrderCanaryRow[] {
    this.assertTenantRun(runId)
    const where = status
      ? and(
          eq(tables.secondOrderCanaries.runId, runId),
          eq(tables.secondOrderCanaries.status, status),
        )
      : eq(tables.secondOrderCanaries.runId, runId)
    return this.session.db
      .select()
      .from(tables.secondOrderCanaries)
      .where(where)
      .orderBy(desc(tables.secondOrderCanaries.createdAt))
      .all()
  }

  insertLabTelemetry(input: {
    runId: string
    exchangeId: string
    traceId: string
    routesHit: readonly string[]
    newLinesCovered: number
    sinkEventsCount: number
    hasUnhandledException: boolean
    artifactId: string
  }): LabTelemetryRow {
    const cleanRoutes = [...new Set(input.routesHit.map(r => redact(r)))]
    const newLinesCovered = Number.isFinite(input.newLinesCovered)
      ? Math.max(0, Math.round(input.newLinesCovered))
      : 0
    const sinkEventsCount = Number.isFinite(input.sinkEventsCount)
      ? Math.max(0, Math.round(input.sinkEventsCount))
      : 0
    return this.session.db
      .insert(tables.labTelemetry)
      .values({
        id: randomUUID(),
        runId: input.runId,
        exchangeId: input.exchangeId,
        traceId: input.traceId,
        routesHit: cleanRoutes,
        newLinesCovered,
        sinkEventsCount,
        hasUnhandledException: Boolean(input.hasUnhandledException),
        artifactId: input.artifactId,
        createdAt: Date.now(),
      })
      .onConflictDoUpdate({
        target: [tables.labTelemetry.runId, tables.labTelemetry.traceId],
        set: {
          exchangeId: input.exchangeId,
          routesHit: cleanRoutes,
          newLinesCovered,
          sinkEventsCount,
          hasUnhandledException: Boolean(input.hasUnhandledException),
          artifactId: input.artifactId,
        },
      })
      .returning()
      .get()
  }

  listLabTelemetry(runId: string): LabTelemetryRow[] {
    return this.session.db
      .select()
      .from(tables.labTelemetry)
      .where(eq(tables.labTelemetry.runId, runId))
      .orderBy(desc(tables.labTelemetry.createdAt))
      .all()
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
