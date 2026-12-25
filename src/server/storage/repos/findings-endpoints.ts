/**
 * Endpoint inventory writes behind `FindingsRepository` (`./findings.ts`): endpoint upserts,
 * exercised-request probes (404s never self-register unrecorded routes), and the exchange
 * evidence summary that backs a coverage status. Facade collaborators arrive via `FindingsFacadeHost`.
 */
import { randomUUID } from 'node:crypto'
import { and, eq, inArray } from 'drizzle-orm'
import type { CodeLocation, EndpointSource } from '../../../domain.ts'
import { normalizeOriginForCoverage } from '../../coverage-category.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { RESOURCE_STATIC_ASSET_RE } from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import type { DbSession, EndpointRow } from '../store-session.ts'
import type { FindingsFacadeHost } from './findings-host.ts'

/** Exchanges of the run that back a coverage status, and the route the first of them exercised. */
export function inspectCoverageExchanges(
  db: DbSession['db'],
  runId: string,
  origin: string,
  candidateExchangeIds: readonly string[],
): { verifiedExchangeIds: string[]; inferredRouteFromExchange: string | null } {
  const targetOrigin = normalizeOriginForCoverage(origin)
  const ids = [...new Set(candidateExchangeIds.map(id => id.trim()).filter(Boolean))]
  const rows = db
    .select({
      id: tables.brokerExchanges.id,
      origin: tables.brokerExchanges.origin,
      method: tables.brokerExchanges.method,
      pathAndQuery: tables.brokerExchanges.pathAndQuery,
    })
    .from(tables.brokerExchanges)
    .where(and(eq(tables.brokerExchanges.runId, runId), inArray(tables.brokerExchanges.id, ids)))
    .all()
  const rowById = new Map(rows.map(r => [r.id, r]))
  const verified = ids.flatMap(id => {
    const row = rowById.get(id)
    return row && normalizeOriginForCoverage(row.origin) === targetOrigin ? [row] : []
  })
  const first = verified[0]
  return {
    verifiedExchangeIds: verified.map(row => row.id),
    inferredRouteFromExchange: first
      ? `${first.method.toUpperCase()} ${first.pathAndQuery.split('?')[0] || '/'}`
      : null,
  }
}

export type UpsertEndpointInput = {
  runId: string
  scopeRevision?: number
  origin: string
  method: string
  pathTemplate: string
  source: EndpointSource
  framework?: string | null
  authRequirement?: string | null
  ownershipGuard?: string | null
  sinkKinds?: readonly string[]
  testedClasses?: readonly string[]
  codeLocation?: CodeLocation | null
}

export function upsertEndpointWith(
  host: FindingsFacadeHost,
  input: UpsertEndpointInput,
): EndpointRow {
  host.assertTenantRun(input.runId)
  const method = input.method.trim().toUpperCase()
  const pathTemplate = input.pathTemplate.trim()
  const now = Date.now()
  return host.session.transaction(
    () => {
      const resolvedScopeRev =
        typeof input.scopeRevision === 'number' && Number.isFinite(input.scopeRevision)
          ? Math.max(0, Math.round(input.scopeRevision))
          : (host.session.db
              .select({ scopeRevision: tables.runs.scopeRevision })
              .from(tables.runs)
              .where(eq(tables.runs.id, input.runId))
              .get()?.scopeRevision ?? 1)
      const existing = host.session.db
        .select()
        .from(tables.endpoints)
        .where(
          and(
            eq(tables.endpoints.runId, input.runId),
            eq(tables.endpoints.origin, input.origin),
            eq(tables.endpoints.method, method),
            eq(tables.endpoints.pathTemplate, pathTemplate),
          ),
        )
        .get()
      if (existing) {
        const nextSinks = [...new Set([...existing.sinkKinds, ...(input.sinkKinds ?? [])])]
        const nextTested = [...new Set([...existing.testedClasses, ...(input.testedClasses ?? [])])]
        return host.session.db
          .update(tables.endpoints)
          .set({
            scopeRevision: Math.max(existing.scopeRevision, resolvedScopeRev),
            framework: input.framework ?? existing.framework,
            authRequirement: input.authRequirement ?? existing.authRequirement,
            ownershipGuard: input.ownershipGuard ?? existing.ownershipGuard,
            sinkKinds: nextSinks,
            testedClasses: nextTested,
            codeLocation: input.codeLocation ?? existing.codeLocation,
            updatedAt: now,
          })
          .where(eq(tables.endpoints.id, existing.id))
          .returning()
          .get()!
      }
      return host.session.db
        .insert(tables.endpoints)
        .values({
          id: randomUUID(),
          runId: input.runId,
          scopeRevision: resolvedScopeRev,
          origin: input.origin,
          method,
          pathTemplate,
          source: input.source,
          framework: input.framework ?? null,
          authRequirement: input.authRequirement ?? null,
          ownershipGuard: input.ownershipGuard ?? null,
          sinkKinds: [...new Set(input.sinkKinds ?? [])],
          testedClasses: [...new Set(input.testedClasses ?? [])],
          codeLocation: input.codeLocation ?? null,
          createdAt: now,
          updatedAt: now,
        })
        .returning()
        .get()
    },
    { behavior: 'immediate' },
  )
}

/** Record one exercised request against its normalized route template (404s never self-register unrecorded routes). */
export type NoteEndpointProbeInput = {
  runId: string
  scopeRevision?: number
  origin: string
  method: string
  pathAndQuery: string
  testedClass: string
  source?: EndpointSource
  /** Observed wire status of the exercised request. */
  status: number
}

export function noteEndpointProbeWith(
  host: FindingsFacadeHost,
  input: NoteEndpointProbeInput,
): EndpointRow | null {
  if (RESOURCE_STATIC_ASSET_RE.test(input.pathAndQuery)) return null
  try {
    host.assertTenantRun(input.runId)
    const method = input.method.trim().toUpperCase()
    // Endpoint rows are replayed as live request routes (matrix sweep base routes): case-sensitive segments
    // (mixed-case RPC procedure / resource names) must survive.
    const pathTemplate = normalizeEndpointTemplate(input.pathAndQuery.split('?')[0] || '/', {
      preserveCase: true,
    })
    const existing = host.session.db
      .select({ id: tables.endpoints.id })
      .from(tables.endpoints)
      .where(
        and(
          eq(tables.endpoints.runId, input.runId),
          eq(tables.endpoints.origin, input.origin),
          eq(tables.endpoints.method, method),
          eq(tables.endpoints.pathTemplate, pathTemplate),
        ),
      )
      .get()
    if (!existing && input.status === 404) return null
    return host.upsertEndpoint({
      runId: input.runId,
      origin: input.origin,
      method,
      pathTemplate,
      source: input.source ?? 'surface_probe',
      testedClasses: [input.testedClass],
      ...(typeof input.scopeRevision === 'number' ? { scopeRevision: input.scopeRevision } : {}),
    })
  } catch {
    return null
  }
}
