// realistic-bench Phase-0 recon cache: surface replay, snapshot capture/write and apply.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { redactJsonValue } from '../src/server/redact.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { nowMs } from './benchmark-realistic-data-dir.ts'
import {
  RECON_CACHE_FORMAT,
  endpointRef,
  reconCacheChecksum,
  reconCacheKey,
  reconCachePath,
} from './benchmark-realistic-recon-cache.ts'
import type {
  CachedApiDependency,
  CachedEndpoint,
  CachedEndpointParam,
  CachedPersonaSessionHandle,
  CachedResourceSample,
  ReconCacheFile,
  ReconCacheKeyInputs,
  ReconCacheMeta,
} from './benchmark-realistic-recon-cache.ts'

/**
 * A Phase-0 request path may be replayed on a warm hit only when it is a plain, query-free path
 * that cannot carry a probe payload, canary marker or redacted secret.
 */
export function surfaceReplayPath(pathAndQuery: string): string | null {
  const path = pathAndQuery.split('?')[0] ?? ''
  if (!path.startsWith('/') || path.startsWith('//')) return null
  if (path.length > 512) return null
  if (path.includes('.kovo-cal-')) return null // soft-404 calibration tokens
  if (path.includes('[[') || path.includes('{{')) return null // redacted secret placeholders
  if (!/^[A-Za-z0-9._~!$&'()*+,;=:@%/-]+$/.test(path)) return null
  return path
}

/** Unique GET paths the engine's Phase-0 actually requested before completion. */
export function collectPhase0SurfacePaths(
  storage: Store,
  runId: string,
  boundary: number,
): string[] {
  let rows: Array<{ p: string }> = []
  try {
    rows = storage.client
      .prepare(
        "select path_and_query as p from broker_exchanges where run_id = ? and method = 'GET' and created_at <= ? order by created_at asc",
      )
      .all(runId, boundary) as Array<{ p: string }>
  } catch {
    return []
  }
  const paths = new Set<string>()
  for (const row of rows) {
    const path = surfaceReplayPath(row.p)
    if (path) paths.add(path)
    if (paths.size >= 300) break
  }
  return [...paths]
}

export interface SurfaceReplayResult {
  attempted: number
  completed: number
  failed: number
}

/**
 * Warm-hit surface affirmation: replay the cached Phase-0 GET paths as plain, unauthenticated
 * requests. These are real in-scope requests (the same routes the crawler already fetched), so
 * the benchmark's "entry route was touched" funnel stage stays meaningful. No probe payloads,
 * findings or verification state are replayed.
 */
export async function replayReconSurface(input: {
  origin: string
  paths: readonly string[]
  concurrency?: number
  timeoutMs?: number
}): Promise<SurfaceReplayResult> {
  const paths = [...new Set(input.paths)]
    .map(path => surfaceReplayPath(path))
    .filter((path): path is string => Boolean(path))
    .slice(0, 300)
  let completed = 0
  let failed = 0
  let cursor = 0
  const worker = async (): Promise<void> => {
    while (true) {
      const index = cursor++
      if (index >= paths.length) return
      try {
        const res = await fetch(new URL(paths[index]!, input.origin), {
          method: 'GET',
          headers: { accept: '*/*' },
          signal: AbortSignal.timeout(input.timeoutMs ?? 4_000),
        })
        await res.arrayBuffer().catch(() => undefined)
        completed += 1
      } catch {
        failed += 1
      }
    }
  }
  const concurrency = Math.max(1, Math.min(input.concurrency ?? 4, paths.length || 1))
  await Promise.all(Array.from({ length: concurrency }, () => worker()))
  return { attempted: paths.length, completed, failed }
}

export interface ReconCaptureInput {
  storage: Store
  runId: string
  keyInputs: ReconCacheKeyInputs
  sourceOrigin: string
  phase0CompletedAt: number
  observedDurationMs: number | null
  personaSessions: readonly CachedPersonaSessionHandle[]
  secrets: readonly NamedSecret[]
  gitSha: string
}

export interface ReconCaptureResult {
  snapshot: ReconCacheFile
  counts: ReconCacheMeta['surface']
}

/**
 * Snapshot the persisted Phase-0 surface. Rows created after Phase-0 completion (investigation,
 * verification) are excluded via `createdAt <= phase0CompletedAt`, so a warm run starts from the
 * exact surface a cold run had at the same boundary.
 */
export function captureReconSnapshot(input: ReconCaptureInput): ReconCaptureResult {
  const boundary = input.phase0CompletedAt
  const included = (createdAt: number) => createdAt <= boundary + 1
  const endpointRows = input.storage
    .listEndpoints(input.runId, { limit: 2_000 })
    .filter(row => included(row.createdAt))
  // SQLite rowid gives the exact Phase-0 insertion order; ties in risk rank by it.
  const insertionOrder = new Map<string, number>()
  try {
    const rows = input.storage.client
      .prepare('select id from endpoints where run_id = ? order by rowid asc')
      .all(input.runId) as Array<{ id: string }>
    rows.forEach((row, index) => insertionOrder.set(row.id, index))
  } catch {
    /* ordering is optimisation only; fall back to 0 */
  }
  const endpoints: CachedEndpoint[] = endpointRows
    .slice()
    .sort(
      (a, b) =>
        (insertionOrder.get(a.id) ?? 0) - (insertionOrder.get(b.id) ?? 0) ||
        a.createdAt - b.createdAt ||
        endpointRef(a.method, a.pathTemplate).localeCompare(endpointRef(b.method, b.pathTemplate)),
    )
    .map((row, index) => {
      const ref = endpointRef(row.method, row.pathTemplate)
      const cached: CachedEndpoint = {
        ref,
        seq: insertionOrder.get(row.id) ?? index,
        origin: row.origin,
        method: row.method,
        pathTemplate: row.pathTemplate,
        source: row.source,
        framework: row.framework ?? null,
        authRequirement: row.authRequirement ?? null,
        ownershipGuard: row.ownershipGuard ?? null,
        sinkKinds: [...row.sinkKinds],
        testedClasses: [...row.testedClasses],
        coveragePct: row.coveragePct ?? null,
        riskScore: row.riskScore,
        codeLocation: row.codeLocation ?? null,
        createdAt: row.createdAt,
      }
      return cached
    })
  const endpointById = new Map(endpointRows.map(row => [row.id, row]))
  const endpointParams: CachedEndpointParam[] = []
  for (const param of input.storage.listEndpointParams(input.runId)) {
    if (!included(param.createdAt)) continue
    const endpoint = endpointById.get(param.endpointId)
    if (!endpoint) continue
    endpointParams.push({
      endpointRef: endpointRef(endpoint.method, endpoint.pathTemplate),
      name: param.name,
      location: param.location,
      inferredType: param.inferredType ?? null,
      isCsrf: Boolean(param.isCsrf),
      isObjectId: Boolean(param.isObjectId),
      source: param.source,
      createdAt: param.createdAt,
    })
  }
  const idToRef = new Map(
    endpointRows.map(row => [row.id, endpointRef(row.method, row.pathTemplate)]),
  )
  const apiDependencies: CachedApiDependency[] = []
  for (const dep of input.storage.listApiDependencies(input.runId)) {
    if (!included(dep.createdAt)) continue
    const producerRef = idToRef.get(dep.producerEndpointId)
    const consumerRef = idToRef.get(dep.consumerEndpointId)
    if (!producerRef || !consumerRef) continue
    apiDependencies.push({
      producerRef,
      consumerRef,
      resourceKey: dep.resourceKey,
      sampleResourceIdHash: dep.sampleResourceIdHash ?? null,
      personaHandle: dep.personaHandle ?? null,
      observedTransitions: [...dep.observedTransitions],
      testedBola: Boolean(dep.testedBola),
      createdAt: dep.createdAt,
    })
  }
  const resourceSamples: CachedResourceSample[] = []
  for (const sample of input.storage.listResourceSamples(input.runId)) {
    if (!included(sample.createdAt)) continue
    resourceSamples.push({
      ownerPersona: sample.ownerPersona,
      resourceKey: sample.resourceKey,
      resourceId: sample.resourceId,
      origin: sample.origin,
      endpoint: sample.endpoint,
      method: sample.method,
      mediaType: sample.mediaType ?? null,
      authenticated: Boolean(sample.authenticated),
      createdAt: sample.createdAt,
    })
  }

  const surfacePaths = collectPhase0SurfacePaths(input.storage, input.runId, boundary)
  const base = {
    format: RECON_CACHE_FORMAT,
    key: reconCacheKey(input.keyInputs),
    keyInputs: input.keyInputs,
    capturedAt: nowMs(),
    gitSha: input.gitSha,
    sourceOrigin: input.sourceOrigin,
    phase0: { completedAt: boundary, observedDurationMs: input.observedDurationMs },
    surface: { endpoints, endpointParams, apiDependencies, resourceSamples, surfacePaths },
    auth: input.personaSessions.map(session => ({ ...session })),
    security: {
      secretsIncluded: false as const,
      sessionValuesIncluded: false as const,
      note:
        'Phase-0 surface + redacted resource samples + persona session handles only; ' +
        'no cookies, bearer tokens, passwords, exchanges, findings or verification state.',
    },
  }
  const redacted = redactJsonValue(base, input.secrets)
  const snapshot: ReconCacheFile = { ...redacted, checksum: reconCacheChecksum(redacted) }
  const serialized = JSON.stringify(snapshot)
  for (const secret of input.secrets) {
    if (secret.value && secret.value.length >= 4 && serialized.includes(secret.value)) {
      throw new Error('recon cache would contain a registered secret; refusing to write it')
    }
  }
  return {
    snapshot,
    counts: {
      endpoints: endpoints.length,
      endpointParams: endpointParams.length,
      apiDependencies: apiDependencies.length,
      resourceSamples: resourceSamples.length,
      personaSessionHandles: snapshot.auth.length,
    },
  }
}

/** Owner-only atomic write; the directory holds only redacted discovery artefacts. */
export function writeReconCache(
  directory: string,
  keyInputs: ReconCacheKeyInputs,
  snapshot: ReconCacheFile,
): string {
  const dir = resolve(directory)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const path = reconCachePath(dir, keyInputs)
  const tmp = `${path}.tmp-${randomUUID()}`
  writeFileSync(tmp, `${JSON.stringify(snapshot, null, 2)}\n`, { mode: 0o600 })
  chmodSync(tmp, 0o600)
  renameSync(tmp, path)
  return path
}

export interface ApplyReconInput {
  storage: Store
  runId: string
  origin: string
  snapshot: ReconCacheFile
  completedAt?: number
}

export interface ApplyReconResult {
  endpoints: number
  endpointParams: number
  apiDependencies: number
  resourceSamples: number
  phase0CompletedAt: number
}

/**
 * Rehydrate the snapshot into a fresh run's Store and close the engine's Phase-0 gate. Only
 * discovery rows are seeded; probing/verification state stays empty, so the run still has to
 * earn every finding with real requests.
 */
export function applyReconSnapshot(input: ApplyReconInput): ApplyReconResult {
  const mapOrigin = (origin: string): string =>
    origin === input.snapshot.sourceOrigin ? input.origin : origin
  const ids = new Map<string, string>()
  const orderedEndpoints = input.snapshot.surface.endpoints
    .slice()
    .sort((a, b) => a.seq - b.seq || a.createdAt - b.createdAt || a.ref.localeCompare(b.ref))
  for (const endpoint of orderedEndpoints) {
    const row = input.storage.upsertEndpoint({
      runId: input.runId,
      origin: mapOrigin(endpoint.origin),
      method: endpoint.method,
      pathTemplate: endpoint.pathTemplate,
      source: endpoint.source,
      framework: endpoint.framework,
      authRequirement: endpoint.authRequirement,
      ownershipGuard: endpoint.ownershipGuard,
      sinkKinds: endpoint.sinkKinds,
      testedClasses: endpoint.testedClasses,
      coveragePct: endpoint.coveragePct,
      riskScore: endpoint.riskScore,
      codeLocation: endpoint.codeLocation,
    })
    ids.set(endpoint.ref, row.id)
  }
  let endpointParams = 0
  for (const param of input.snapshot.surface.endpointParams) {
    const endpointId = ids.get(param.endpointRef)
    if (!endpointId) continue
    input.storage.upsertEndpointParam({
      runId: input.runId,
      endpointId,
      name: param.name,
      location: param.location,
      inferredType: param.inferredType,
      isCsrf: param.isCsrf,
      isObjectId: param.isObjectId,
      source: param.source,
    })
    endpointParams += 1
  }
  let apiDependencies = 0
  for (const dep of input.snapshot.surface.apiDependencies) {
    const producerEndpointId = ids.get(dep.producerRef)
    const consumerEndpointId = ids.get(dep.consumerRef)
    if (!producerEndpointId || !consumerEndpointId) continue
    input.storage.recordApiDependency({
      runId: input.runId,
      producerEndpointId,
      consumerEndpointId,
      resourceKey: dep.resourceKey,
      sampleResourceIdHash: dep.sampleResourceIdHash,
      personaHandle: dep.personaHandle,
      observedTransitions: dep.observedTransitions,
      testedBola: dep.testedBola,
    })
    apiDependencies += 1
  }
  let resourceSamples = 0
  for (const sample of input.snapshot.surface.resourceSamples) {
    const saved = input.storage.recordResourceSample({
      runId: input.runId,
      ownerPersona: sample.ownerPersona,
      resourceKey: sample.resourceKey,
      resourceId: sample.resourceId,
      origin: mapOrigin(sample.origin),
      endpoint: sample.endpoint,
      method: sample.method,
      mediaType: sample.mediaType,
      authenticated: sample.authenticated,
    })
    if (saved) resourceSamples += 1
  }
  const phase0CompletedAt = input.completedAt ?? nowMs()
  input.storage.updateRunPhase0Completed(input.runId, phase0CompletedAt)
  return {
    endpoints: ids.size,
    endpointParams,
    apiDependencies,
    resourceSamples,
    phase0CompletedAt,
  }
}
