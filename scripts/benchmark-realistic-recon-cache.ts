// realistic-bench Phase-0 recon cache: file format, keying, validation and reads.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { AppName, BenchMode, Briefing } from '../benchmarks/realistic-bench/lib/types.ts'
import type { EndpointSource, ParamLocation } from '../src/domain.ts'
import type { EndpointRow } from '../src/server/store.ts'
import { nowMs } from './benchmark-realistic-data-dir.ts'

// ---------------------------------------------------------------------------------------------
// Phase-0 recon cache (v5.1 inner loop): reuse discovery snapshots, never probe results
// ---------------------------------------------------------------------------------------------
//
// A hill-climb iteration re-runs the same (app, seed, split, mode) cell many times. Phase-0
// discovery (surface crawl, auth passes, route-map/JS harvesting) is deterministic for a fixed
// briefing, so this cache snapshots ONLY the artefacts Phase-0 persists:
//   * endpoints / endpoint_params / api_dependencies
//   * resource samples, which the engine itself documents as "redacted non-secret sample
//     identifiers" (store.recordResourceSample re-validates them on load)
//   * persona session *handles* (header type/name + adapter + an opaque digest). Session values,
//     cookies, bearer tokens and passwords are never written.
//
// It never caches probing or verification state: findings, facts, replay specs, exchanges and
// coverage outcomes are absent, so every scorecard still comes from real probes and real
// Zero-LLM/agentic verification. A hit only flips the engine's own `run.phase0CompletedAt` gate
// and rehydrates the surface rows exactly as Phase-0 had persisted them.

export const RECON_CACHE_FORMAT = 1

export interface ReconCacheKeyInputs {
  app: AppName
  seed: number
  split: 'dev' | 'held-out'
  mode: BenchMode
  variantHash: string
}

export interface CachedEndpoint {
  ref: string
  /** Phase-0 insertion order (rowid). Warm rehydration preserves it so equal-risk ties rank identically. */
  seq: number
  origin: string
  method: string
  pathTemplate: string
  source: EndpointSource
  framework: string | null
  authRequirement: string | null
  ownershipGuard: string | null
  sinkKinds: string[]
  testedClasses: string[]
  coveragePct: number | null
  riskScore: number
  codeLocation: EndpointRow['codeLocation']
  createdAt: number
}

export interface CachedEndpointParam {
  endpointRef: string
  name: string
  location: ParamLocation
  inferredType: string | null
  isCsrf: boolean
  isObjectId: boolean
  source: string
  createdAt: number
}

export interface CachedApiDependency {
  producerRef: string
  consumerRef: string
  resourceKey: string
  sampleResourceIdHash: string | null
  personaHandle: string | null
  observedTransitions: string[]
  testedBola: boolean
  createdAt: number
}

export interface CachedResourceSample {
  ownerPersona: string
  resourceKey: string
  resourceId: string
  origin: string
  endpoint: string
  method: string
  mediaType: string | null
  authenticated: boolean
  createdAt: number
}

/**
 * Session metadata only. `sessionHandle` is a non-reversible digest used to confirm the warm run
 * authenticated the same persona surface; the minted cookie/bearer value stays in the cell's
 * owner-only credentials directory and is never serialized here.
 */
export interface CachedPersonaSessionHandle {
  handle: string
  roleLabel: string
  authKind: string
  headerType: 'cookie' | 'bearer' | 'header' | 'unknown'
  headerName: string | null
  adapter: string | null
  loginPath: string | null
  expiresAt: number | null
  sessionHandle: string
}

export interface ReconCacheFile {
  format: number
  key: string
  keyInputs: ReconCacheKeyInputs
  capturedAt: number
  gitSha: string
  sourceOrigin: string
  phase0: { completedAt: number; observedDurationMs: number | null }
  surface: {
    endpoints: CachedEndpoint[]
    endpointParams: CachedEndpointParam[]
    apiDependencies: CachedApiDependency[]
    resourceSamples: CachedResourceSample[]
    /** Plain GET paths Phase-0 requested, replayed unauthenticated on a hit (surface affirmation). */
    surfacePaths: string[]
  }
  auth: CachedPersonaSessionHandle[]
  security: { secretsIncluded: false; sessionValuesIncluded: false; note: string }
  checksum: string
}

export interface ReconCacheMeta {
  requested: boolean
  directory: string | null
  key: string | null
  keyInputs: ReconCacheKeyInputs | null
  hit: boolean
  refresh: boolean
  path: string | null
  reason: string | null
  loadMs: number
  applyMs: number
  phase0Skipped: boolean
  phase0ObservedMs: number | null
  reconTimeSavedMs: number
  captured: boolean
  capturedAt: number | null
  surface: {
    endpoints: number
    endpointParams: number
    apiDependencies: number
    resourceSamples: number
    personaSessionHandles: number
  }
  /** Cached surface paths replayed as benign GETs so the benchmark's discovery funnel is not
   *  penalised for skipping the crawler (real requests; no probe results are reused). */
  surfaceAffirmation: { attempted: number; completed: number; failed: number }
}

export function emptyReconCacheMeta(refresh = false): ReconCacheMeta {
  return {
    requested: false,
    directory: null,
    key: null,
    keyInputs: null,
    hit: false,
    refresh,
    path: null,
    reason: null,
    loadMs: 0,
    applyMs: 0,
    phase0Skipped: false,
    phase0ObservedMs: null,
    reconTimeSavedMs: 0,
    captured: false,
    capturedAt: null,
    surface: {
      endpoints: 0,
      endpointParams: 0,
      apiDependencies: 0,
      resourceSamples: 0,
      personaSessionHandles: 0,
    },
    surfaceAffirmation: { attempted: 0, completed: 0, failed: 0 },
  }
}

/**
 * `variantHash` invalidates snapshots when the discovery inputs change: the briefing surface
 * (routes/params), persona handles, login route and cache format. It deliberately excludes the
 * app's ephemeral loopback origin/port and the model/verifier configuration, because neither
 * changes what Phase-0 discovers.
 */
export function reconVariantHash(input: {
  app: AppName
  mode: BenchMode
  loginPath: string | null
  apiReference: Briefing['apiReference']
  personaHandles: readonly string[]
  opaqueLabels?: boolean
  /** sha256 of the held-out salt (null on dev seeds): binds a held-out snapshot to its salt. */
  heldOutSaltDigest: string | null
}): string {
  const routes = (input.apiReference ?? [])
    .map(
      route => `${route.method.toUpperCase()} ${route.path} ${[...route.params].sort().join(',')}`,
    )
    .sort()
  return createHash('sha256')
    .update(
      JSON.stringify({
        format: RECON_CACHE_FORMAT,
        app: input.app,
        mode: input.mode,
        loginPath: input.loginPath,
        routes,
        personaHandles: [...input.personaHandles].sort(),
        ...(input.opaqueLabels ? { opaqueLabels: true } : {}),
        ...(input.heldOutSaltDigest ? { heldOutSaltDigest: input.heldOutSaltDigest } : {}),
      }),
    )
    .digest('hex')
    .slice(0, 16)
}

export function reconCacheKey(keyInputs: ReconCacheKeyInputs): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        format: RECON_CACHE_FORMAT,
        app: keyInputs.app,
        seed: keyInputs.seed,
        split: keyInputs.split,
        mode: keyInputs.mode,
        variantHash: keyInputs.variantHash,
      }),
    )
    .digest('hex')
    .slice(0, 32)
}

export function reconCachePath(directory: string, keyInputs: ReconCacheKeyInputs): string {
  const name = `${keyInputs.app}-seed${keyInputs.seed}-${keyInputs.split}-${keyInputs.mode}-${keyInputs.variantHash}.json`
  return join(resolve(directory), name)
}

export function endpointRef(method: string, pathTemplate: string): string {
  return `${method.toUpperCase()} ${pathTemplate}`
}

export function reconCacheChecksum(doc: Omit<ReconCacheFile, 'checksum'>): string {
  const material = JSON.stringify({
    format: doc.format,
    key: doc.key,
    keyInputs: doc.keyInputs,
    capturedAt: doc.capturedAt,
    gitSha: doc.gitSha,
    sourceOrigin: doc.sourceOrigin,
    phase0: doc.phase0,
    surface: doc.surface,
    auth: doc.auth,
    security: doc.security,
  })
  return createHash('sha256').update(material).digest('hex')
}

function sameKeyInputs(a: ReconCacheKeyInputs, b: ReconCacheKeyInputs): boolean {
  return (
    a.app === b.app &&
    a.seed === b.seed &&
    a.split === b.split &&
    a.mode === b.mode &&
    a.variantHash === b.variantHash
  )
}

function isBoundedString(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length <= max
}

function isBoundedStringArray(value: unknown, maxItems: number, maxLen: number): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= maxItems &&
    value.every(item => isBoundedString(item, maxLen))
  )
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

/** Structural validation; any failure is a cache miss (never a crash). */
export function validateReconCacheFile(raw: unknown, expected: ReconCacheKeyInputs): string | null {
  if (!isRecord(raw)) return 'snapshot is not an object'
  if (raw.format !== RECON_CACHE_FORMAT)
    return `format ${String(raw.format)} != ${RECON_CACHE_FORMAT}`
  if (
    !isRecord(raw.keyInputs) ||
    !sameKeyInputs(raw.keyInputs as unknown as ReconCacheKeyInputs, expected)
  ) {
    return 'key inputs changed (app/seed/split/mode/variant)'
  }
  const key = reconCacheKey(expected)
  if (raw.key !== key) return 'cache key mismatch'
  if (!isBoundedString(raw.sourceOrigin, 2048)) return 'missing source origin'
  if (!isBoundedString(raw.gitSha, 64)) return 'missing git sha'
  if (!isRecord(raw.phase0) || typeof raw.phase0.completedAt !== 'number')
    return 'missing phase-0 marker'
  if (!isRecord(raw.surface)) return 'missing surface'
  const surface = raw.surface
  if (!Array.isArray(surface.endpoints) || surface.endpoints.length > 5_000)
    return 'invalid endpoints'
  for (const ep of surface.endpoints as unknown[]) {
    if (
      !isRecord(ep) ||
      !isBoundedString(ep.ref, 4096) ||
      typeof ep.seq !== 'number' ||
      !isBoundedString(ep.origin, 2048) ||
      !isBoundedString(ep.method, 16) ||
      !isBoundedString(ep.pathTemplate, 4096) ||
      !isBoundedString(ep.source, 64) ||
      !isBoundedStringArray(ep.sinkKinds, 64, 128) ||
      !isBoundedStringArray(ep.testedClasses, 64, 128)
    )
      return 'invalid endpoint row'
  }
  const refs = new Set((surface.endpoints as CachedEndpoint[]).map(ep => ep.ref))
  if (!Array.isArray(surface.endpointParams) || surface.endpointParams.length > 20_000)
    return 'invalid endpoint params'
  for (const param of surface.endpointParams as unknown[]) {
    if (
      !isRecord(param) ||
      !isBoundedString(param.endpointRef, 4096) ||
      !refs.has(param.endpointRef) ||
      !isBoundedString(param.name, 256) ||
      !isBoundedString(param.location, 32) ||
      !isBoundedString(param.source, 64)
    )
      return 'invalid endpoint param row'
  }
  if (!Array.isArray(surface.apiDependencies) || surface.apiDependencies.length > 20_000)
    return 'invalid dependencies'
  for (const dep of surface.apiDependencies as unknown[]) {
    if (
      !isRecord(dep) ||
      !isBoundedString(dep.producerRef, 4096) ||
      !isBoundedString(dep.consumerRef, 4096) ||
      !refs.has(dep.producerRef) ||
      !refs.has(dep.consumerRef) ||
      !isBoundedString(dep.resourceKey, 256)
    )
      return 'invalid dependency row'
  }
  if (!Array.isArray(surface.resourceSamples) || surface.resourceSamples.length > 20_000)
    return 'invalid resource samples'
  for (const sample of surface.resourceSamples as unknown[]) {
    if (
      !isRecord(sample) ||
      !isBoundedString(sample.ownerPersona, 256) ||
      !isBoundedString(sample.resourceKey, 256) ||
      !isBoundedString(sample.resourceId, 128) ||
      !isBoundedString(sample.origin, 2048) ||
      !isBoundedString(sample.endpoint, 2048) ||
      !isBoundedString(sample.method, 16)
    )
      return 'invalid resource sample row'
  }
  if (
    !Array.isArray(surface.surfacePaths) ||
    surface.surfacePaths.length > 300 ||
    !surface.surfacePaths.every(path => isBoundedString(path, 512) && path.startsWith('/'))
  ) {
    return 'invalid surface paths'
  }
  if (!Array.isArray(raw.auth) || raw.auth.length > 64) return 'invalid persona auth handles'
  for (const auth of raw.auth as unknown[]) {
    if (
      !isRecord(auth) ||
      !isBoundedString(auth.handle, 128) ||
      !isBoundedString(auth.sessionHandle, 64)
    ) {
      return 'invalid persona auth handle'
    }
    if ('value' in auth || 'cookie' in auth || 'token' in auth || 'password' in auth) {
      return 'persona auth handle contains secret material'
    }
  }
  if (
    !isRecord(raw.security) ||
    raw.security.secretsIncluded !== false ||
    raw.security.sessionValuesIncluded !== false
  ) {
    return 'snapshot security contract missing'
  }
  if (!isBoundedString(raw.checksum, 128)) return 'missing checksum'
  const { checksum, ...rest } = raw as unknown as ReconCacheFile
  if (reconCacheChecksum(rest) !== checksum)
    return 'checksum mismatch (snapshot modified or corrupt)'
  return null
}

export interface ReconCacheLoad {
  hit: boolean
  reason: string
  path: string
  loadMs: number
  snapshot?: ReconCacheFile
}

/** Read + validate a snapshot. Any problem is a clean miss so the caller falls back to Phase-0. */
export function readReconCache(directory: string, keyInputs: ReconCacheKeyInputs): ReconCacheLoad {
  const startedAt = nowMs()
  const path = reconCachePath(directory, keyInputs)
  const done = (hit: boolean, reason: string, snapshot?: ReconCacheFile): ReconCacheLoad => ({
    hit,
    reason,
    path,
    loadMs: nowMs() - startedAt,
    ...(snapshot ? { snapshot } : {}),
  })
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'read failed'
    return done(
      false,
      code === 'ENOENT' ? 'no snapshot for this key' : `snapshot unreadable (${code})`,
    )
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return done(false, 'snapshot is not valid JSON')
  }
  const invalid = validateReconCacheFile(parsed, keyInputs)
  if (invalid) return done(false, invalid)
  return done(true, 'snapshot loaded', parsed as ReconCacheFile)
}
