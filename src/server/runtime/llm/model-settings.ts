import { createHash, randomUUID } from 'node:crypto'
import type { z } from 'zod'
import {
  knownProviderAt,
  modelOnProviderInput,
  modelRotatingProviderInput,
  providerSettings,
  providerSettingsInput,
  regionsAt,
} from '../../../domain.ts'
import type { ModelSaveInput, ProviderSettings, PublicModelProfile, RoleAffinity } from '../../../domain.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { isErr, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { preserveExistingContextWindow, resolveProfilePricing } from '../../provider-runtime-policy.ts'
import type { ProviderFailureError } from './provider-core-errors.ts'
import { type ConnectionFailure, connectionErrorOf } from './provider-core-pool.ts'
import { classifyProviderFailure, testProvider } from './provider.ts'
import { discoverContextWindow } from './discover-context-window.ts'
import { decideProfileCooldown } from './failure-policy.ts'
import type { ProviderFailureCallbackMeta } from './provider-core-options.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import {
  isProviderFailureCode,
  type ProviderFailureCode,
} from './retry-backoff.ts'
import {
  commitModelWithProvider,
  openProviderKeyReader,
  planModelProvider,
  recordProviderKeyCheck,
  recordProviderKeyFailure,
  recordProviderKeyFailureOn,
  recordProviderKeySuccess,
  removeModelProvider,
  type ModelProviderRef,
  type ProviderKeyReader,
  type ProviderPlan,
  type ProviderResolution,
} from './model-providers.ts'
import {
  providerAccountIdText,
  readProviderAccountId,
  type ProviderAccountId,
} from '../../core/ids/provider-account-id.ts'
import { assertSafeCredentialId } from '../../core/fs/credential-file.ts'
import { normalizeModelProfilePricingInput } from './model-settings-pricing.ts'
import { parseProviderRouting, serializeProviderRouting } from './provider-routing.ts'
import type { Store } from '../../store.ts'
import type { ModelProfileRow } from '../../storage/repos/model-profiles.ts'
import type { ModelProviderRow } from '../../storage/repos/model-providers.ts'
import { defaultStore } from '../../core/ports/storage-boundary-ports.ts'

export {
  computeCredentialEndpointPin,
  CREDENTIALS_DIR_ENV,
  normalizeModelEndpoint,
  resolveCredentialsDir,
  type ResolvedCredentialsDir,
} from './model-settings-credentials.ts'

export interface ResolvedModelProfile extends ProviderSettings {
  id: string
  healthState: 'closed' | 'open' | 'half_open'
  cooldownUntil: number | null
  lastError: string | null
}

let lastTest: { digest: string; expires: number } | undefined
let latestTestAttempt = 0
const transientFailures = new Map<string, number>()

const hash = (settings: Pick<ProviderSettings, 'endpoint' | 'model' | 'protocol' | 'key' | 'providerRouting' | 'retention' | 'region'>) =>
  createHash('sha256').update(JSON.stringify({
    endpoint: settings.endpoint,
    model: settings.model,
    protocol: settings.protocol,
    key: settings.key,
    providerRouting: serializeProviderRouting(settings.providerRouting),
    retention: settings.retention,
    region: settings.region,
  })).digest('hex')

function toPublicProfile(row: ModelProfileRow, provider: ModelProviderRow, now: number): PublicModelProfile {
  const healthState: PublicModelProfile['healthState'] =
    row.healthState === 'open' && row.cooldownUntil !== null && row.cooldownUntil <= now
      ? 'half_open'
      : row.healthState
  const routing = parseProviderRouting(row.providerRouting)
  return {
    id: row.id,
    providerId: providerAccountIdText(provider.id),
    name: row.name,
    endpoint: provider.endpoint,
    model: row.model,
    protocol: provider.protocol,
    priority: row.priority,
    enabled: row.enabled,
    contextWindow: row.contextWindow,
    maxTokens: row.maxTokens,
    thinkingLevel: row.thinkingLevel,
    roleAffinity: row.roleAffinity ?? 'any',
    inputCostPerMtok: row.inputCostPerMtok,
    cachedInputCostPerMtok: row.cachedInputCostPerMtok,
    outputCostPerMtok: row.outputCostPerMtok,
    providerRouting: routing.kind === 'valid' ? routing.routing : null,
    retention: row.retention,
    region: row.region,
    healthState,
    cooldownUntil: healthState === 'half_open' && row.healthState === 'open' ? null : row.cooldownUntil,
    lastError: routing.kind === 'valid' ? row.lastError : `This model is skipped: ${routing.message}.`,
    updatedAt: row.updatedAt,
  }
}

function providersById(storage: Store): Map<ProviderAccountId, ModelProviderRow> {
  return new Map(storage.modelProviderRows.list().map(provider => [provider.id, provider]))
}

export function listModelProfiles(
  storage: Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): PublicModelProfile[] {
  const nowMs = now()
  const providers = providersById(storage)
  return storage.modelProfileRows.list().flatMap(row => {
    // The `provider_id` foreign key keeps every row's provider present.
    const provider = providers.get(row.providerId)
    return provider ? [toPublicProfile(row, provider, nowMs)] : []
  })
}

export interface ModelProfileLoadResult {
  profiles: ResolvedModelProfile[]
  enabledRows: number
  errors: string[]
}

type ProviderKeyLoad = { readonly kind: 'key'; readonly key: string } | { readonly kind: 'error'; readonly message: string }

export function inspectModelProfileLoad(
  storage: Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): ModelProfileLoadResult {
  const nowMs = now()
  const rows = storage.modelProfileRows.list({ enabledOnly: true })
  let reader: ProviderKeyReader
  try {
    reader = openProviderKeyReader(storage)
  } catch (err) {
    // Fail closed if the credentials dir / KOVO_CREDENTIALS_DIR is a symlink, mispermissioned or missing, or the
    // workspace pin ledger is a symlink, mispermissioned, or HMAC-tampered.
    return { profiles: [], enabledRows: rows.length, errors: [err instanceof Error ? err.message : String(err)] }
  }
  const providers = providersById(storage)
  const keys = new Map<ProviderAccountId, ProviderKeyLoad>()
  const keyFor = (provider: ModelProviderRow): ProviderKeyLoad => {
    const cached = keys.get(provider.id)
    if (cached) return cached
    let loaded: ProviderKeyLoad
    try {
      loaded = { kind: 'key', key: reader.read(provider) }
    } catch (err) {
      // Unreadable, mispermissioned or re-pinned key: every model on this provider is skipped with the reason.
      loaded = { kind: 'error', message: err instanceof Error ? err.message : String(err) }
    }
    keys.set(provider.id, loaded)
    return loaded
  }
  const resolved: ResolvedModelProfile[] = []
  const errors: string[] = []
  for (const row of rows) {
    const provider = providers.get(row.providerId)
    if (!provider) {
      errors.push(`profile '${row.name}': its model provider is missing`)
      continue
    }
    const key = keyFor(provider)
    if (key.kind === 'error') {
      errors.push(`profile '${row.name}': ${key.message}`)
      continue
    }
    const routing = parseProviderRouting(row.providerRouting)
    if (routing.kind === 'invalid') {
      errors.push(`profile '${row.name}': ${routing.message}`)
      continue
    }
    let healthState = row.healthState
    let cooldownUntil = row.cooldownUntil
    if (healthState === 'open' && cooldownUntil !== null && cooldownUntil <= nowMs) {
      healthState = 'half_open'
      cooldownUntil = null
      storage.modelProfileRows.setHealth(row.id, { healthState: 'half_open', cooldownUntil: null })
    }
    const resolvedPricing = resolveProfilePricing({
      model: row.model,
      inputCostPerMtok: row.inputCostPerMtok,
      cachedInputCostPerMtok: row.cachedInputCostPerMtok,
      outputCostPerMtok: row.outputCostPerMtok,
    })
    resolved.push({
      id: row.id,
      name: row.name,
      endpoint: provider.endpoint,
      model: row.model,
      protocol: provider.protocol,
      key: key.key,
      priority: row.priority,
      enabled: row.enabled,
      contextWindow: row.contextWindow,
      maxTokens: row.maxTokens,
      thinkingLevel: row.thinkingLevel,
      roleAffinity: row.roleAffinity ?? 'any',
      inputCostPerMtok: resolvedPricing.inputCostPerMtok,
      cachedInputCostPerMtok: resolvedPricing.cachedInputCostPerMtok,
      outputCostPerMtok: resolvedPricing.outputCostPerMtok,
      providerRouting: routing.routing,
      retention: row.retention,
      region: row.region,
      healthState,
      cooldownUntil,
      lastError: row.lastError,
    })
  }
  return { profiles: resolved, enabledRows: rows.length, errors }
}

export function privateModelProfiles(
  storage: Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): ResolvedModelProfile[] {
  return inspectModelProfileLoad(storage, now).profiles
}

export function modelReady(storage: Store = defaultStore()): boolean {
  return privateModelProfiles(storage).length > 0
}

export function isProfileHealthy(p: ResolvedModelProfile, now = liveHostRuntime.wallNow()): boolean {
  return !(p.healthState === 'open' && p.cooldownUntil !== null && p.cooldownUntil > now)
}

export function resolveProfilePoolForRole(
  role: RoleAffinity,
  source: readonly ResolvedModelProfile[] | Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): ResolvedModelProfile[] {
  const all = 'db' in source
    ? privateModelProfiles(source, now)
    : source.filter(p => p.enabled)
  if (!all.length) return []

  const sortedAll = [...all].sort((a, b) => b.priority - a.priority)
  if (role === 'any') return sortedAll

  const exact = sortedAll.filter(p => p.roleAffinity === role)
  const generic = sortedAll.filter(p => (p.roleAffinity ?? 'any') === 'any')
  const primaryPool = [...exact, ...generic]

  if (!primaryPool.length) {
    return sortedAll
  }

  const nowMs = now()
  const isHealthy = (p: ResolvedModelProfile) => isProfileHealthy(p, nowMs)

  if (!primaryPool.some(isHealthy)) {
    const restHealthy = sortedAll.filter(
      p => p.roleAffinity !== role && (p.roleAffinity ?? 'any') !== 'any' && isHealthy(p),
    )
    if (restHealthy.length) return [...restHealthy, ...primaryPool]
  }

  return primaryPool
}

/**
 * The one profile-pool selector shared by the arena scan runtime (`resolveEnabledProfilesFromDataDir`), the in-process
 * execution seam, and `scripts/preflight-provider-canary.mjs`: enabled and not breaker-`open`, highest priority first,
 * and (when `profileFilter` is non-empty) only profiles whose name, model, or endpoint contains it. Fails closed: an
 * explicit filter that matches nothing yields `[]`, never a silent fallback to an unrequested provider.
 */
export function selectProfilePool(
  profiles: readonly ResolvedModelProfile[],
  profileFilter: string | null = null,
): ResolvedModelProfile[] {
  const needle = (profileFilter ?? '').trim().toLowerCase()
  const matches = (p: ResolvedModelProfile): boolean =>
    !needle ||
    p.name.toLowerCase().includes(needle) ||
    p.model.toLowerCase().includes(needle) ||
    p.endpoint.toLowerCase().includes(needle)
  return profiles
    .filter(p => p.enabled && p.healthState !== 'open' && matches(p))
    .sort((a, b) => b.priority - a.priority)
}

export function recordProfileSuccess(profileId: string, storage: Store = defaultStore()): void {
  transientFailures.delete(profileId)
  storage.modelProfileRows.setHealth(profileId, { healthState: 'closed', cooldownUntil: null, lastError: null })
  recordProviderKeySuccess(storage, profileId)
}

export function recordProfileFailure(
  profileId: string,
  err: string | Error,
  hard: boolean,
  storage: Store = defaultStore(),
  meta?: ProviderFailureCallbackMeta,
  now: () => number = liveHostRuntime.wallNow,
): void {
  const rawMessage = err instanceof Error ? err.message : String(err)
  const safeError = redact(rawMessage)
  const nowMs = now()
  const errKind = typeof err === 'object' && err !== null && 'kind' in err
    ? (err as { kind?: unknown; retryAfterMs?: unknown })
    : null
  const classifiedAtOrigin = !meta?.kind && !(errKind && isProviderFailureCode(errKind.kind))
    ? classifyProviderFailure(err, { profileId })
    : null
  const resolvedKind: ProviderFailureCode | null = isProviderFailureCode(meta?.kind)
    ? meta.kind
    : errKind && isProviderFailureCode(errKind.kind)
      ? errKind.kind
      : classifiedAtOrigin?.kind ?? null
  const resolvedRetryAfterMs: number | null =
    typeof meta?.retryAfterMs === 'number' && Number.isFinite(meta.retryAfterMs)
      ? meta.retryAfterMs
      : typeof errKind?.retryAfterMs === 'number' && Number.isFinite(errKind.retryAfterMs)
        ? errKind.retryAfterMs
        : null
  const resolvedCooldownUntilMs: number | null =
    typeof meta?.cooldownUntilMs === 'number' && Number.isFinite(meta.cooldownUntilMs) ? meta.cooldownUntilMs : null
  // W1-C: the persisted circuit decision is the single `FAILURE_POLICY` cooldown table; only the streak state lives here.
  const streak = hard ? 0 : (transientFailures.get(profileId) ?? 0) + 1
  if (hard) transientFailures.delete(profileId)
  else transientFailures.set(profileId, streak)
  const { healthState, cooldownUntil } = decideProfileCooldown({
    now: nowMs,
    hard,
    kind: resolvedKind,
    burstExhausted: meta?.burstExhausted === true,
    streak,
    retryAfterMs: resolvedRetryAfterMs,
    cooldownUntilMs: resolvedCooldownUntilMs,
  })
  storage.modelProfileRows.setHealth(profileId, { healthState, cooldownUntil, lastError: safeError })
  // HTTP 401/402 are key failures: shown once on the provider, which every model on it shares.
  recordProviderKeyFailure(storage, profileId, resolvedKind, rawMessage)
}

function resolveUniqueProfileName(
  storage: Store,
  requestedName: string,
  excludeId?: string,
): string {
  const base = requestedName.trim()
  const existingNames = new Set(
    storage.modelProfileRows.listNames()
      .filter(row => row.id !== excludeId)
      .map(row => row.name.trim().toLowerCase()),
  )
  if (!existingNames.has(base.toLowerCase())) return base
  for (let n = 2; n < 10_000; n += 1) {
    const suffix = ` (${n})`
    const candidate = `${base.slice(0, 160 - suffix.length)}${suffix}`
    if (!existingNames.has(candidate.toLowerCase())) return candidate
  }
  const fallbackSuffix = ` (${randomUUID().slice(0, 6)})`
  return `${base.slice(0, 160 - fallbackSuffix.length)}${fallbackSuffix}`
}

interface PreparedModelSave {
  readonly plan: ProviderPlan
  /** The normalized wire input (auto-limit fields still absent when the caller omitted them). */
  readonly normalizedInput: z.input<typeof providerSettings>
  /** Parsed settings with the provider's endpoint + protocol and the key the model will use. */
  readonly settings: ProviderSettings
}

function modelProviderRefOf(input: ModelSaveInput): ModelProviderRef {
  if ('providerId' in input) {
    if ('key' in input) {
      const parsed = modelRotatingProviderInput.parse(input)
      return { kind: 'rotate', providerId: readProviderAccountId(parsed.providerId), key: parsed.key }
    }
    const { providerId } = modelOnProviderInput.parse(input)
    return { kind: 'provider', providerId: readProviderAccountId(providerId) }
  }
  const parsed = providerSettingsInput.parse(input)
  return { kind: 'endpoint', endpoint: parsed.endpoint, protocol: parsed.protocol, key: parsed.key }
}

type ModelOnlyFields = Omit<z.input<typeof providerSettings>, 'endpoint' | 'protocol' | 'key'>

function modelFieldsOf(input: ModelSaveInput): ModelOnlyFields {
  if ('providerId' in input) {
    const { providerId: _providerId, ...rest } = input
    if (!('key' in rest)) return rest
    const { key: _key, ...fields } = rest
    return fields
  }
  const { endpoint: _endpoint, protocol: _protocol, key: _key, ...fields } = input
  return fields
}

/** The routing a save asks for: an omitted field (the settings form never sends it) keeps the stored one. */
function savedRouting(input: ModelSaveInput, existing: ModelProfileRow | undefined): ProviderSettings['providerRouting'] {
  if (input.providerRouting !== undefined || !existing) return input.providerRouting
  const stored = parseProviderRouting(existing.providerRouting)
  if (stored.kind === 'invalid') throw new Error(`Model profile '${existing.name}': ${stored.message}.`)
  return stored.routing
}

/**
 * The region a save asks for: an omitted one keeps the stored one, unless the provider the model moved to has no such
 * choice. Asking a provider Kovo knows by name for a region it does not offer is refused, never ignored.
 */
function savedRegion(
  input: ModelSaveInput,
  existing: ModelProfileRow | undefined,
  endpoint: string,
): ProviderSettings['region'] | undefined {
  const region = input.region ?? existing?.region
  const known = knownProviderAt(endpoint)
  if (region === undefined || !known || regionsAt(endpoint).includes(region)) return region
  if (input.region === undefined) return 'any'
  throw new Error(`${known.name} offers no choice of the region '${region}'.`)
}

/** Resolve the provider (no writes) and parse the model settings against it. */
function prepareModelSave(
  storage: Store,
  input: ModelSaveInput,
  existing: ModelProfileRow | undefined,
  requireExplicitPricing: boolean | undefined,
): PreparedModelSave {
  const plan = planModelProvider(storage, modelProviderRefOf(input), existing)
  const target = plan.kind === 'create' ? plan : plan.provider
  // Where the model ran until now: its stored prices hold only there.
  const from = existing && storage.modelProviderRows.find(existing.providerId)
  const providerRouting = savedRouting(input, existing)
  const retention = input.retention ?? existing?.retention
  const region = savedRegion(input, existing, target.endpoint)
  const normalizedInput = preserveExistingContextWindow(
    normalizeModelProfilePricingInput(
      {
        ...modelFieldsOf(input),
        ...(providerRouting !== undefined ? { providerRouting } : {}),
        ...(retention !== undefined ? { retention } : {}),
        ...(region !== undefined ? { region } : {}),
        endpoint: target.endpoint,
        protocol: target.protocol,
        key: plan.key,
      },
      {
        ...(from ? { existing: { ...existing, endpoint: from.endpoint } } : {}),
        ...(requireExplicitPricing !== undefined ? { requireExplicitPricing } : {}),
      },
    ),
    existing,
  )
  return { plan, normalizedInput, settings: providerSettings.parse(normalizedInput) }
}

/** What the provider itself answered to a failed connection test; `null`: the failure says nothing of its key. */
function providerRefusalOf(failure: ConnectionFailure): ProviderFailureError | null {
  switch (failure.kind) {
    case 'provider_failed':
      return failure.failure
    case 'egress_denied':
    case 'no_reply':
    case 'no_tool_call':
      return null
    default:
      return assertNever(failure, 'ConnectionFailure')
  }
}

async function runConnectionTest(
  storage: Store,
  prepared: PreparedModelSave,
  now: () => number,
): Promise<Result<void, ConnectionFailure>> {
  const { settings, plan } = prepared
  const digest = hash(settings)
  const attempt = ++latestTestAttempt
  if (lastTest?.digest === digest) lastTest = undefined
  const tested = await testProvider(settings)
  if (isErr(tested)) {
    const refusal = providerRefusalOf(tested.error)
    // A `use` plan tests the provider's stored key: a 401/403/402 is key health, shown on the provider row.
    if (plan.kind === 'use' && refusal !== null)
      recordProviderKeyFailureOn(storage, plan.provider.id, refusal.kind, refusal.message)
    return tested
  }
  // The same the other way round: a stored key that works is not refused any more.
  if (plan.kind === 'use')
    recordProviderKeyCheck(storage, plan.provider.id, plan.provider.credentialId, { kind: 'ok' })
  if (attempt === latestTestAttempt) lastTest = { digest, expires: now() + 5 * 60_000 }
  return tested
}

/** The model already runs on this provider with its stored key: nothing about its connection changes. */
const sameConnection = (existing: ModelProfileRow | undefined, prepared: PreparedModelSave): existing is ModelProfileRow =>
  Boolean(
    existing &&
      prepared.plan.kind === 'use' &&
      prepared.plan.provider.id === existing.providerId &&
      existing.model === prepared.settings.model &&
      existing.providerRouting === serializeProviderRouting(prepared.settings.providerRouting) &&
      existing.retention === prepared.settings.retention &&
      existing.region === prepared.settings.region,
  )

export async function checkModelConnection(
  input: ModelSaveInput,
  storage: Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): Promise<{ ok: true }> {
  const existing = typeof input.id === 'string' ? storage.modelProfileRows.find(input.id) : undefined
  const prepared = prepareModelSave(storage, input, existing, undefined)
  unwrapOrThrow(await runConnectionTest(storage, prepared, now), connectionErrorOf)
  if (sameConnection(existing, prepared)) recordProfileSuccess(existing.id, storage)
  return { ok: true as const }
}

/** `saveModel` result: the profile id and how its provider was found (discriminated). */
export interface ModelSaveResult {
  ok: true
  id: string
  provider: ProviderResolution
}

/**
 * Save a model profile. The model names a provider (`providerId`), names one and explicitly rotates its key
 * (`providerId` + `key`: every model on it switches), or sends endpoint + protocol + key: the provider already holding
 * that exact key is reused, else a new provider is created (another provider's stored key is never replaced).
 */
export async function saveModelProfile(
  input: ModelSaveInput,
  storage: Store = defaultStore(),
  options: { skipConnectionCheck?: boolean; requireExplicitPricing?: boolean } = {},
  now: () => number = liveHostRuntime.wallNow,
): Promise<ModelSaveResult> {
  const existing = typeof input.id === 'string' ? storage.modelProfileRows.find(input.id) : undefined
  const prepared = prepareModelSave(storage, input, existing, options.requireExplicitPricing)
  const { plan, normalizedInput, settings } = prepared
  // A test that passed cleared the refusals of before it, so one that is noted now is newer than `lastTest`.
  const refusedSince = plan.kind === 'use' && plan.provider.keyHealth !== 'ok'

  if (
    !options.skipConnectionCheck &&
    !sameConnection(existing, prepared) &&
    (refusedSince || !lastTest || lastTest.expires < now() || lastTest.digest !== hash(settings))
  ) {
    const tested = await runConnectionTest(storage, prepared, now)
    // HTTP 402: the provider accepted the credential but the account or key has no credit. Keep the key so the
    // user adds credit instead of signing in again; the run's own quota failure still stops any scan.
    if (isErr(tested) && providerRefusalOf(tested.error)?.kind !== 'quota')
      throw connectionErrorOf(tested.error)
  }
  if (typeof normalizedInput.contextWindow !== 'number') {
    // Unset window (and no same-model stored window): persist the real one. The live `/models` probe runs only when
    // the caller allows network egress (`skipConnectionCheck` callers get the schema default).
    const discovered = await discoverContextWindow({
      endpoint: settings.endpoint,
      model: settings.model,
      protocol: settings.protocol,
      key: settings.key,
      allowNetwork: !options.skipConnectionCheck,
    })
    if (discovered.liveProbeError !== null) {
      console.warn(
        `[model-settings] /models context-window probe for "${settings.model}" failed (${discovered.liveProbeError}); ` +
          `using ${discovered.source} window ${discovered.contextWindow}`,
      )
    }
    settings.contextWindow = discovered.contextWindow
  }

  const profileId = existing?.id ?? settings.id ?? randomUUID()
  const finalName = existing ? settings.name : resolveUniqueProfileName(storage, settings.name)
  const provider = commitModelWithProvider(storage, plan, accountId => {
    const values = {
      providerId: accountId,
      name: finalName,
      model: settings.model,
      priority: settings.priority,
      enabled: settings.enabled,
      contextWindow: settings.contextWindow,
      maxTokens: settings.maxTokens,
      thinkingLevel: settings.thinkingLevel,
      roleAffinity: settings.roleAffinity,
      inputCostPerMtok: settings.inputCostPerMtok,
      cachedInputCostPerMtok: settings.cachedInputCostPerMtok,
      outputCostPerMtok: settings.outputCostPerMtok,
      providerRouting: serializeProviderRouting(settings.providerRouting),
      retention: settings.retention,
      region: settings.region,
      healthState: 'closed' as const,
      cooldownUntil: null,
      lastError: null,
      updatedAt: now(),
    }
    if (existing) storage.modelProfileRows.update(existing.id, values)
    else storage.modelProfileRows.insert(profileId, values)
  })
  transientFailures.delete(profileId)
  return { ok: true as const, id: profileId, provider }
}

export function setModelProfileEnabled(
  profileId: string,
  enabled: boolean,
  storage: Store = defaultStore(),
  now: () => number = liveHostRuntime.wallNow,
): { ok: true; id: string; enabled: boolean } {
  const row = storage.modelProfileRows.find(profileId)
  if (!row) throw new Error('Model profile not found.')
  storage.modelProfileRows.update(row.id, {
    enabled,
    ...(enabled ? { healthState: 'closed' as const, cooldownUntil: null } : {}),
    updatedAt: now(),
  })
  if (enabled) transientFailures.delete(row.id)
  return { ok: true as const, id: row.id, enabled }
}

/**
 * Delete a model profile. When it was the last model on its provider, the provider and its saved API key (file and
 * `.pin`) go too, so a confirmed delete never leaves an unreachable secret on disk; a shared provider key stays.
 */
export function deleteModelProfile(profileId: string, storage: Store = defaultStore()): { ok: true; id: string } {
  const row = storage.modelProfileRows.find(profileId)
  if (!row) throw new Error('Model profile not found.')
  const provider = storage.modelProviderRows.find(row.providerId)
  const orphansProvider =
    provider !== undefined && storage.modelProfileRows.listByProvider(provider.id).every(model => model.id === row.id)
  // Fail closed before any mutation: a tampered credential identifier must never reach an unlink path.
  if (orphansProvider) assertSafeCredentialId(provider.credentialId)
  storage.modelProfileRows.delete(row.id)
  transientFailures.delete(row.id)
  if (orphansProvider) {
    const removed = removeModelProvider({ providerId: providerAccountIdText(provider.id) }, storage)
    if (removed.kind !== 'removed') throw new Error(removed.message)
  }
  return { ok: true as const, id: row.id }
}
