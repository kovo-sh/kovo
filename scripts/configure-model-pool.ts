#!/usr/bin/env node
// @keep-rare: provider pool setup during worker onboarding and key changes
// @coord-callable: configure or update model profiles and protocols in kovo.sqlite via saveModelProvider/saveModelProfile
/**
 * Key-safe 3-tier DeepSeek V4.1 Flash model pool configurator (Track E1) — internal benchmark
 * tooling only. These tiers deliberately live here, never in product `src/**` (enforced by
 * `scripts/check-v8-contamination.ts`).
 *
 * Reads owner-only (mode 0600) API key files from disk and idempotently upserts:
 *   - Priority 300 (Primary): Morph Ultra DeepSeek V4.1 Flash (chat-completions, $0 marginal)
 *   - Priority 200 (Fallback 1): OpenCode Go DeepSeek V4.1 Flash (chat-completions, $0 marginal)
 * alongside the existing default OpenRouter profile (priority 100, Fallback 2) inside `$KOVO_DATA_DIR`.
 * `--vercel` / `--vercel-key-file` additionally upserts two Vercel AI Gateway profiles at priority 50 (below every
 * default tier, so only `--profile-filter` runs ever select them). Given alone, they touch no other profile.
 * `--relace` / `--relace-key-file` similarly upserts the direct Relace 1214 profile for `--profile-filter relace`.
 * Runs that use these tiers must register `scripts/lib/benchmark-provider-hooks.ts`.
 *
 * `--list` and `--profile-id` / `--name` are standalone modes over the profiles already stored: they never upsert a
 * preset. A protocol change re-mints the provider's credential and `.pin` sidecar through `saveModelProvider`.
 *
 * Security invariant: NEVER prints, logs, or interpolates any API key value.
 */
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { readProviderAccountId } from '../src/server/core/ids/provider-account-id.ts'
import { openProviderKeyReader, saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import {
  checkModelConnection,
  listModelProfiles,
  normalizeModelEndpoint,
  resolveCredentialsDir,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { parseProviderRouting } from '../src/server/runtime/llm/provider-routing.ts'
import { Store } from '../src/server/store.ts'
import { hostRegions, isOpenRouterOrigin, modelOnProviderInput, promptRetentions } from '../src/domain.ts'
import type { HostRegion, PromptRetention, ProviderRouting, PublicModelProfile, ThinkingLevel } from '../src/domain.ts'
import { assertRegionOffered, pricesSetByHand, regionChoices } from './lib/model-profile-region.ts'

export type PoolPresetKey = 'morph' | 'opencode' | 'vercel-muse-ember' | 'vercel-ergo' | 'relace-1214'

export interface PoolTierPreset {
  readonly idKey: PoolPresetKey
  readonly tier: 'Primary' | 'Fallback 1' | 'Filter-only'
  readonly name: string
  readonly endpoint: string
  readonly model: string
  readonly protocol: 'chat-completions' | 'responses'
  readonly priority: number
  /**
   * Required, provider-attested window (tokens). Never omitted: an absent window falls back to the 32K
   * unknown-model floor, which checkpoint-resets a 1M-context model every few turns. Always written on re-provision,
   * so stale rows are upgraded in place.
   */
  readonly contextWindow: number
  readonly thinkingLevel: 'high'
  readonly inputCostPerMtok: number
  readonly cachedInputCostPerMtok: number
  readonly outputCostPerMtok: number
}

/** Internal benchmark failover tiers, tried above the default OpenRouter profile (priority 100). */
export const POOL_TIER_PRESETS: readonly PoolTierPreset[] = [
  {
    idKey: 'morph',
    tier: 'Primary',
    name: 'Morph Ultra DeepSeek V4.1 Flash',
    endpoint: 'https://api.morphllm.com/v1',
    model: 'morph-dsv41flash-1017',
    protocol: 'chat-completions',
    priority: 300,
    contextWindow: 1_048_576,
    thinkingLevel: 'high',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
  },
  {
    idKey: 'opencode',
    tier: 'Fallback 1',
    name: 'OpenCode Go DeepSeek V4.1 Flash',
    endpoint: 'https://opencode.ai/inference/go/openai/v1',
    model: 'deepseek-v4.1-flash',
    protocol: 'chat-completions',
    priority: 200,
    contextWindow: 1_048_576,
    thinkingLevel: 'high',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
  },
]

export const VERCEL_AI_GATEWAY_ENDPOINT = 'https://ai-gateway.vercel.sh/v1'
export const VERCEL_AI_GATEWAY_KEY_ENV = 'VERCEL_AI_GATEWAY_API_KEY'

/** Vercel AI Gateway profiles at priority 50: below every default tier, reached only through `--profile-filter`. */
export const VERCEL_GATEWAY_PRESETS: readonly PoolTierPreset[] = [
  {
    idKey: 'vercel-muse-ember',
    tier: 'Filter-only',
    name: 'Vercel AI Gateway Muse Ember 1.1',
    endpoint: VERCEL_AI_GATEWAY_ENDPOINT,
    model: 'meta/muse-ember-1.1',
    protocol: 'chat-completions',
    priority: 50,
    // Vercel AI Gateway `/v1/models`: context_window 1048576.
    contextWindow: 1_048_576,
    thinkingLevel: 'high',
    inputCostPerMtok: 0.07,
    cachedInputCostPerMtok: 0.002,
    outputCostPerMtok: 0.35,
  },
  {
    idKey: 'vercel-ergo',
    tier: 'Filter-only',
    name: 'Vercel AI Gateway Ergo 1.0',
    endpoint: VERCEL_AI_GATEWAY_ENDPOINT,
    model: 'amazon/ergo-1.0',
    protocol: 'chat-completions',
    priority: 50,
    // Vercel AI Gateway `/v1/models`: context_window 1048576.
    contextWindow: 1_048_576,
    thinkingLevel: 'high',
    // cache_write $1.25/M equals the policy's derived 1.25x input rate, so no explicit cache-write field is stored.
    inputCostPerMtok: 1.0,
    cachedInputCostPerMtok: 0.03,
    outputCostPerMtok: 3.0,
  },
]

export const RELACE_ENDPOINT = 'https://models.relace.ai/v1'
export const RELACE_KEY_ENV = 'RELACE_API_KEY'
export const RELACE_PRESETS: readonly PoolTierPreset[] = [
  {
    idKey: 'relace-1214',
    tier: 'Filter-only',
    name: 'Relace DeepSeek V4.1 Flash 1214',
    endpoint: RELACE_ENDPOINT,
    model: 'deepseek-ai/DeepSeek-V4.1-Flash-1214',
    protocol: 'responses',
    priority: 50,
    contextWindow: 1_048_576,
    thinkingLevel: 'high',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.002,
    outputCostPerMtok: 0.4,
  },
]

type PresetKeySource =
  | { readonly kind: 'env'; readonly value: string }
  | { readonly kind: 'file'; readonly path: string }
export type VercelKeySource = PresetKeySource

export interface ConfigureModelPoolOptions {
  dataDir: string
  morphKeyFile?: string
  opencodeKeyFile?: string
  /** When true, require missing explicit key files to throw instead of skipping. */
  strictMorphKeyFile?: boolean
  strictOpencodeKeyFile?: boolean
  /** Absent: the Vercel AI Gateway presets are skipped. A requested source must yield a valid key (fail fast). */
  vercelKey?: VercelKeySource
  relaceKey?: PresetKeySource
  /** When true, run live `testProvider` connection check before saving (default false). */
  verifyConnection?: boolean
}

export interface ConfigureModelPoolResult {
  dataDir: string
  upserted: Array<{ idKey: PoolPresetKey; id: string; name: string; priority: number; action: 'created' | 'updated' }>
  skipped: Array<{ idKey: PoolPresetKey; name: string; reason: string }>
  profiles: PublicModelProfile[]
}

function expandHome(rawPath: string): string {
  const trimmed = rawPath.trim()
  if (trimmed === '~') return homedir()
  if (trimmed.startsWith('~/')) return join(homedir(), trimmed.slice(2))
  return resolve(trimmed)
}

function readOwnerOnlyKeyFile(filePath: string, label: string, mode: 'owner-only' | '0600' = 'owner-only'): string {
  const resolved = expandHome(filePath)
  const st = lstatSync(resolved)
  if (st.isSymbolicLink()) {
    throw new Error(`${label} key file must not be a symbolic link.`)
  }
  if (!st.isFile()) {
    throw new Error(`${label} key path must be a regular file.`)
  }
  if (mode === '0600' ? (st.mode & 0o7777) !== 0o600 : (st.mode & 0o077) !== 0) {
    throw new Error(`${label} key file must have owner-only permissions (mode 0600).`)
  }
  return validateApiKey(readFileSync(resolved, 'utf8').trim(), `${label} key file`)
}

function validateApiKey(key: string, source: string): string {
  if (key.length < 8 || !/^[\x21-\x7e]+$/.test(key)) {
    throw new Error(`${source} does not contain a valid API key.`)
  }
  return key
}

function resolvePresetKey(source: PresetKeySource, env: string, label: string, mode?: '0600'): string {
  switch (source.kind) {
    case 'env':
      return validateApiKey(source.value.trim(), env)
    case 'file':
      return readOwnerOnlyKeyFile(source.path, label, mode)
    default:
      return assertNeverKeySource(source)
  }
}

function assertNeverKeySource(_source: never): never {
  throw new Error('Unknown preset key source.')
}

function findMatchingProfile(
  profiles: readonly PublicModelProfile[],
  preset: PoolTierPreset,
): PublicModelProfile | undefined {
  const normalizedTarget = normalizeModelEndpoint(preset.endpoint)
  return profiles.find(
    p =>
      p.name.trim().toLowerCase() === preset.name.toLowerCase() ||
      (normalizeModelEndpoint(p.endpoint) === normalizedTarget &&
        p.model.trim().toLowerCase() === preset.model.toLowerCase()),
  )
}

async function upsertPreset(
  storage: Store,
  preset: PoolTierPreset,
  key: string,
  options: ConfigureModelPoolOptions,
): Promise<ConfigureModelPoolResult['upserted'][number]> {
  const existing = findMatchingProfile(listModelProfiles(storage), preset)
  const saved = await saveModelProfile(
    {
      ...(existing ? { id: existing.id } : {}),
      name: preset.name,
      endpoint: preset.endpoint,
      model: preset.model,
      protocol: preset.protocol,
      key,
      priority: preset.priority,
      enabled: true,
      contextWindow: preset.contextWindow,
      thinkingLevel: preset.thinkingLevel,
      inputCostPerMtok: preset.inputCostPerMtok,
      cachedInputCostPerMtok: preset.cachedInputCostPerMtok,
      outputCostPerMtok: preset.outputCostPerMtok,
    },
    storage,
    { skipConnectionCheck: !options.verifyConnection },
  )
  return {
    idKey: preset.idKey,
    id: saved.id,
    name: preset.name,
    priority: preset.priority,
    action: existing ? 'updated' : 'created',
  }
}

export async function configureModelPool(
  options: ConfigureModelPoolOptions,
): Promise<ConfigureModelPoolResult> {
  const dataDir = expandHome(options.dataDir)
  const storage = new Store(dataDir, { autoRecover: false })
  try {
    const upserted: ConfigureModelPoolResult['upserted'] = []
    const skipped: ConfigureModelPoolResult['skipped'] = []

    const keySpecs: Array<{
      preset: PoolTierPreset
      keyFile: string | undefined
      strict: boolean
      label: string
    }> = [
      {
        preset: POOL_TIER_PRESETS[0],
        keyFile: options.morphKeyFile,
        strict: Boolean(options.strictMorphKeyFile),
        label: 'Morph Ultra',
      },
      {
        preset: POOL_TIER_PRESETS[1],
        keyFile: options.opencodeKeyFile,
        strict: Boolean(options.strictOpencodeKeyFile),
        label: 'OpenCode Go',
      },
    ]

    for (const spec of keySpecs) {
      if (!spec.keyFile) {
        skipped.push({ idKey: spec.preset.idKey, name: spec.preset.name, reason: 'no key file configured' })
        continue
      }
      const resolvedKeyPath = expandHome(spec.keyFile)
      if (!existsSync(resolvedKeyPath)) {
        if (spec.strict) {
          throw new Error(`${spec.label} key file does not exist: ${resolvedKeyPath}`)
        }
        skipped.push({ idKey: spec.preset.idKey, name: spec.preset.name, reason: 'key file absent' })
        continue
      }

      const key = readOwnerOnlyKeyFile(resolvedKeyPath, spec.label)
      upserted.push(await upsertPreset(storage, spec.preset, key, options))
    }

    if (options.vercelKey === undefined) {
      for (const preset of VERCEL_GATEWAY_PRESETS) {
        skipped.push({ idKey: preset.idKey, name: preset.name, reason: 'not requested (--vercel / --vercel-key-file)' })
      }
    } else {
      const vercelKey = resolvePresetKey(options.vercelKey, VERCEL_AI_GATEWAY_KEY_ENV, 'Vercel AI Gateway')
      for (const preset of VERCEL_GATEWAY_PRESETS) {
        upserted.push(await upsertPreset(storage, preset, vercelKey, options))
      }
    }
    if (options.relaceKey !== undefined) {
      const relaceKey = resolvePresetKey(options.relaceKey, RELACE_KEY_ENV, 'Relace', '0600')
      for (const preset of RELACE_PRESETS) upserted.push(await upsertPreset(storage, preset, relaceKey, options))
    }

    const profiles = listModelProfiles(storage)
    return { dataDir, upserted, skipped, profiles }
  } finally {
    storage.close()
  }
}

export function formatPoolSummaryTable(result: ConfigureModelPoolResult): string {
  const lines: string[] = [
    `Data dir: ${result.dataDir}`,
    `Upserted: ${result.upserted.length} | Skipped: ${result.skipped.length} | Total profiles: ${result.profiles.length}`,
  ]
  if (result.skipped.length > 0) {
    for (const s of result.skipped) {
      lines.push(`  [skipped] ${s.name} (${s.reason})`)
    }
  }
  lines.push('')
  lines.push('PRIORITY  ENABLED  HEALTH     PROTOCOL          MODEL                          NAME                           ENDPOINT')
  lines.push('--------  -------  ---------  ----------------  -----------------------------  -----------------------------  ------------------------------------------')
  for (const p of result.profiles) {
    const prio = String(p.priority).padEnd(8)
    const enabled = (p.enabled ? 'yes' : 'no').padEnd(7)
    const health = p.healthState.padEnd(9)
    const proto = p.protocol.padEnd(16)
    const model = p.model.slice(0, 29).padEnd(29)
    const name = p.name.slice(0, 29).padEnd(29)
    lines.push(`${prio}  ${enabled}  ${health}  ${proto}  ${model}  ${name}  ${p.endpoint}`)
  }
  return lines.join('\n')
}

function presetKeySourceFromCli(
  flag: '--vercel' | '--relace',
  envFlag: boolean,
  keyFile: string | undefined,
  env: string,
): PresetKeySource | undefined {
  if (envFlag && keyFile !== undefined) {
    throw new Error(`${flag} and ${flag}-key-file are mutually exclusive.`)
  }
  if (keyFile !== undefined) return { kind: 'file', path: keyFile }
  if (!envFlag) return undefined
  const value = process.env[env] ?? ''
  if (value.trim() === '') {
    throw new Error(`${flag} requires ${env} to be set and non-empty.`)
  }
  return { kind: 'env', value }
}

// --- `--list` and in-place updates of stored profiles -------------------------------------------------------------

type ProfileSelector =
  | { readonly kind: 'id'; readonly id: string }
  | { readonly kind: 'name'; readonly name: string }

const UPDATE_PROTOCOLS = ['responses', 'chat-completions'] as const
type UpdateProtocol = (typeof UPDATE_PROTOCOLS)[number]

/** CLI spelling -> stored level; the stored spellings are accepted too, so a value printed by `--list` round-trips. */
const THINKING_LEVEL_BY_FLAG: ReadonlyMap<string, ThinkingLevel> = new Map([
  ['none', 'off'],
  ['off', 'off'],
  ['low', 'low'],
  ['medium', 'medium'],
  ['high', 'high'],
  ['max', 'xhigh'],
  ['xhigh', 'xhigh'],
])

/** Requested changes; an absent field keeps the stored value (`providerRouting: null` clears the routing). */
interface ProfileChanges {
  readonly protocol?: UpdateProtocol
  readonly priority?: number
  readonly enabled?: boolean
  readonly thinkingLevel?: ThinkingLevel
  readonly providerRouting?: ProviderRouting | null
  readonly retention?: PromptRetention
  readonly region?: HostRegion
}

interface UpdateModelProfileOptions {
  readonly dataDir: string
  readonly selector: ProfileSelector
  readonly changes: ProfileChanges
  readonly forceSharedProvider: boolean
  readonly verifyConnection: boolean
}

/** Whether the stored key reads back under its pin; only enabled profiles are checked. */
type PinCheck =
  | { readonly kind: 'valid' }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'unchecked' }

interface StoredProfileSummary {
  readonly profile: PublicModelProfile
  readonly pin: PinCheck
}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Open an existing data dir: a mistyped `--data-dir` fails instead of creating an empty store. */
function openExistingStore(rawDataDir: string): Store {
  const dataDir = expandHome(rawDataDir)
  if (!existsSync(join(dataDir, 'kovo.sqlite'))) throw new Error(`no kovo.sqlite in data dir: ${dataDir}`)
  return new Store(dataDir, { autoRecover: false })
}

function requireProviderRow(storage: Store, providerId: string) {
  const provider = storage.modelProviderRows.find(readProviderAccountId(providerId))
  if (!provider) throw new Error(`model provider ${providerId} is missing.`)
  return provider
}

function checkPin(storage: Store, profile: PublicModelProfile): PinCheck {
  if (!profile.enabled) return { kind: 'unchecked' }
  try {
    openProviderKeyReader(storage).read(requireProviderRow(storage, profile.providerId))
    return { kind: 'valid' }
  } catch (err) {
    return { kind: 'invalid', reason: errorMessage(err) }
  }
}

function summarizeStoredProfiles(storage: Store): StoredProfileSummary[] {
  return listModelProfiles(storage).map(profile => ({ profile, pin: checkPin(storage, profile) }))
}

function listStoredProfiles(dataDir: string): StoredProfileSummary[] {
  const storage = openExistingStore(dataDir)
  try {
    return summarizeStoredProfiles(storage)
  } finally {
    storage.close()
  }
}

const describeProfiles = (profiles: ReadonlyArray<{ id: string; name: string }>): string =>
  profiles.map(p => `"${p.name}" (${p.id})`).join(', ')

function selectStoredProfile(profiles: readonly PublicModelProfile[], selector: ProfileSelector): PublicModelProfile {
  if (selector.kind === 'id') {
    const found = profiles.find(p => p.id === selector.id)
    if (!found) throw new Error(`no model profile with id "${selector.id}".`)
    return found
  }
  const exact = profiles.filter(p => p.name === selector.name)
  const wanted = selector.name.trim().toLowerCase()
  const matches = exact.length > 0 ? exact : profiles.filter(p => p.name.trim().toLowerCase() === wanted)
  const [match] = matches
  if (!match) throw new Error(`no model profile named "${selector.name}".`)
  if (matches.length > 1) {
    throw new Error(`profile name "${selector.name}" is ambiguous; use --profile-id with one of: ${describeProfiles(matches)}.`)
  }
  return match
}

/** Change one stored profile. Everything that can be refused is checked before the first write. */
async function updateExistingModelProfile(options: UpdateModelProfileOptions): Promise<StoredProfileSummary[]> {
  const { changes } = options
  const storage = openExistingStore(options.dataDir)
  try {
    const existing = selectStoredProfile(listModelProfiles(storage), options.selector)
    const provider = requireProviderRow(storage, existing.providerId)
    if (changes.retention !== undefined && !isOpenRouterOrigin(new URL(provider.endpoint).origin)) {
      throw new Error(`--retention applies to OpenRouter only; "${existing.name}" uses ${provider.endpoint}.`)
    }
    if (changes.region !== undefined) assertRegionOffered(provider, changes.region)
    const profileFields = {
      id: existing.id,
      name: existing.name,
      model: existing.model,
      priority: changes.priority ?? existing.priority,
      enabled: changes.enabled ?? existing.enabled,
      contextWindow: existing.contextWindow,
      maxTokens: existing.maxTokens,
      thinkingLevel: changes.thinkingLevel ?? existing.thinkingLevel,
      roleAffinity: existing.roleAffinity,
      ...pricesSetByHand(existing),
      ...(changes.providerRouting !== undefined ? { providerRouting: changes.providerRouting } : {}),
      retention: changes.retention ?? existing.retention,
      region: changes.region ?? existing.region,
    }
    const profileInput = { ...profileFields, providerId: existing.providerId }

    // `saveModelProfile` repeats these checks, but only after a protocol change has already been committed.
    const parsed = modelOnProviderInput.safeParse(profileInput)
    if (!parsed.success) {
      const issues = parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`)
      throw new Error(`invalid profile update (${issues.join('; ')}).`)
    }
    if (changes.providerRouting === undefined) {
      const stored = parseProviderRouting(storage.modelProfileRows.find(existing.id)?.providerRouting ?? null)
      if (stored.kind === 'invalid') throw new Error(`${stored.message}; set or clear it with --provider-routing.`)
    }

    const nextProtocol = changes.protocol ?? provider.protocol
    if (nextProtocol === provider.protocol) {
      if (options.verifyConnection) await checkModelConnection(profileInput, storage)
    } else {
      const sharing = storage.modelProfileRows.listByProvider(provider.id)
      if (sharing.length > 1 && !options.forceSharedProvider) {
        throw new Error(
          `--protocol would change provider "${provider.name}" for ${sharing.length} profiles: ` +
            `${describeProfiles(sharing)}. Pass --force-shared-provider to change all of them.`,
        )
      }
      if (resolveCredentialsDir(storage.directory).isOverride) {
        // The re-minted key goes to the data dir, but reads would keep using the override: it could not be read back.
        throw new Error('--protocol cannot re-pin a key while KOVO_CREDENTIALS_DIR overrides the credentials directory.')
      }
      const key = openProviderKeyReader(storage).read(provider)
      const target = { name: provider.name, endpoint: provider.endpoint, protocol: nextProtocol, key }
      if (options.verifyConnection) await checkModelConnection({ ...target, ...profileFields }, storage)
      saveModelProvider({ ...target, id: existing.providerId }, storage)
    }
    await saveModelProfile(profileInput, storage, { skipConnectionCheck: !options.verifyConnection })

    const summaries = summarizeStoredProfiles(storage)
    const saved = summaries.find(s => s.profile.id === existing.id)
    if (!saved) throw new Error(`model profile ${existing.id} is missing after the update.`)
    if (saved.pin.kind === 'invalid') {
      throw new Error(`profile "${existing.name}" was saved, but its key cannot be read: ${saved.pin.reason}`)
    }
    return summaries
  } finally {
    storage.close()
  }
}

const PIN_LABEL: Readonly<Record<PinCheck['kind'], string>> = { valid: 'true', invalid: 'false', unchecked: '-' }

/** Non-secret table of stored profiles; values are never cut, so a printed name or model can be passed back. */
function formatStoredProfileTable(summaries: readonly StoredProfileSummary[]): string {
  const rows = [
    ['PRIORITY', 'ENABLED', 'HEALTH', 'PROTOCOL', 'THINKING', 'PIN_VALID', 'MODEL', 'NAME', 'ID', 'RETENTION', 'REGION', 'ROUTING'],
    ...summaries.map(({ profile: p, pin }) => [
      String(p.priority),
      p.enabled ? 'yes' : 'no',
      p.healthState,
      p.protocol,
      p.thinkingLevel,
      PIN_LABEL[pin.kind],
      p.model,
      p.name,
      p.id,
      p.retention,
      p.region,
      p.providerRouting ? JSON.stringify(p.providerRouting) : '-',
    ]),
  ]
  const widths = rows[0].map((_, col) => Math.max(...rows.map(row => row[col].length)))
  const lines = rows.map(row => row.map((cell, col) => cell.padEnd(widths[col])).join('  ').trimEnd())
  for (const { profile, pin } of summaries) {
    if (pin.kind === 'invalid') lines.push(`  [pin invalid] ${profile.name}: ${pin.reason}`)
  }
  return lines.join('\n')
}

function parseProviderRoutingFlag(raw: string): ProviderRouting | null {
  const text = raw.trim()
  if (text === 'none' || text === 'null') return null
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error('--provider-routing must be a JSON object or "none".')
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('--provider-routing must be a JSON object or "none".')
  }
  // The field names and values are validated by `providerRoutingSchema` before any write.
  return value as ProviderRouting
}

function profileChangesFromCli(flags: CliFlags): ProfileChanges {
  const protocol = UPDATE_PROTOCOLS.find(p => p === flags.protocol)
  if (flags.protocol !== undefined && protocol === undefined) {
    throw new Error(`--protocol must be one of: ${UPDATE_PROTOCOLS.join(', ')}.`)
  }
  if (flags.priority !== undefined && !/^\d+$/.test(flags.priority)) {
    throw new Error('--priority must be a non-negative integer.')
  }
  if (flags.enabled !== undefined && flags.enabled !== 'true' && flags.enabled !== 'false') {
    throw new Error('--enabled must be true or false.')
  }
  const levelFlag = flags['thinking-level']
  const thinkingLevel = levelFlag === undefined ? undefined : THINKING_LEVEL_BY_FLAG.get(levelFlag)
  if (levelFlag !== undefined && thinkingLevel === undefined) {
    throw new Error('--thinking-level must be one of: none, low, medium, high, max.')
  }
  const retention = promptRetentions.find(option => option === flags.retention)
  if (flags.retention !== undefined && retention === undefined) {
    throw new Error(`--retention must be one of: ${promptRetentions.join(', ')}.`)
  }
  const region = hostRegions.find(option => option === flags.region)
  if (flags.region !== undefined && region === undefined) {
    throw new Error(`--region must be one of: ${hostRegions.join(', ')}.`)
  }
  const routingFlag = flags['provider-routing']
  return {
    ...(protocol === undefined ? {} : { protocol }),
    ...(flags.priority === undefined ? {} : { priority: Number(flags.priority) }),
    ...(flags.enabled === undefined ? {} : { enabled: flags.enabled === 'true' }),
    ...(thinkingLevel === undefined ? {} : { thinkingLevel }),
    ...(routingFlag === undefined ? {} : { providerRouting: parseProviderRoutingFlag(routingFlag) }),
    ...(retention === undefined ? {} : { retention }),
    ...(region === undefined ? {} : { region }),
  }
}

const PRESET_FLAGS = ['morph-key-file', 'opencode-key-file', 'vercel', 'vercel-key-file', 'relace', 'relace-key-file'] as const
const CHANGE_FLAGS = [
  'protocol', 'priority', 'enabled', 'thinking-level', 'provider-routing', 'retention', 'region',
] as const
const SELECTOR_FLAGS = ['profile-id', 'name'] as const

type CliMode =
  | { readonly kind: 'presets' }
  | { readonly kind: 'list' }
  | { readonly kind: 'update'; readonly selector: ProfileSelector; readonly changes: ProfileChanges }

type CliFlags = ReturnType<typeof parseCliArgs>['values']

/** Pick exactly one mode; a flag of another mode is refused, so a typo never falls through to the preset upsert. */
function cliModeFrom(flags: CliFlags): CliMode {
  const given = (names: ReadonlyArray<keyof CliFlags>) =>
    names.filter(name => flags[name] !== undefined && flags[name] !== false).map(name => `--${name}`)
  const refuse = (names: ReadonlyArray<keyof CliFlags>, why: string) => {
    const present = given(names)
    if (present.length > 0) throw new Error(`${present.join(', ')} ${why}`)
  }
  if (flags.list) {
    refuse(
      [...SELECTOR_FLAGS, ...CHANGE_FLAGS, ...PRESET_FLAGS, 'force-shared-provider', 'verify'],
      'cannot be combined with --list.',
    )
    return { kind: 'list' }
  }
  const { 'profile-id': id, name } = flags
  if (id === undefined && name === undefined) {
    refuse([...CHANGE_FLAGS, 'force-shared-provider'], 'requires a target: --profile-id <id> or --name <name>.')
    return { kind: 'presets' }
  }
  if (id !== undefined && name !== undefined) throw new Error('--profile-id and --name are mutually exclusive.')
  refuse(PRESET_FLAGS, 'cannot be combined with --profile-id or --name.')
  if (given(CHANGE_FLAGS).length === 0) {
    throw new Error(`nothing to update: pass at least one of ${CHANGE_FLAGS.map(f => `--${f}`).join(', ')}.`)
  }
  const selector: ProfileSelector = id !== undefined ? { kind: 'id', id } : { kind: 'name', name: name ?? '' }
  return { kind: 'update', selector, changes: profileChangesFromCli(flags) }
}

function parseCliArgs() {
  return parseArgs({
    options: {
      'data-dir': { type: 'string' },
      'morph-key-file': { type: 'string' },
      'opencode-key-file': { type: 'string' },
      vercel: { type: 'boolean', default: false },
      'vercel-key-file': { type: 'string' },
      relace: { type: 'boolean', default: false },
      'relace-key-file': { type: 'string' },
      verify: { type: 'boolean', default: false },
      list: { type: 'boolean', default: false },
      'profile-id': { type: 'string' },
      name: { type: 'string' },
      protocol: { type: 'string' },
      priority: { type: 'string' },
      enabled: { type: 'string' },
      'thinking-level': { type: 'string' },
      'provider-routing': { type: 'string' },
      retention: { type: 'string' },
      region: { type: 'string' },
      'force-shared-provider': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  })
}

async function main() {
  const { values } = parseCliArgs()
  if (values.help) {
    console.log([
      'Usage: npx tsx scripts/configure-model-pool.ts [options]',
      '',
      'Options:',
      '  --data-dir <path>          Kovo data directory (default: $KOVO_DATA_DIR or ~/guardian-data)',
      '  --morph-key-file <path>    Owner-only Morph Ultra key file (default: ~/.config/guardian-fixtures/morph.key)',
      '  --opencode-key-file <path> Owner-only OpenCode Go key file (default: ~/.config/guardian-fixtures/opencode-go.key)',
      `  --vercel                   Upsert the Vercel AI Gateway profiles (priority 50), key from ${VERCEL_AI_GATEWAY_KEY_ENV}`,
      '  --vercel-key-file <path>   Same, keyed by an owner-only key file instead of the environment',
      '                             (either Vercel flag alone leaves the Morph / OpenCode profiles untouched)',
      `  --relace                   Upsert the Relace Flash 1214 profile (priority 50), key from ${RELACE_KEY_ENV}`,
      '  --relace-key-file <path>    Upsert the same profile using a mode 0600 key file',
      '                             Either flag alone updates only Relace. Select it with --profile-filter relace.',
      '  --verify                   Run live connection test before saving each profile',
      '  -h, --help                 Show this help message',
      '',
      'Stored profiles (these modes never upsert the presets above):',
      '  --list                     Print every stored profile and whether its key reads back under its pin',
      '  --profile-id <id>          Update the profile with this exact id',
      '  --name <name>              Update the profile with this name (exact, else unique ignoring case)',
      '  --protocol <p>             responses | chat-completions (re-pins the stored key of its provider)',
      '  --priority <n>             Integer priority, higher is tried first',
      '  --enabled <bool>           true | false',
      '  --thinking-level <level>   none | low | medium | high | max (stored as off ... xhigh)',
      '  --provider-routing <json>  OpenRouter provider routing object, or none to clear it',
      '  --retention <r>            none (only OpenRouter hosts that store no prompts) | allowed (any host)',
      `  --region <r>               ${hostRegions.join(' | ')} (where the hosts must be)`,
      `                             ${regionChoices()}`,
      '  --force-shared-provider    Allow --protocol to change a provider that several profiles use',
    ].join('\n'))
    return
  }

  const dataDir = values['data-dir'] ?? process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data')
  const mode = cliModeFrom(values)
  if (mode.kind === 'list') {
    console.log(formatStoredProfileTable(listStoredProfiles(dataDir)))
    return
  }
  if (mode.kind === 'update') {
    const summaries = await updateExistingModelProfile({
      dataDir,
      selector: mode.selector,
      changes: mode.changes,
      forceSharedProvider: values['force-shared-provider'],
      verifyConnection: values.verify,
    })
    console.log(formatStoredProfileTable(summaries))
    return
  }

  const vercelKey = presetKeySourceFromCli('--vercel', values.vercel, values['vercel-key-file'], VERCEL_AI_GATEWAY_KEY_ENV)
  const relaceKey = presetKeySourceFromCli('--relace', values.relace, values['relace-key-file'], RELACE_KEY_ENV)
  const defaultTiers = vercelKey === undefined && relaceKey === undefined
  const fixtureKey = (file: string) => (defaultTiers ? join(homedir(), '.config', 'guardian-fixtures', file) : undefined)
  const morphKeyFile = values['morph-key-file'] ?? fixtureKey('morph.key')
  const opencodeKeyFile = values['opencode-key-file'] ?? fixtureKey('opencode-go.key')

  const result = await configureModelPool({
    dataDir,
    ...(morphKeyFile === undefined ? {} : { morphKeyFile }),
    ...(opencodeKeyFile === undefined ? {} : { opencodeKeyFile }),
    ...(vercelKey === undefined ? {} : { vercelKey }),
    ...(relaceKey === undefined ? {} : { relaceKey }),
    strictMorphKeyFile: Boolean(values['morph-key-file']),
    strictOpencodeKeyFile: Boolean(values['opencode-key-file']),
    verifyConnection: Boolean(values.verify),
  })
  console.log(formatPoolSummaryTable(result))
}

const isMain = process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])
if (isMain) {
  main().catch(err => {
    const message = err instanceof Error ? err.message : String(err)
    console.error(`configure-model-pool failed: ${message}`)
    process.exitCode = 1
  })
}
