#!/usr/bin/env node
// @keep-rare: provider pool setup during worker onboarding and key changes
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
 * Runs that use these tiers must register `scripts/lib/benchmark-provider-hooks.ts`.
 *
 * Security invariant: NEVER prints, logs, or interpolates any API key value.
 */
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  listModelProfiles,
  normalizeModelEndpoint,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import type { PublicModelProfile } from '../src/domain.ts'

export type PoolPresetKey = 'morph' | 'opencode' | 'vercel-muse-ember' | 'vercel-ergo'

export interface PoolTierPreset {
  readonly idKey: PoolPresetKey
  readonly tier: 'Primary' | 'Fallback 1' | 'Filter-only'
  readonly name: string
  readonly endpoint: string
  readonly model: string
  readonly protocol: 'chat-completions'
  readonly priority: number
  /**
   * Required, provider-attested window (tokens). Never omitted: an absent window falls back to the 32K
   * unknown-model floor, which checkpoint-resets a 1M-context model every few turns. Always written on re-provision,
   * so stale rows are upgraded in place.
   */
  readonly contextWindow: number
  readonly thinkingLevel: 'medium'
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
    thinkingLevel: 'medium',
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
    thinkingLevel: 'medium',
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
    thinkingLevel: 'medium',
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
    thinkingLevel: 'medium',
    // cache_write $1.25/M equals the policy's derived 1.25x input rate, so no explicit cache-write field is stored.
    inputCostPerMtok: 1.0,
    cachedInputCostPerMtok: 0.03,
    outputCostPerMtok: 3.0,
  },
]

/** Explicitly requested Vercel AI Gateway key: the env variable's value (read by the CLI) or an owner-only file. */
export type VercelKeySource =
  | { readonly kind: 'env'; readonly value: string }
  | { readonly kind: 'file'; readonly path: string }

export interface ConfigureModelPoolOptions {
  dataDir: string
  morphKeyFile?: string
  opencodeKeyFile?: string
  /** When true, require missing explicit key files to throw instead of skipping. */
  strictMorphKeyFile?: boolean
  strictOpencodeKeyFile?: boolean
  /** Absent: the Vercel AI Gateway presets are skipped. A requested source must yield a valid key (fail fast). */
  vercelKey?: VercelKeySource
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

function readOwnerOnlyKeyFile(filePath: string, label: string): string {
  const resolved = expandHome(filePath)
  const st = lstatSync(resolved)
  if (st.isSymbolicLink()) {
    throw new Error(`${label} key file must not be a symbolic link.`)
  }
  if (!st.isFile()) {
    throw new Error(`${label} key path must be a regular file.`)
  }
  if ((st.mode & 0o077) !== 0) {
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

function resolveVercelKey(source: VercelKeySource): string {
  switch (source.kind) {
    case 'env':
      return validateApiKey(source.value.trim(), VERCEL_AI_GATEWAY_KEY_ENV)
    case 'file':
      return readOwnerOnlyKeyFile(source.path, 'Vercel AI Gateway')
    default:
      return assertNeverKeySource(source)
  }
}

function assertNeverKeySource(source: never): never {
  throw new Error(`unknown Vercel key source: ${JSON.stringify(source)}`)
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
      const vercelKey = resolveVercelKey(options.vercelKey)
      for (const preset of VERCEL_GATEWAY_PRESETS) {
        upserted.push(await upsertPreset(storage, preset, vercelKey, options))
      }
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

/** `--vercel` reads the key from the environment (never echoed); `--vercel-key-file` from an owner-only file. */
function vercelKeySourceFromCli(envFlag: boolean | undefined, keyFile: string | undefined): VercelKeySource | undefined {
  if (envFlag && keyFile !== undefined) {
    throw new Error('--vercel and --vercel-key-file are mutually exclusive.')
  }
  if (keyFile !== undefined) return { kind: 'file', path: keyFile }
  if (!envFlag) return undefined
  const value = process.env[VERCEL_AI_GATEWAY_KEY_ENV] ?? ''
  if (value.trim() === '') {
    throw new Error(`--vercel requires ${VERCEL_AI_GATEWAY_KEY_ENV} to be set and non-empty.`)
  }
  return { kind: 'env', value }
}

async function main() {
  const { values } = parseArgs({
    options: {
      'data-dir': { type: 'string' },
      'morph-key-file': { type: 'string' },
      'opencode-key-file': { type: 'string' },
      vercel: { type: 'boolean', default: false },
      'vercel-key-file': { type: 'string' },
      verify: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  })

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
      '  --verify                   Run live connection test before saving each profile',
      '  -h, --help                 Show this help message',
    ].join('\n'))
    return
  }

  const dataDir = values['data-dir'] ?? process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data')
  const vercelKey = vercelKeySourceFromCli(values.vercel, values['vercel-key-file'])
  // A Vercel flag alone is standalone: the default Morph / OpenCode key files are only read when explicitly passed.
  const defaultTiers = vercelKey === undefined
  const fixtureKey = (file: string) => (defaultTiers ? join(homedir(), '.config', 'guardian-fixtures', file) : undefined)
  const morphKeyFile = values['morph-key-file'] ?? fixtureKey('morph.key')
  const opencodeKeyFile = values['opencode-key-file'] ?? fixtureKey('opencode-go.key')

  const result = await configureModelPool({
    dataDir,
    ...(morphKeyFile === undefined ? {} : { morphKeyFile }),
    ...(opencodeKeyFile === undefined ? {} : { opencodeKeyFile }),
    ...(vercelKey === undefined ? {} : { vercelKey }),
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
