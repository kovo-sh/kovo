/**
 * In-memory per-invocation env model bootstrap (C58 M5-2 / M5-6).
 *
 * A first-run agent with only `OPENROUTER_API_KEY` / `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` in its
 * env gets a working model profile WITHOUT persisting the (often ephemeral CI) key: this module is pure — it never
 * touches `$KOVO_DATA_DIR/credentials`, the pin ledger, or SQLite. Only an explicit `kovo model save` persists a key.
 *
 * Env reads go through `readModelEnvBootstrapConfig()` (core/config, G5); precedence is the schema-declared
 * `MODEL_PROFILE_PRECEDENCE`, and every outcome carries telemetry naming which rung won and which env keys it shadowed
 * (key NAMES only, never values).
 */
import { randomUUID } from 'node:crypto'
import { DEFAULT_PROVIDER, providerSettings } from '../../../domain.ts'
import type { ProviderProtocol } from '../../../domain.ts'
import { readModelEnvBootstrapConfig } from '../../core/config/index.ts'
import type {
  ConfigEnv,
  ModelEnvProvider,
  ModelEnvProviderKey,
  ModelProfilePrecedence,
} from '../../core/config/index.ts'
import { resolveProfilePricing } from '../../provider-runtime-policy.ts'
import { redact } from '../../redact.ts'
import type { ResolvedModelProfile } from './model-settings.ts'

/** Wire shape per env provider. `defaultModel: null` means `KOVO_MODEL` is required (no guessed model ids). */
interface EnvProviderWire {
  readonly name: string
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  readonly defaultModel: string | null
}

const ENV_PROVIDER_WIRES: { readonly [P in ModelEnvProvider]: EnvProviderWire } = Object.freeze({
  openrouter: {
    name: 'OpenRouter (env)',
    endpoint: DEFAULT_PROVIDER.endpoint,
    protocol: DEFAULT_PROVIDER.protocol,
    defaultModel: DEFAULT_PROVIDER.model,
  },
  anthropic: {
    name: 'Anthropic (env)',
    endpoint: 'https://api.anthropic.com/v1',
    protocol: 'messages',
    defaultModel: 'claude-sonnet-5-5',
  },
  openai: {
    name: 'OpenAI (env)',
    endpoint: 'https://api.openai.com/v1',
    protocol: 'responses',
    defaultModel: null,
  },
  gemini: {
    name: 'Gemini (env)',
    endpoint: 'https://generativelanguage.googleapis.com/v1beta/openai',
    protocol: 'chat-completions',
    defaultModel: null,
  },
})

/** Envelope telemetry: which precedence rung won and what it shadowed. Never holds a secret value. */
export interface EnvModelBootstrapTelemetry {
  /** Winning rung, or `null` when nothing is configured / the env is invalid. */
  readonly precedence: ModelProfilePrecedence | null
  /** Env key NAMES that are set, highest provider precedence first. */
  readonly envKeysPresent: readonly string[]
  /** Env key NAMES present but not used (lower-precedence providers, or all of them when saved profiles win). */
  readonly envKeysShadowed: readonly string[]
  readonly savedProfileCount: number
  readonly modelOverride: boolean
  readonly persistence: 'saved_store' | 'in_memory_per_invocation' | 'none'
}

export type EnvModelBootstrapInvalidReason =
  | 'model_required'
  | 'model_override_without_key'
  | 'invalid_profile'

export type EnvModelBootstrapOutcome =
  | {
      readonly kind: 'saved_profiles'
      readonly profiles: readonly ResolvedModelProfile[]
      readonly telemetry: EnvModelBootstrapTelemetry
    }
  | {
      readonly kind: 'env_in_memory'
      /** Per-invocation profile; its key lives only in this object (never written to disk or SQLite). */
      readonly profile: ResolvedModelProfile
      readonly provider: ModelEnvProvider
      readonly telemetry: EnvModelBootstrapTelemetry
    }
  | {
      readonly kind: 'invalid_env'
      readonly reason: EnvModelBootstrapInvalidReason
      /** Redacted, value-free detail naming the offending env key(s). */
      readonly detail: string
      readonly telemetry: EnvModelBootstrapTelemetry
    }
  | { readonly kind: 'unconfigured'; readonly telemetry: EnvModelBootstrapTelemetry }

type ProfileBuild =
  | { readonly ok: true; readonly profile: ResolvedModelProfile }
  | { readonly ok: false; readonly reason: EnvModelBootstrapInvalidReason; readonly detail: string }

function buildEnvProfile(entry: ModelEnvProviderKey, modelOverride: string | null): ProfileBuild {
  const wire = ENV_PROVIDER_WIRES[entry.provider]
  const model = modelOverride ?? wire.defaultModel
  if (model === null) {
    return {
      ok: false,
      reason: 'model_required',
      detail: `${entry.envKey} is set but ${entry.provider} has no default model; set KOVO_MODEL.`,
    }
  }
  const pricing = resolveProfilePricing({ model })
  const parsed = providerSettings.safeParse({
    name: wire.name,
    endpoint: wire.endpoint,
    model,
    protocol: wire.protocol,
    key: entry.key.reveal(),
    inputCostPerMtok: pricing.inputCostPerMtok,
    cachedInputCostPerMtok: pricing.cachedInputCostPerMtok,
    outputCostPerMtok: pricing.outputCostPerMtok,
  })
  if (!parsed.success) {
    // Issue paths + messages only: zod never echoes the input here, and `redact` masks any key-shaped residue.
    const issues = parsed.error.issues
      .map(i => `${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('; ')
    return {
      ok: false,
      reason: 'invalid_profile',
      detail: redact(`${entry.envKey} / KOVO_MODEL: ${issues}`),
    }
  }
  return {
    ok: true,
    profile: {
      ...parsed.data,
      id: randomUUID(),
      healthState: 'closed',
      cooldownUntil: null,
      lastError: null,
      failureKind: null,
      failureHard: null,
      failureStatus: null,
    },
  }
}

/**
 * Resolve the model profiles for ONE invocation from the env and the already-loaded saved profiles, following
 * `MODEL_PROFILE_PRECEDENCE`. Pure: no disk, no SQLite, no logging. `env` is a config snapshot (callers pass
 * `runtimeConfigEnv()`); `savedProfiles` are the enabled, credential-resolved saved profiles.
 */
export function resolveInMemoryEnvModelProfile(
  env: ConfigEnv,
  savedProfiles: readonly ResolvedModelProfile[],
): EnvModelBootstrapOutcome {
  const config = readModelEnvBootstrapConfig(env)
  const envKeysPresent = config.providerKeys.map(k => k.envKey)
  const [selected] = config.providerKeys
  const telemetryFor = (
    precedence: ModelProfilePrecedence | null,
    persistence: EnvModelBootstrapTelemetry['persistence'],
    used: string | null,
  ): EnvModelBootstrapTelemetry =>
    Object.freeze({
      precedence,
      envKeysPresent,
      envKeysShadowed: envKeysPresent.filter(k => k !== used),
      savedProfileCount: savedProfiles.length,
      modelOverride: config.modelOverride !== null,
      persistence,
    })

  if (selected === undefined) {
    if (config.modelOverride !== null) {
      return {
        kind: 'invalid_env',
        reason: 'model_override_without_key',
        detail: 'KOVO_MODEL is set but no provider API key env var is present.',
        telemetry: telemetryFor(null, 'none', null),
      }
    }
    if (savedProfiles.length > 0) {
      return {
        kind: 'saved_profiles',
        profiles: savedProfiles,
        telemetry: telemetryFor('saved_default', 'saved_store', null),
      }
    }
    return { kind: 'unconfigured', telemetry: telemetryFor(null, 'none', null) }
  }

  const envWins = config.modelOverride !== null || savedProfiles.length === 0
  if (!envWins) {
    return {
      kind: 'saved_profiles',
      profiles: savedProfiles,
      telemetry: telemetryFor('saved_default', 'saved_store', null),
    }
  }
  const precedence: ModelProfilePrecedence =
    config.modelOverride !== null ? 'env_override' : 'env_bootstrap'
  const built = buildEnvProfile(selected, config.modelOverride)
  if (!built.ok) {
    return {
      kind: 'invalid_env',
      reason: built.reason,
      detail: built.detail,
      telemetry: telemetryFor(null, 'none', null),
    }
  }
  return {
    kind: 'env_in_memory',
    profile: built.profile,
    provider: selected.provider,
    telemetry: telemetryFor(precedence, 'in_memory_per_invocation', selected.envKey),
  }
}
