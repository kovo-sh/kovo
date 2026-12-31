/**
 * Single typed `KovoConfig` schema (C15-1B).
 *
 * One declarative registry of every host env key this layer understands, one set of canonical
 * parsers, and one pure `buildKovoConfig(env)` that turns an env snapshot into a deeply frozen,
 * typed config. Lower layers never hand-roll `=== '1'` / `['1','true','on','yes']` parsers; they
 * read through `src/server/core/config` (see `index.ts`) or receive an injected config.
 *
 * ZERO-FEATURE-FLAGS: `ConfigKeyKind` deliberately has NO `'pipeline'` member. Pipeline / stage
 * toggles are not configuration — certify a stage on an integration branch and merge it ON as the
 * only path. Registering a key with any other kind fails to compile (`satisfies` below).
 */

import { isAbsolute, resolve } from 'node:path'
import { namesAnthropicModel } from '../../../shared/anthropic-model.ts'
import { KOVO_PATH_ENV_KEYS, resolveKovoDataDir } from './kovo-paths.ts'
import { unixSocketPathOverflow } from './unix-socket-path.ts'

/** The only legal config key kinds. Adding `'pipeline'` here is forbidden by AGENTS.md. */
export type ConfigKeyKind = 'operational' | 'safety'

/** Read-only env snapshot (compatible with `process.env` and plain test records). */
export type ConfigEnv = Readonly<Record<string, string | undefined>>

interface ConfigKeyDescriptor {
  readonly env: string
  readonly kind: ConfigKeyKind
  readonly summary: string
}

/** LLM cassette env names (authoritative; `buildEngineRunConfig` reads them). */
export const CASSETTE_RECORD_ENV = 'KOVO_LLM_CASSETTE_RECORD'
export const CASSETTE_PLAYBACK_ENV = 'KOVO_LLM_CASSETTE_PLAYBACK'

/** Target-load knob env names (authoritative; re-exported by `target-load-policy.ts`). */
export const TARGET_LOAD_ENV_KEYS = Object.freeze({
  loopbackOriginMaxInFlight: 'KOVO_BROKER_LOOPBACK_IN_FLIGHT',
  externalApexMaxRps: 'KOVO_EXTERNAL_APEX_MAX_RPS',
  externalIpMaxRps: 'KOVO_EXTERNAL_IP_MAX_RPS',
  externalIpMaxInFlight: 'KOVO_EXTERNAL_IP_MAX_IN_FLIGHT',
  phase0OriginConcurrency: 'KOVO_PHASE0_ORIGIN_CONCURRENCY',
  phase0BrowserConcurrency: 'KOVO_PHASE0_BROWSER_CONCURRENCY',
  baselineCaptureConcurrency: 'KOVO_BASELINE_CAPTURE_CONCURRENCY',
  phaseBConcurrency: 'KOVO_PHASE_B_CONCURRENCY',
  workerConcurrency: 'KOVO_WORKER_CONCURRENCY',
} as const)

export type TargetLoadKnob = keyof typeof TARGET_LOAD_ENV_KEYS

const TARGET_LOAD_DESCRIPTORS = Object.fromEntries(
  Object.entries(TARGET_LOAD_ENV_KEYS).map(([knob, env]) => [
    knob,
    {
      env,
      kind: 'operational',
      summary: `Target-load knob \`${knob}\` (clamped by target-load-policy).`,
    },
  ]),
) as { readonly [K in TargetLoadKnob]: ConfigKeyDescriptor }

/**
 * LLM runtime budget env names (C22; authoritative; read by `core/budgets/run-safety-budgets-llm.ts`).
 * All operational tuning knobs clamped to finite physical ceilings — never pipeline forks.
 */
export const LLM_RUNTIME_ENV_KEYS = Object.freeze({
  promptMaxChars: 'KOVO_PROMPT_MAX_CHARS',
  toolOutputMaxBytes: 'KOVO_TOOL_OUTPUT_MAX_BYTES',
  sandboxReplConcurrency: 'KOVO_SANDBOX_REPL_CONCURRENCY',
  hostComputeConcurrency: 'KOVO_HOST_COMPUTE_CONCURRENCY',
} as const)

export type LlmRuntimeKnob = keyof typeof LLM_RUNTIME_ENV_KEYS

const LLM_RUNTIME_DESCRIPTORS = Object.fromEntries(
  Object.entries(LLM_RUNTIME_ENV_KEYS).map(([knob, env]) => [
    knob,
    {
      env,
      kind: 'operational',
      summary: `LLM runtime budget \`${knob}\` (positive int; clamped by run-safety-budgets-llm).`,
    },
  ]),
) as { readonly [K in LlmRuntimeKnob]: ConfigKeyDescriptor }

/**
 * Provider API-key env names for the in-memory per-invocation model bootstrap (C58 M5). Declaration order IS the
 * provider precedence when several keys are set (`MODEL_ENV_PROVIDER_PRECEDENCE`). Values are secrets: the built
 * config wraps them in `EnvSecret` so they never serialize or inspect, and nothing here ever writes them to disk.
 */
export const MODEL_ENV_BOOTSTRAP_KEYS = Object.freeze({
  openrouter: 'OPENROUTER_API_KEY',
  anthropic: 'ANTHROPIC_API_KEY',
  openai: 'OPENAI_API_KEY',
  gemini: 'GEMINI_API_KEY',
} as const)

export type ModelEnvProvider = keyof typeof MODEL_ENV_BOOTSTRAP_KEYS

export const MODEL_ENV_PROVIDER_PRECEDENCE: readonly ModelEnvProvider[] = Object.freeze(
  Object.keys(MODEL_ENV_BOOTSTRAP_KEYS) as ModelEnvProvider[],
)

/** Optional model-id override env name for the env bootstrap (also selects env over saved profiles). */
export const MODEL_OVERRIDE_ENV = 'KOVO_MODEL'

/**
 * Schema-declared model-profile precedence, highest first (C58 M5-2):
 *  1. `env_override`  — `KOVO_MODEL` set AND a provider key present: the operator explicitly asked for an env model.
 *  2. `saved_default` — enabled saved profiles (`kovo model save`) win over ambient CI keys.
 *  3. `env_bootstrap` — no saved profile: build an in-memory per-invocation profile from the first provider key.
 */
export type ModelProfilePrecedence = 'env_override' | 'saved_default' | 'env_bootstrap'

const MODEL_ENV_DESCRIPTORS = Object.fromEntries(
  Object.entries(MODEL_ENV_BOOTSTRAP_KEYS).map(([provider, env]) => [
    `${provider}ApiKey`,
    {
      env,
      kind: 'safety',
      summary: `\`${provider}\` API key for the in-memory per-invocation model bootstrap (never persisted).`,
    },
  ]),
) as { readonly [K in ModelEnvProvider as `${K}ApiKey`]: ConfigKeyDescriptor }

/** Declarative registry of every host env key this layer owns (`buildKovoConfig` + budget resolvers). */
export const KOVO_CONFIG_KEYS = Object.freeze({
  allowLocalLab: {
    env: 'KOVO_ALLOW_LOCAL_LAB',
    kind: 'safety',
    summary:
      'Operator opt-in for http / loopback / private local-lab targets (exactly "1"; fail-closed).',
  },
  allowLoopbackSlackWebhook: {
    env: 'KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK',
    kind: 'safety',
    summary: 'Test servers only: accept an http loopback Slack webhook (exactly "1"; fail-closed).',
  },
  allowedPorts: {
    env: 'KOVO_ALLOWED_PORTS',
    kind: 'safety',
    summary: 'Comma-separated operator-approved non-default ports.',
  },
  dataDir: {
    env: KOVO_PATH_ENV_KEYS.dataDir,
    kind: 'safety',
    summary:
      'Kovo data directory (credentials, sqlite); default resolved by core/config/kovo-paths.ts.',
  },
  pathProfile: {
    env: KOVO_PATH_ENV_KEYS.pathProfile,
    kind: 'operational',
    summary:
      'Directory-layout profile: "product" (XDG, default) or "operator" (~/guardian-data, ~/.config/kovo).',
  },
  stateDir: {
    env: KOVO_PATH_ENV_KEYS.stateDir,
    kind: 'operational',
    summary: 'Absolute durable host-state dir (kill switch, bootstrap URL, ledgers).',
  },
  cacheDir: {
    env: KOVO_PATH_ENV_KEYS.cacheDir,
    kind: 'operational',
    summary: 'Absolute disposable cache dir (repo-exec cache, scratch parent).',
  },
  tmpDir: {
    env: KOVO_PATH_ENV_KEYS.tmpDir,
    kind: 'operational',
    summary: 'Absolute disk-backed scratch dir; defaults to <cacheDir>/tmp.',
  },
  labStateDir: {
    env: KOVO_PATH_ENV_KEYS.labStateDir,
    kind: 'safety',
    summary: 'Absolute lab crash-recovery record dir; defaults to <stateDir>/lab-state.',
  },
  dockerHost: {
    env: 'DOCKER_HOST',
    kind: 'safety',
    summary: 'Docker daemon endpoint; tcp/http(s) endpoints are unconditionally egress-denied.',
  },
  canaryRelaySocket: {
    env: 'KOVO_CANARY_RELAY_SOCKET',
    kind: 'safety',
    summary:
      'Absolute host AF_UNIX path the OOB canary broker serves as the attested relay source class (fail-closed).',
  },
  ...TARGET_LOAD_DESCRIPTORS,
  ...LLM_RUNTIME_DESCRIPTORS,
  ...MODEL_ENV_DESCRIPTORS,
  modelOverride: {
    env: MODEL_OVERRIDE_ENV,
    kind: 'operational',
    summary:
      'Model id for the env model bootstrap; with a provider key set it takes precedence over saved profiles.',
  },
  llmTurnTimeoutMs: {
    env: 'KOVO_LLM_TURN_TIMEOUT_MS',
    kind: 'operational',
    summary:
      'Per-turn LLM provider total timeout in ms (positive finite; clamped by resolveLlmTurnTimeoutBudgets; else provider policy).',
  },
  llmCassettePlayback: {
    env: CASSETTE_PLAYBACK_ENV,
    kind: 'operational',
    summary:
      'Retired in-process cassette playback: fails fast when set (replay over SSE via Synth-LLM replayCassettePolicy).',
  },
  llmCassetteRecord: {
    env: CASSETTE_RECORD_ENV,
    kind: 'operational',
    summary: 'LLM cassette file to record live turns into.',
  },
  tier2AttorneyProfile: {
    env: 'KOVO_TIER2_ATTORNEY_PROFILE',
    kind: 'operational',
    summary:
      "Tier 2 Judged attorney model: a saved model profile id (any provider family), unset = the run's tactical pool, `off` = skip.",
  },
  kovoVersion: {
    env: 'KOVO_VERSION',
    kind: 'operational',
    summary: 'Version label of a packaged Kovo build (the image build arg); "dev" means unknown.',
  },
  licenseKey: {
    env: 'KOVO_LICENSE_KEY',
    kind: 'operational',
    summary: 'Kovo Pro license key; Settings → License can store one instead.',
  },
} as const satisfies Record<string, ConfigKeyDescriptor>)

export interface SafetyConfig {
  readonly allowLocalLab: boolean
  /** Test servers only: an `http://127.0.0.1` / `http://localhost` Slack webhook is accepted. */
  readonly allowLoopbackSlackWebhook: boolean
  readonly allowedPorts: readonly number[]
  /** Absolute data dir (`KOVO_DATA_DIR`, else the `kovo-paths.ts` profile default). */
  readonly dataDir: string
  /** Trimmed `DOCKER_HOST`, `null` when unset/blank (egress denylist input). */
  readonly dockerHost: string | null
}

/**
 * One parsed target-load knob: a finite number, `null` when the key is SET but blank / unparseable,
 * or absent when the key is unset. `null` vs absent matters for `KOVO_PHASE_B_CONCURRENCY`, whose
 * presence (even invalid) blocks the `KOVO_WORKER_CONCURRENCY` fallback. Clamping and defaults
 * stay in `target-load-policy.ts`, which reads ONLY this map (no env parsing of its own).
 */
export type TargetLoadOverrides = Readonly<Partial<Record<TargetLoadKnob, number | null>>>

interface OperationalConfig {
  readonly targetLoad: TargetLoadOverrides
}

export interface KovoConfig {
  readonly safety: SafetyConfig
  readonly operational: OperationalConfig
}

/**
 * Engine run-control slice (C15 G5). Built separately from `KovoConfig` so the frozen app-level shape
 * stays pinned; engine callers read it through `readEngineRunConfig()` in `index.ts`.
 */
export interface EngineRunConfig {
  /** Positive finite `KOVO_LLM_TURN_TIMEOUT_MS`, else `undefined` (bounded by `resolveLlmTurnTimeoutBudgets`). */
  readonly llmTurnTimeoutMs: number | undefined
  /** Trimmed playback path, or `''` when unset. */
  readonly llmCassettePlaybackPath: string
  /** Trimmed record path, or `''` when unset OR when playback is active (playback wins). */
  readonly llmCassetteRecordPath: string
}

/**
 * OOB canary relay slice. Built separately from `KovoConfig` so the frozen app-level shape stays pinned; the run
 * lifecycle reads it through `readCanaryRelayConfig()` in `index.ts`.
 */
export interface CanaryRelayConfig {
  /** Validated absolute `KOVO_CANARY_RELAY_SOCKET`, or `null` when unset / empty. */
  readonly relaySocketPath: string | null
}

/**
 * A secret env value that never leaks through `JSON.stringify`, `String()`, template literals, or `util.inspect`.
 * Only `reveal()` returns the raw value, so a caller must ask for it explicitly at the single use site.
 */
export class EnvSecret {
  readonly #value: string
  constructor(value: string) {
    this.#value = value
    Object.freeze(this)
  }
  reveal(): string {
    return this.#value
  }
  toJSON(): string {
    return '[redacted]'
  }
  toString(): string {
    return '[redacted]'
  }
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return 'EnvSecret [redacted]'
  }
}

/** One present provider key, in `MODEL_ENV_PROVIDER_PRECEDENCE` order. */
export interface ModelEnvProviderKey {
  readonly provider: ModelEnvProvider
  readonly envKey: (typeof MODEL_ENV_BOOTSTRAP_KEYS)[ModelEnvProvider]
  readonly key: EnvSecret
}

/** Env model-bootstrap slice (C58 M5); read through `readModelEnvBootstrapConfig()` in `index.ts`. */
export interface ModelEnvBootstrapConfig {
  /** Provider keys that are set to a non-blank value, highest precedence first. */
  readonly providerKeys: readonly ModelEnvProviderKey[]
  /** Trimmed `KOVO_MODEL`, `null` when unset/blank. */
  readonly modelOverride: string | null
}

// ---------------------------------------------------------------------------
// Canonical parsers (module-internal; lower layers consume the built `KovoConfig`)
// ---------------------------------------------------------------------------

/** Canonical safety opt-in: exactly `'1'`. Fail-closed — `'true'`, `'yes'`, `' 1'` stay OFF. */
function parseSafetyFlag(raw: string | undefined): boolean {
  return raw === '1'
}

/** Comma-separated TCP ports; keeps only integers in `[1, 65535]`. */
function parsePortList(raw: string | undefined): number[] {
  if (!raw) return []
  const out: number[] = []
  for (const part of raw.split(',')) {
    const n = Number(part.trim())
    if (Number.isInteger(n) && n > 0 && n <= 65535) out.push(n)
  }
  return out
}

/**
 * Phase-0 lanes keep their legacy leading-integer parse (`'3abc'` → 3, `'1e1'` → 1); every other
 * knob uses `Number` (`'1e1'` → 10, `'3abc'` → invalid). Frozen by `tests/target-load-lane-policy.test.ts`.
 */
const LEADING_INT_KNOBS: Partial<Record<TargetLoadKnob, true>> = {
  phase0OriginConcurrency: true,
  phase0BrowserConcurrency: true,
}

function parseTargetLoadKnob(knob: TargetLoadKnob, raw: string): number | null {
  const trimmed = raw.trim()
  if (trimmed === '') return null
  const parsed = Object.hasOwn(LEADING_INT_KNOBS, knob)
    ? Number.parseInt(trimmed, 10)
    : Number(trimmed)
  return Number.isFinite(parsed) ? parsed : null
}

/** Positive finite number (`Number` semantics: `' 5 '` → 5, `''` / `'0'` / `'abc'` → `undefined`). */
function parsePositiveNumber(raw: string | undefined): number | undefined {
  const n = Number(raw)
  return Number.isFinite(n) && n > 0 ? n : undefined
}

/** A version label, trimmed; `null` when it is blank, not a string, or the Docker build default `dev`. */
export function parseKovoVersion(raw: unknown): string | null {
  const version = typeof raw === 'string' ? raw.trim() : ''
  return version === '' || version.toLowerCase() === 'dev' ? null : version
}

/**
 * Fail-closed AF_UNIX socket path: absolute, already normalized (no `..`, `//`, or trailing `/`), NUL-free, and
 * within `sun_path`. Throws naming the env key; never silently drops a set-but-invalid value.
 */
function parseUnixSocketPath(envKey: string, raw: string): string {
  const reject = (why: string): never => {
    throw new Error(`${envKey} is invalid: ${why}.`)
  }
  if (raw.includes('\0')) reject('it contains a NUL byte')
  if (!isAbsolute(raw)) reject('it must be an absolute path')
  if (resolve(raw) !== raw) reject('it must be a normalized path (no "..", "//", or trailing "/")')
  const over = unixSocketPathOverflow(raw)
  if (over) reject(`it is ${over.bytes} bytes; AF_UNIX sun_path allows at most ${over.maxBytes}`)
  return raw
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/** Parse only the engine run-control slice. */
export function buildEngineRunConfig(env: ConfigEnv): Readonly<EngineRunConfig> {
  const playback = env[KOVO_CONFIG_KEYS.llmCassettePlayback.env]?.trim() || ''
  const record = playback ? '' : env[KOVO_CONFIG_KEYS.llmCassetteRecord.env]?.trim() || ''
  return Object.freeze({
    llmTurnTimeoutMs: parsePositiveNumber(env[KOVO_CONFIG_KEYS.llmTurnTimeoutMs.env]),
    llmCassettePlaybackPath: playback,
    llmCassetteRecordPath: record,
  })
}

/** Parse only the safety slice (hot-path friendly: touches five keys). */
export function buildSafetyConfig(env: ConfigEnv): Readonly<SafetyConfig> {
  return Object.freeze({
    allowLocalLab: parseSafetyFlag(env[KOVO_CONFIG_KEYS.allowLocalLab.env]),
    allowLoopbackSlackWebhook: parseSafetyFlag(env[KOVO_CONFIG_KEYS.allowLoopbackSlackWebhook.env]),
    allowedPorts: Object.freeze(parsePortList(env[KOVO_CONFIG_KEYS.allowedPorts.env])),
    dataDir: resolveKovoDataDir(env),
    dockerHost: env[KOVO_CONFIG_KEYS.dockerHost.env]?.trim() || null,
  })
}

function buildTargetLoadOverrides(env: ConfigEnv): TargetLoadOverrides {
  const overrides = new Map<TargetLoadKnob, number | null>()
  for (const knob of Object.keys(TARGET_LOAD_ENV_KEYS) as TargetLoadKnob[]) {
    const raw = env[TARGET_LOAD_ENV_KEYS[knob]]
    if (raw !== undefined) overrides.set(knob, parseTargetLoadKnob(knob, raw))
  }
  return Object.freeze(Object.fromEntries(overrides))
}

/** Parse only the OOB canary relay slice (pure path validation; `index.ts` checks the parent directory). */
export function buildCanaryRelayConfig(env: ConfigEnv): Readonly<CanaryRelayConfig> {
  const key = KOVO_CONFIG_KEYS.canaryRelaySocket.env
  const raw = env[key]
  return Object.freeze({
    relaySocketPath: raw === undefined || raw === '' ? null : parseUnixSocketPath(key, raw),
  })
}

/**
 * Which model the Tier 2 Judged Defense-Attorney runs on (run close, before teardown). Unset / blank serves it from the
 * run's own tactical model pool; a profile id pins one saved model profile; `off` skips the pass (every open lead stays Tier 3 Suspected, recorded as such).
 */
export type Tier2AttorneyConfig =
  | { readonly kind: 'run_pool' }
  | { readonly kind: 'profile'; readonly profileId: string }
  | { readonly kind: 'off' }

/** Stable error code for the permanent Flash-only Tier 2 Judged policy (never an Anthropic attorney). */
export const TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN = 'TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN'

/**
 * Fail closed when a Tier 2 attorney identifier (profile id, model id, or endpoint) names an Anthropic model or
 * provider: the Defense-Attorney pass permanently runs on DeepSeek Flash.
 */
export function assertTier2AttorneyNotAnthropic(
  subject: string,
  ...identifiers: readonly string[]
): void {
  const hit = identifiers.find(namesAnthropicModel)
  if (hit === undefined) return
  throw new Error(
    `${TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN}: ${KOVO_CONFIG_KEYS.tier2AttorneyProfile.env} resolves ${subject} ` +
      `"${hit}" to an Anthropic model/provider; Tier 2 Judged runs on DeepSeek Flash only.`,
  )
}

/** Parse only the Tier 2 Judged attorney slice. */
export function buildTier2AttorneyConfig(env: ConfigEnv): Readonly<Tier2AttorneyConfig> {
  const raw = env[KOVO_CONFIG_KEYS.tier2AttorneyProfile.env]?.trim()
  if (!raw) return Object.freeze({ kind: 'run_pool' })
  if (raw === 'off') return Object.freeze({ kind: 'off' })
  assertTier2AttorneyNotAnthropic('profile id', raw)
  return Object.freeze({ kind: 'profile', profileId: raw })
}

/** Parse only the build's own version label (`KOVO_VERSION`); `null` when unknown. */
export function buildKovoVersion(env: ConfigEnv): string | null {
  return parseKovoVersion(env[KOVO_CONFIG_KEYS.kovoVersion.env])
}

/** The Kovo Pro license key text (`KOVO_LICENSE_KEY`); `null` when unset or blank. `license.ts` verifies it. */
export function buildLicenseKey(env: ConfigEnv): string | null {
  return env[KOVO_CONFIG_KEYS.licenseKey.env]?.trim() || null
}

/** Pure: env snapshot → deeply frozen, typed `KovoConfig`. Never reads `process.env` itself. */
export function buildKovoConfig(env: ConfigEnv): Readonly<KovoConfig> {
  return Object.freeze({
    safety: buildSafetyConfig(env),
    operational: Object.freeze({ targetLoad: buildTargetLoadOverrides(env) }),
  })
}

/** Parse only the env model-bootstrap slice. Secrets stay wrapped in `EnvSecret`; nothing is persisted. */
export function buildModelEnvBootstrapConfig(env: ConfigEnv): Readonly<ModelEnvBootstrapConfig> {
  const providerKeys: ModelEnvProviderKey[] = []
  for (const provider of MODEL_ENV_PROVIDER_PRECEDENCE) {
    const envKey = MODEL_ENV_BOOTSTRAP_KEYS[provider]
    const raw = env[envKey]?.trim()
    if (raw) providerKeys.push(Object.freeze({ provider, envKey, key: new EnvSecret(raw) }))
  }
  return Object.freeze({
    providerKeys: Object.freeze(providerKeys),
    modelOverride: env[KOVO_CONFIG_KEYS.modelOverride.env]?.trim() || null,
  })
}
