/**
 * Lower-layer access to the typed `KovoConfig` (C15-1B).
 *
 * `runtimeEnv()` is the ONLY `process.env` reader allowed in `src/server/core/`. Everything else in
 * core / boundary / discovery receives an injected env snapshot or reads `readRuntimeConfig()` —
 * never through its own hand-rolled parser.
 *
 * `readRuntimeConfig()` is rebuilt from the LIVE env on every call (no memoization), so tests that
 * flip `process.env.KOVO_ALLOW_LOCAL_LAB` between cases keep their exact semantics.
 */
import { statSync } from 'node:fs'
import { dirname } from 'node:path'
import {
  buildCanaryRelayConfig,
  buildTier2AttorneyConfig,
  buildEngineRunConfig,
  buildKovoConfig,
  buildKovoVersion,
  buildLicenseKey,
  buildModelEnvBootstrapConfig,
  buildSafetyConfig,
} from './schema.ts'
import type {
  CanaryRelayConfig,
  ConfigEnv,
  Tier2AttorneyConfig,
  EngineRunConfig,
  KovoConfig,
  ModelEnvBootstrapConfig,
  SafetyConfig,
} from './schema.ts'

export {
  buildKovoConfig,
  EnvSecret,
  MODEL_ENV_BOOTSTRAP_KEYS,
  parseKovoVersion,
  TARGET_LOAD_ENV_KEYS,
} from './schema.ts'
export type {
  ConfigEnv,
  Tier2AttorneyConfig,
  EngineRunConfig,
  KovoConfig,
  ModelEnvBootstrapConfig,
  ModelEnvProvider,
  ModelEnvProviderKey,
  ModelProfilePrecedence,
  TargetLoadKnob,
  TargetLoadOverrides,
} from './schema.ts'

/** The live process env, typed read-only. The single sanctioned `process.env` access in core. */
function runtimeEnv(): ConfigEnv {
  return process.env
}

/**
 * The live env snapshot for lower-layer resolvers that take an injectable `env` map (many keys, one
 * parser each, already unit-tested with plain records). Callers default to this instead of touching
 * `process.env` themselves; it returns the LIVE env (not a copy) so per-test env flips keep working.
 */
export function runtimeConfigEnv(): ConfigEnv {
  return runtimeEnv()
}

/** Engine run-control slice from `env`, else the live env (rebuilt per call; no memoization). */
export function readEngineRunConfig(env?: ConfigEnv): Readonly<EngineRunConfig> {
  return buildEngineRunConfig(env ?? runtimeEnv())
}

/** Env model-bootstrap slice from `env`, else the live env (rebuilt per call; secrets stay `EnvSecret`-wrapped). */
export function readModelEnvBootstrapConfig(env?: ConfigEnv): Readonly<ModelEnvBootstrapConfig> {
  return buildModelEnvBootstrapConfig(env ?? runtimeEnv())
}

/**
 * OOB canary relay slice from `env`, else the live env (rebuilt per call). A set `KOVO_CANARY_RELAY_SOCKET` must be
 * a valid absolute AF_UNIX path whose parent directory exists; anything else throws (fail closed, never ignored).
 */
export function readCanaryRelayConfig(env?: ConfigEnv): Readonly<CanaryRelayConfig> {
  const config = buildCanaryRelayConfig(env ?? runtimeEnv())
  if (config.relaySocketPath === null) return config
  const parent = dirname(config.relaySocketPath)
  let isDir: boolean
  try {
    isDir = statSync(parent).isDirectory()
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'unknown'
    const why = `parent directory ${parent} is not accessible (${code})`
    throw new Error(`KOVO_CANARY_RELAY_SOCKET is invalid: ${why}.`, { cause: err })
  }
  if (!isDir)
    throw new Error(`KOVO_CANARY_RELAY_SOCKET is invalid: parent ${parent} is not a directory.`)
  return config
}

/** Tier 2 Judged attorney model slice from `env`, else the live env (rebuilt per call). */
export function readTier2AttorneyConfig(env?: ConfigEnv): Readonly<Tier2AttorneyConfig> {
  return buildTier2AttorneyConfig(env ?? runtimeEnv())
}

/** `KOVO_VERSION` from `env`, else the live env (rebuilt per call); `null` when unset, blank or `dev`. */
export function readKovoVersion(env?: ConfigEnv): string | null {
  return buildKovoVersion(env ?? runtimeEnv())
}

/** `KOVO_LICENSE_KEY` from `env`, else the live env (rebuilt per call); `null` when unset or blank. */
export function readLicenseKeyConfig(env?: ConfigEnv): string | null {
  return buildLicenseKey(env ?? runtimeEnv())
}

/** A fresh frozen `KovoConfig` built from the live runtime env. */
export function readRuntimeConfig(): Readonly<KovoConfig> {
  return buildKovoConfig(runtimeEnv())
}

/** Safety slice from an env snapshot, or (default) the live runtime env. */
export function resolveSafetyConfig(env?: ConfigEnv): Readonly<SafetyConfig> {
  return buildSafetyConfig(env ?? runtimeEnv())
}

/** Process-level local-lab opt-in (`KOVO_ALLOW_LOCAL_LAB=1`), read from `env`, else the live env. */
export function isLocalLabAllowed(env?: ConfigEnv): boolean {
  return resolveSafetyConfig(env).allowLocalLab
}

/**
 * Effective local-lab gate: the grant must request it AND the operator must have opted in.
 * Replaces every `Boolean(grant.allowLocalLab && process.env.KOVO_ALLOW_LOCAL_LAB === '1')`.
 */
export function grantAllowsLocalLab(
  grant: { readonly allowLocalLab?: boolean | null } | null | undefined,
  env?: ConfigEnv,
): boolean {
  return Boolean(grant?.allowLocalLab) && isLocalLabAllowed(env)
}
