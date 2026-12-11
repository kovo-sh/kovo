import { type CliBridgeProviderName } from '../runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import {
  codeAuditorBackendSettings,
  type CodeAuditorBackendSettings,
} from '../../shared/code-auditor-settings.ts'
import type { Store } from '../store.ts'
import { readStoreSetting } from '../storage/repos/telemetry-settings.ts'

export type CodeAuditorEscalation = 'all' | 'selective'

export type CodeAuditorBackendConfig =
  | { readonly kind: 'default' }
  | {
      readonly kind: 'profile'
      /** Model profile id or (unique) name. */
      readonly profileId: string
      readonly escalation?: CodeAuditorEscalation
    }
  | {
      readonly kind: 'cli_bridge'
      readonly provider: CliBridgeProviderName
      readonly model?: string
      /** `unix:///abs/socket` or `http://127.0.0.1:<port>` (never leaves this module's client). */
      readonly bridgeAddr: string
      readonly tokenFile?: string
      readonly escalation?: CodeAuditorEscalation
    }

export const DEFAULT_CODE_AUDITOR_BACKEND: CodeAuditorBackendConfig = Object.freeze({
  kind: 'default',
})

const armedBackends = new Map<string, CodeAuditorBackendConfig>()

/** Arm a run's auditor backend before it starts (a `default` config clears any arming). */
export function armRunCodeAuditorBackend(runId: string, config: CodeAuditorBackendConfig): void {
  if (config.kind === 'default') armedBackends.delete(runId)
  else armedBackends.set(runId, config)
}

export function disarmRunCodeAuditorBackend(runId: string): void {
  armedBackends.delete(runId)
}

export const armedRunCodeAuditorBackend = (runId: string): CodeAuditorBackendConfig =>
  armedBackends.get(runId) ?? DEFAULT_CODE_AUDITOR_BACKEND

/** Store key of the Settings → Code Auditor backend choice (written by `app/rpc/models.ts`). */
export const CODE_AUDITOR_BACKEND_SETTING = 'code_auditor_backend'

export type CodeAuditorBackendSettingRead =
  | { readonly status: 'absent' }
  | { readonly status: 'invalid' }
  | { readonly status: 'set'; readonly settings: CodeAuditorBackendSettings }

/** The ONE typed accessor of the saved setting (Settings UI + run start); corrupt JSON / schema drift => `invalid`. */
export function readCodeAuditorBackendSetting(storage: Store): CodeAuditorBackendSettingRead {
  const raw = readStoreSetting(storage, CODE_AUDITOR_BACKEND_SETTING)
  if (raw === null) return { status: 'absent' }
  let json: unknown
  try {
    json = JSON.parse(raw)
  } catch {
    return { status: 'invalid' } // corrupt JSON is reported exactly like a schema mismatch.
  }
  const parsed = codeAuditorBackendSettings.safeParse(json)
  return parsed.success ? { status: 'set', settings: parsed.data } : { status: 'invalid' }
}

/** The run backend a saved setting selects (empty CLI model => the CLI's own default; the token stays in env). */
export function codeAuditorBackendFromSettings(
  settings: CodeAuditorBackendSettings,
): CodeAuditorBackendConfig {
  switch (settings.kind) {
    case 'default':
      return DEFAULT_CODE_AUDITOR_BACKEND
    case 'profile':
      return { kind: 'profile', profileId: settings.profileId, escalation: settings.escalation }
    case 'cli_bridge':
      return {
        kind: 'cli_bridge',
        provider: settings.provider,
        bridgeAddr: settings.bridgeAddr,
        escalation: settings.escalation,
        ...(settings.model ? { model: settings.model } : {}),
      }
  }
}

/**
 * Run start: arm the run's backend from the saved setting unless the run already carries an explicit arming (the CLI's
 * `--auditor-*` flags, armed before the engine starts, win). Absent / `default` => the default backend, no arming;
 * an invalid stored value => the default plus a structured `code_auditor.backend_setting_invalid` event.
 */
export function armRunCodeAuditorBackendFromSetting(
  storage: Store,
  runId: string,
): CodeAuditorBackendConfig {
  if (armedBackends.has(runId)) return armedRunCodeAuditorBackend(runId)
  const read = readCodeAuditorBackendSetting(storage)
  if (read.status === 'invalid') {
    storage.event(
      runId,
      'code_auditor.backend_setting_invalid',
      'The saved Code Auditor backend setting is invalid; this run uses the default backend.',
      { setting: CODE_AUDITOR_BACKEND_SETTING, fallback: DEFAULT_CODE_AUDITOR_BACKEND.kind },
    )
    return DEFAULT_CODE_AUDITOR_BACKEND
  }
  if (read.status === 'absent') return DEFAULT_CODE_AUDITOR_BACKEND
  const config = codeAuditorBackendFromSettings(read.settings)
  armRunCodeAuditorBackend(runId, config)
  return config
}

/** The enabled profile an operator named (exact id first, then a unique name); throws when absent or ambiguous. */
export function resolveAuditorProfile(
  profiles: readonly ResolvedModelProfile[],
  idOrName: string,
): ResolvedModelProfile {
  const enabled = profiles.filter(p => p.enabled)
  const byId = enabled.find(p => p.id === idOrName)
  if (byId) return byId
  const byName = enabled.filter(p => p.name === idOrName)
  if (byName.length === 1) return byName[0]!
  throw new Error(
    byName.length > 1
      ? 'auditor profile name is ambiguous; pass the profile id instead'
      : 'auditor profile not found among the enabled model profiles',
  )
}

/** Fixed, secret-free run-start failure (never the bridge address, socket path or token). */
export const CLI_BRIDGE_AUDITOR_UNSUPPORTED =
  'The CLI bridge Code Auditor backend is not supported by the current engine; choose Default or a model profile ' +
  '(Settings -> Code Auditor backend, or --auditor-profile) and start the run again.'

/**
 * The run's profile list for its armed auditor backend (the ONE run-start check over every backend kind): identity
 * for `default`; for `profile`, the auditor profile becomes the ONLY reasoning profile (other reasoning profiles are
 * disabled for this run) and an unresolvable profile throws; `cli_bridge` has no engine consumer, so it fails the run
 * start instead of silently running on the default backend.
 */
export function splitCodeAuditorProfiles(
  profiles: readonly ResolvedModelProfile[],
  config: CodeAuditorBackendConfig,
): readonly ResolvedModelProfile[] {
  switch (config.kind) {
    case 'default':
      return profiles
    case 'cli_bridge':
      throw new Error(CLI_BRIDGE_AUDITOR_UNSUPPORTED)
    case 'profile': {
      const target = resolveAuditorProfile(profiles, config.profileId)
      return profiles.map(p =>
        p.id === target.id
          ? { ...p, roleAffinity: 'reasoning' as const }
          : p.roleAffinity === 'reasoning'
            ? { ...p, enabled: false }
            : p,
      )
    }
  }
}
