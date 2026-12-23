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

/** The run backend a saved setting selects. */
export function codeAuditorBackendFromSettings(
  settings: CodeAuditorBackendSettings,
): CodeAuditorBackendConfig {
  switch (settings.kind) {
    case 'default':
      return DEFAULT_CODE_AUDITOR_BACKEND
    case 'profile':
      return { kind: 'profile', profileId: settings.profileId, escalation: settings.escalation }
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

/**
 * Fail-closed message for an armed Dual-Role `profile` auditor backend: no swarm session sends a `role: 'reasoning'`
 * turn (source-audit sessions were deleted), so the auditor profile could never be served; the run refuses to start
 * instead of proceeding as if the option were honored.
 */
export const CODE_AUDITOR_PROFILE_UNSERVED =
  'Code Auditor profile backend is not supported: no swarm session runs on a reasoning model, so the auditor ' +
  'profile would never be used. Set Settings -> Code Auditor backend to default (or drop the --auditor-* flags).'

/**
 * The run's profile list for its armed auditor backend (the ONE run-start check over every backend kind): identity
 * for `default`; a `profile` backend throws (`CODE_AUDITOR_PROFILE_UNSERVED`): no turn ever asks for the reasoning
 * pool, so honoring it silently would be a no-op.
 */
export function splitCodeAuditorProfiles(
  profiles: readonly ResolvedModelProfile[],
  config: CodeAuditorBackendConfig,
): readonly ResolvedModelProfile[] {
  switch (config.kind) {
    case 'default':
      return profiles
    case 'profile':
      throw new Error(CODE_AUDITOR_PROFILE_UNSERVED)
  }
}
