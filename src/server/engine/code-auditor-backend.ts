import { type CliBridgeProviderName } from '../runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'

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

/**
 * The run's profile list with the auditor profile as its ONLY reasoning profile (other reasoning profiles are
 * disabled for this run); identity for every non-`profile` backend. Throws when the profile cannot be resolved.
 */
export function splitCodeAuditorProfiles(
  profiles: readonly ResolvedModelProfile[],
  config: CodeAuditorBackendConfig,
): readonly ResolvedModelProfile[] {
  if (config.kind !== 'profile') return profiles
  const target = resolveAuditorProfile(profiles, config.profileId)
  return profiles.map(p =>
    p.id === target.id
      ? { ...p, roleAffinity: 'reasoning' as const }
      : p.roleAffinity === 'reasoning'
        ? { ...p, enabled: false }
        : p,
  )
}
