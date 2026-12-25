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

/**
 * Fail-closed message for an armed Dual-Role `profile` auditor backend: no swarm session sends a `role: 'reasoning'`
 * turn (source-audit sessions were deleted), so the auditor profile could never be served; the run refuses to start
 * instead of proceeding as if the option were honored.
 */
export const CODE_AUDITOR_PROFILE_UNSERVED =
  'Code Auditor profile backend is not supported: no swarm session runs on a reasoning model, so the auditor ' +
  'profile would never be used. Drop the --auditor-* flags.'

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
