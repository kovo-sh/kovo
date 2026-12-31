import { DEFAULT_PROVIDER } from '../../src/domain.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'

/** One healthy enabled profile over a loopback model endpoint. */
export function soloModelProfile(
  wire: Pick<ResolvedModelProfile, 'endpoint' | 'model' | 'protocol' | 'key'>,
): ResolvedModelProfile {
  return {
    ...DEFAULT_PROVIDER,
    id: 'solo',
    name: 'Solo fixture',
    enabled: true,
    priority: 100,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...wire,
  }
}
