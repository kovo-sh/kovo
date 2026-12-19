/**
 * Persona edit merge: an edit payload is a patch over the stored login config, never a full replacement.
 * Keys the edit form does not render keep their stored values; an explicit `null` clears a key.
 */
import type { PersonaLoginConfig, PersonaLoginConfigPatch } from '../../../domain.ts'

/**
 * Applies `patch` onto `stored` (or onto an empty config when `stored` is `null`, e.g. the sign-in method
 * changed): `undefined` keeps the stored value, `null` deletes the key, any other value replaces it.
 */
export function mergeEditedLoginConfig(
  stored: PersonaLoginConfig | null,
  patch: PersonaLoginConfigPatch,
): PersonaLoginConfig {
  const merged: Record<string, unknown> = { ...(stored ?? {}) }
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete merged[key]
    else if (value !== undefined) merged[key] = value
  }
  return merged as PersonaLoginConfig
}
