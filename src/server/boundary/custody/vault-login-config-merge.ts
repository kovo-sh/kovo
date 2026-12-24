/**
 * Persona edit merge: an edit payload is a patch over the stored login config, never a full replacement.
 * Keys the edit form does not render keep their stored values; an explicit `null` clears a key.
 */
import type { PersonaLoginConfig, PersonaLoginConfigPatch } from '../../../domain.ts'

/**
 * Applies `patch` onto `stored` (or onto an empty config when `stored` is `null`, e.g. the sign-in method
 * changed): `undefined` keeps the stored value, `null` deletes the key, any other value replaces it. `signInWith` says
 * what the stored `email` is, so a patch that replaces the name without saying what it is drops the old kind.
 */
export function mergeEditedLoginConfig(
  stored: PersonaLoginConfig | null,
  patch: PersonaLoginConfigPatch,
): PersonaLoginConfig {
  const merged = new Map<string, unknown>(Object.entries(stored ?? {}))
  if (patch.email !== undefined && patch.email !== stored?.email) merged.delete('signInWith')
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) merged.delete(key)
    else if (value !== undefined) merged.set(key, value)
  }
  return Object.fromEntries(merged) as PersonaLoginConfig
}
