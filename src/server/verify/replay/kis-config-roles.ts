/**
 * The ONE reader of the config roles a capsule carries for the post-loop review. `KisPersona.role` and `KisFact.actorRole`
 * are what the operator typed into the harness: nobody checked them against the application. So the review
 * (`policy-corroboration/`) never holds a role string, only the answers to these two questions (guard:
 * `scripts/static-invariants/no-config-role-in-corroboration.mts`). Neither is a proof: the first only narrows what the
 * wire already proved, the second only says that a word is no identity.
 */
import { personaPrivileges } from '../../../domain/persona.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from './kernel-input-snapshot.ts'

const configRoleOf = (snapshot: KernelInputSnapshotV1, f: KisFact): string | null =>
  f.actorRole ?? snapshot.personas.find(p => p.handle === f.actorPersona)?.role ?? null

/** Both senders carry the same role of the typed privilege ladder (an unknown or missing role equals nothing). */
export function sharesConfigRole(snapshot: KernelInputSnapshotV1, a: KisFact, b: KisFact): boolean {
  const role = configRoleOf(snapshot, a)
  return personaPrivileges.some(p => p === role) && role === configRoleOf(snapshot, b)
}

/** `text` spells a role word of the ladder or of this capsule, so it names nobody. */
export const spellsConfigRole = (snapshot: KernelInputSnapshotV1, text: string): boolean =>
  [
    ...personaPrivileges,
    ...snapshot.personas.map(p => p.role),
    ...snapshot.facts.map(f => f.actorRole),
  ].some(role => selfIdNorm(role) === selfIdNorm(text))
