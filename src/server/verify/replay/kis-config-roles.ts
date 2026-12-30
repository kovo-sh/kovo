/**
 * The ONE reader of the config roles a capsule carries for the post-loop review. `KisPersona.role` and `KisFact.actorRole`
 * are what the operator typed into the harness: nobody checked them against the application. So the review
 * (`policy-corroboration/`) never holds a role string, only the answers to the first two questions here (guard:
 * `scripts/static-invariants/no-config-role-in-corroboration.mts`). Neither is a proof: the first only narrows what the
 * wire already proved, the second only says that a word is no identity. The third is asked by the lead selector alone
 * (`leads/stored-sink-outranked-writer.ts`): it orders two principals to open an advisory review, never to settle one.
 */
import { personaPrivileges } from '../../../domain/persona.ts'
import { declaredRoleToken, rankRole } from '../../core/auth/declared-role-rank.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from './kernel-input-snapshot.ts'

const configRoleOf = (snapshot: KernelInputSnapshotV1, f: KisFact): string | null =>
  f.actorRole ?? snapshot.personas.find(p => p.handle === f.actorPersona)?.role ?? null

/** Both senders carry the same role of the typed privilege ladder (an unknown or missing role equals nothing). */
export function sharesConfigRole(snapshot: KernelInputSnapshotV1, a: KisFact, b: KisFact): boolean {
  const role = configRoleOf(snapshot, a)
  return personaPrivileges.some(p => p === role) && role === configRoleOf(snapshot, b)
}

/** How `a`'s configured rank stands to `b`'s: ranks order only inside one tenant, and an opaque role orders nothing. */
export type ConfigRankOrder = 'above' | 'not_above' | 'other_tenant' | 'undeclared'

export function configRankOrderOf(
  snapshot: KernelInputSnapshotV1,
  a: KisFact,
  b: KisFact,
): ConfigRankOrder {
  const tenantOf = (f: KisFact): string | null =>
    f.actorTenant ?? snapshot.personas.find(p => p.handle === f.actorPersona)?.tenantRef ?? null
  if (tenantOf(a) !== tenantOf(b)) return 'other_tenant'
  const [mine, theirs] = [a, b].map(f => rankRole(declaredRoleToken(configRoleOf(snapshot, f))))
  if (mine === undefined || theirs === undefined || mine < 0 || theirs < 0) return 'undeclared'
  return mine > theirs ? 'above' : 'not_above'
}

/** `text` spells a role word of the ladder or of this capsule, so it names nobody. */
export const spellsConfigRole = (snapshot: KernelInputSnapshotV1, text: string): boolean =>
  [
    ...personaPrivileges,
    ...snapshot.personas.map(p => p.role),
    ...snapshot.facts.map(f => f.actorRole),
  ].some(role => selfIdNorm(role) === selfIdNorm(text))
