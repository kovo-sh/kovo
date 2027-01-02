/**
 * PROVE-DX W1 (`layer: verify`): the `role_slot_gap` witness of a settlement that refused a round for an open role
 * slot. Pure host facts: which settlement slots the round left open, which slot tags it carried, and which of those
 * tags are verbatim DECLARED persona ids (exact membership in the round's declared persona set: the run's
 * `kovo.users` keys plus every recorded `actorPersona`) — a persona name used where a settlement role belongs. No
 * name-shape matching: a tag collides only when it IS a declared persona id. A slot
 * holding more arms than its settlement can attribute is `ambiguous`, never `missing`. Three slot sources, one witness:
 *   - `roundRoleSlotGap`: the arms a settlement picked itself (a slot is open with no arm, or when its arm already
 *     played an earlier slot: one exchange per slot);
 *   - `arityRoleSlotGap`: the settlement's own min / max count of tagged arms per role;
 *   - `contractRoleSlotGap`: the registry contract's required roles (a slot is open below its arity: the tagged arm
 *     count, synonyms included, under the settlement's minimum).
 */
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { CONTROL_SLOT, PROBE_SLOT } from './prove-explicit-binding-keys.ts'
import { roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { RoundRejectFacts, SlotOrigin } from './prove-reject-facts-types.ts'

type RoleSlotGapFacts = Extract<RoundRejectFacts, { kind: 'role_slot_gap' }>
type SlotExchange = { readonly actorPersona: string; readonly roleTag?: string | undefined }

/** Settlement slot -> the exchange (if any) that played it, in slot order (arms compare by identity only). */
type RoleSlotArms = Readonly<Record<string, unknown>>

/** The witness over the open and over-filled slots; `null` when there is none (it never fabricates a gap). */
function roleSlotGapOf(
  origin: SlotOrigin,
  { missing, ambiguous }: Pick<RoleSlotGapFacts, 'missing' | 'ambiguous'>,
  personaIds: Iterable<string>,
  exchanges: readonly SlotExchange[],
): RoleSlotGapFacts | null {
  if (missing.length === 0 && ambiguous.length === 0) return null
  const declared = new Set([...personaIds, ...exchanges.map(e => e.actorPersona)])
  const present = [...new Set(exchanges.flatMap(e => (e.roleTag ? [e.roleTag] : [])))]
  return {
    kind: 'role_slot_gap',
    origin,
    missing: [...missing],
    ambiguous: [...ambiguous],
    present,
    personaCollisions: present.filter(t => declared.has(t)),
  }
}

/** Slots of `slots` with no arm, or whose arm already played an earlier slot (one exchange per slot). */
export function roundRoleSlotGap(
  personaIds: Iterable<string>,
  exchanges: readonly SlotExchange[],
  origin: SlotOrigin,
  slots: RoleSlotArms,
): RoleSlotGapFacts | null {
  const seen = new Set<unknown>()
  const missing: string[] = []
  for (const [role, arm] of Object.entries(slots)) {
    if (arm === undefined || arm === null || seen.has(arm)) missing.push(role)
    else seen.add(arm)
  }
  return roleSlotGapOf(origin, { missing, ambiguous: [] }, personaIds, exchanges)
}

/** How many tagged arms a settlement reads in one role: fewer leave the slot `missing`, more leave it `ambiguous`. */
export interface RoleArity {
  readonly min: number
  readonly max: number
}

/** Every slot of `arity` the round's tagged arms (registry synonyms included) under- or over-fill, in one witness. */
export function arityRoleSlotGap(
  personaIds: Iterable<string>,
  exchanges: readonly SlotExchange[],
  modes: readonly OracleModeSpec[],
  arity: Readonly<Record<string, RoleArity>>,
): RoleSlotGapFacts | null {
  const counts = Object.entries(arity).map(([role, want]) => {
    const tags = new Set(roleTagsWithSynonyms(modes, role))
    const arms = exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag)).length
    return { role, want, arms }
  })
  const missing = counts.filter(c => c.arms < c.want.min).map(c => c.role)
  const ambiguous = counts.filter(c => c.arms > c.want.max).map(c => c.role)
  return roleSlotGapOf('role_tag', { missing, ambiguous }, personaIds, exchanges)
}

/**
 * The registry contract's required roles the round left below arity (`minArms[role]`: the settlement's own minimum
 * count of tagged arms; every other required role needs one). With several candidate modes only the roles EVERY mode
 * requires count (a role one mode alone requires is not attested open for the round).
 */
export function contractRoleSlotGap(
  personaIds: Iterable<string>,
  exchanges: readonly SlotExchange[],
  modes: readonly OracleModeSpec[],
  minArms: Readonly<Record<string, number>>,
): RoleSlotGapFacts | null {
  const [first, ...rest] = modes
  const required = (first?.requiredRoles ?? []).filter(r =>
    rest.every(m => m.requiredRoles.includes(r)),
  )
  const arity = required.map(r => [r, { min: minArms[r] ?? 1, max: Infinity }] as const)
  return arityRoleSlotGap(personaIds, exchanges, modes, Object.fromEntries(arity))
}

/** The block call that fills `role`: the probe and the plain control have their own, every other slot is a named control. */
export function slotCallOf(role: string): string {
  if (role === PROBE_SLOT) return 'kovo.probe(fn)'
  return role === CONTROL_SLOT ? 'kovo.control(fn)' : `kovo.control('${role}', fn)`
}

/** The reject code and hint of a role-slot gap: every open and over-filled slot at once, `missing` deciding the code. */
export function roleSlotGapReject({ missing, ambiguous }: RoleSlotGapFacts): {
  readonly code: 'missing_witness_role' | 'ambiguous_witness_role'
  readonly hint: string
} {
  const open = missing.map(slotCallOf).join(', ')
  const clauses = [
    ...(missing.length === 0 ? [] : [`Bind every open arm: ${open}.`]),
    ...(ambiguous.length === 0 ? [] : [`Too many arms are bound to: ${ambiguous.join(', ')}.`]),
  ]
  return {
    code: missing.length === 0 ? 'ambiguous_witness_role' : 'missing_witness_role',
    hint: clauses.join(' '),
  }
}
