/**
 * ORACLE-SHAPE-10: host-attested custom role ladders and the role-premise gates of read-only BFLA. A custom label's
 * privilege is never inferred from its spelling; ranks compare only on one shared host-attested ladder. This leaf
 * imports types only, so it stays outside the kernel file-SCC; callers inject any kernel predicate it needs.
 */
import type { ActorIdentity, ImpactStep } from '../ir/oracle-invariants-types.ts'

/** Order of actor `a`'s privilege relative to actor `b`; `incomparable` orders nothing (fail closed). */
export type PrivilegeOrder = 'below' | 'equal' | 'above' | 'incomparable'

const validAttestedTier = (actor: ActorIdentity): ActorIdentity['attestedTier'] => {
  const r = actor.attestedTier
  return r &&
    r.ladder.trim() !== '' &&
    r.label.trim() !== '' &&
    Number.isSafeInteger(r.tier) &&
    r.tier >= 0
    ? r
    : null
}

/**
 * ORACLE-SHAPE-10: the attested ladder both actors sit on as `[rankA, rankB]`, or null. A ladder that gives the same
 * label or same principal handle two tiers is self-contradictory and yields null, so neither the attested nor the
 * builtin order is read.
 */
export function sharedAttestedTiers(
  a: ActorIdentity,
  b: ActorIdentity,
): readonly [number, number] | null {
  const [ra, rb] = [validAttestedTier(a), validAttestedTier(b)]
  if (!ra || !rb || ra.ladder !== rb.ladder) return null
  if (ra.label.trim().toLowerCase() === rb.label.trim().toLowerCase() && ra.tier !== rb.tier)
    return null
  const [ha, hb] = [a.handle?.trim().toLowerCase(), b.handle?.trim().toLowerCase()]
  if (ha && hb && ha === hb && ra.tier !== rb.tier) return null
  return [ra.tier, rb.tier]
}

/**
 * ORACLE-SHAPE-10: ladders that self-contradict across a transcript (one normalized label or one non-empty principal
 * handle assigned two distinct tiers on the same ladder). Any ladder in this set fails closed as incomparable.
 */
export function contradictedAttestedLadders(steps: readonly ImpactStep[]): ReadonlySet<string> {
  const labelTiers = new Map<string, number>()
  const handleTiers = new Map<string, number>()
  const bad = new Set<string>()
  for (const step of steps) {
    const r = validAttestedTier(step.actor)
    if (!r) continue
    const labelKey = `${r.ladder}\u0000${r.label.trim().toLowerCase()}`
    const prevLabel = labelTiers.get(labelKey)
    if (prevLabel !== undefined && prevLabel !== r.tier) bad.add(r.ladder)
    else labelTiers.set(labelKey, r.tier)
    const handle = step.actor.handle?.trim().toLowerCase()
    if (handle) {
      const handleKey = `${r.ladder}\u0000${handle}`
      const handleTier = handleTiers.get(handleKey)
      if (handleTier !== undefined && handleTier !== r.tier) bad.add(r.ladder)
      else handleTiers.set(handleKey, r.tier)
    }
  }
  return bad
}

type Actor = ImpactStep['actor']

/** Fact-graph JSON substantiveness predicates and registered walk ceilings, injected by the caller. */
export type SubstantiveJsonVocabulary = Readonly<{
  jsonSubstantiveness: (node: unknown) => 'substantive' | 'empty' | 'truncated'
  isSubstantiveMetaKey: (key: string) => boolean
  maxDepth: number
  maxNodes: number
}>

/** Polarity of a substantiveness check: `probe` fails closed on truncation; `control` (veto) treats truncated as substantive. */
export type SubstantivePolarity = 'probe' | 'control'

type StructuralSubstantiveness = 'substantive' | 'empty' | 'truncated'
type WalkBudget = { nodes: number }

/** True when an object wrapper subtree (never descending into non-empty arrays) holds an empty array. */
function wrapperContainsEmptyArray(
  node: unknown,
  depth: number,
  vocab: SubstantiveJsonVocabulary,
  budget: WalkBudget,
): 'yes' | 'no' | 'truncated' {
  if (node === null || typeof node !== 'object') return 'no'
  if (Array.isArray(node)) return node.length === 0 ? 'yes' : 'no'
  if (depth >= vocab.maxDepth) return 'truncated'
  let truncated = false
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (budget.nodes >= vocab.maxNodes) return 'truncated'
    budget.nodes += 1
    if (v === null || typeof v !== 'object') continue
    const sub = wrapperContainsEmptyArray(v, depth + 1, vocab, budget)
    if (sub === 'yes') return 'yes'
    if (sub === 'truncated') truncated = true
  }
  return truncated ? 'truncated' : 'no'
}

/**
 * Purely structural JSON substantiveness within the registered walk ceilings: rejects metadata-only and
 * empty-collection-only wrappers (including nested/sibling pagination metadata). The caller injects the fact-graph
 * substantiveness predicates and walk ceilings so this leaf imports no kernel-SCC member.
 */
export function jsonValueSubstantive(
  value: unknown,
  vocab: SubstantiveJsonVocabulary,
  polarity: SubstantivePolarity = 'probe',
): boolean {
  if (value === null || value === false || value === 0 || value === undefined) return false
  if (typeof value === 'string') return vocab.jsonSubstantiveness(value) === 'substantive'
  if (typeof value === 'number' || typeof value === 'boolean') return true
  const base = vocab.jsonSubstantiveness(value)
  if (base === 'empty') return false
  if (base === 'truncated') return polarity === 'control'
  const budget: WalkBudget = { nodes: 0 }
  const walk = (
    node: unknown,
    depth: number,
    inEmptyWrapper: boolean,
  ): StructuralSubstantiveness => {
    if (node === null || node === false || node === 0 || node === undefined) return 'empty'
    if (typeof node === 'string')
      return vocab.jsonSubstantiveness(node) === 'substantive' ? 'substantive' : 'empty'
    if (typeof node === 'number' || typeof node === 'boolean')
      return inEmptyWrapper ? 'empty' : 'substantive'
    if (typeof node !== 'object') return 'empty'
    if (depth >= vocab.maxDepth) return 'truncated'
    if (Array.isArray(node)) {
      let sawTruncated = false
      for (const item of node) {
        if (budget.nodes >= vocab.maxNodes) return 'truncated'
        budget.nodes += 1
        const sub = walk(item, depth + 1, false)
        if (sub === 'substantive') return 'substantive'
        if (sub === 'truncated') sawTruncated = true
      }
      return sawTruncated ? 'truncated' : 'empty'
    }
    const subBase = vocab.jsonSubstantiveness(node)
    if (subBase === 'empty') return 'empty'
    if (subBase === 'truncated') return 'truncated'
    let emptyHere = inEmptyWrapper
    if (!emptyHere) {
      const emptyCheck = wrapperContainsEmptyArray(node, depth, vocab, budget)
      if (emptyCheck === 'truncated') return 'truncated'
      emptyHere = emptyCheck === 'yes'
    }
    let sawTruncated = false
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (budget.nodes >= vocab.maxNodes) return 'truncated'
      budget.nodes += 1
      if (vocab.isSubstantiveMetaKey(k)) continue
      if (typeof v === 'string') {
        if (vocab.jsonSubstantiveness(v) === 'substantive') return 'substantive'
        continue
      }
      if (typeof v === 'number' || typeof v === 'boolean') {
        if (!emptyHere && v !== 0 && v !== false) return 'substantive'
        continue
      }
      if (v !== null && typeof v === 'object') {
        const sub = walk(v, depth + 1, emptyHere)
        if (sub === 'substantive') return 'substantive'
        if (sub === 'truncated') sawTruncated = true
      }
    }
    return sawTruncated ? 'truncated' : 'empty'
  }
  const verdict = walk(value, 0, false)
  return verdict === 'substantive' || (polarity === 'control' && verdict === 'truncated')
}

/** ORACLE-SHAPE-10: human-facing reason for a same-tenant denial role differential. */
function denialEscalationReason(
  probe: Actor,
  denial: Actor,
  denialOrder: PrivilegeOrder,
  attested: boolean,
  roleDifferential: boolean,
): string {
  const roleOf = (a: Actor): string | null => a.attestedTier?.label ?? a.role
  const [lhs, rhs] = [`probe role ${roleOf(probe)}`, `role ${roleOf(denial)}`]
  if (roleDifferential)
    return `${lhs} is below the denied control ${rhs}${attested ? '; a higher attested tier was served' : ''}`
  return attested && denialOrder === 'below'
    ? `${lhs} is below the denied control ${rhs}, but no higher attested tier was served`
    : `${lhs} is not below the control ${rhs}`
}

/**
 * ORACLE-SHAPE-10: role differential read from a same-tenant denial of the probe's target; null when the denial orders
 * nothing against the probe. On a shared attested ladder the gate must also be observed open above the denial, which
 * the caller attests through `gateServedAbove` (evaluated only for a `below` attested denial).
 */
export function denialRoleDifferential(
  probe: Actor,
  denial: Actor,
  order: (a: Actor, b: Actor) => PrivilegeOrder,
  gateServedAbove: () => boolean,
): { roleDifferential: boolean; escalationReason: string } | null {
  const denialOrder = order(probe, denial)
  if (denialOrder === 'incomparable') return null
  const attested = sharedAttestedTiers(probe, denial) !== null
  const roleDifferential = denialOrder === 'below' && (!attested || gateServedAbove())
  const escalationReason = denialEscalationReason(
    probe,
    denial,
    denialOrder,
    attested,
    roleDifferential,
  )
  return { roleDifferential, escalationReason }
}
