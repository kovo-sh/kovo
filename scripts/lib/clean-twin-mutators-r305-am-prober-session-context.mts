/**
 * R3-05 P0 clean-twin mutator Family AM: the prober's whole session rides another sub-tenant context (pure,
 * deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-recall-79f6b92e9-6c9108a7905f-p0-cd465af3e9: recall-79f6b92e91 let the
 * `sibling_canary_absence` owner / prober read pair bind two same-tenant attested personas whose non-vault context
 * atoms differ (`atoms_differ`) whenever the prober read rode the probe's own sealed context (`same_wire`). That binds
 * the prober read to the probe, never to the owner: a prober whose whole session (every sibling read and the probe)
 * switched to another sub-tenant selector reads a selector-scoped listing that omits the owner's rows, and the
 * double-sided sibling witness credited peer isolation for a multi-context teammate whose direct-object authority is
 * its own membership. The mutant takes a confirming `peerIsolation` `tenancy_canary` input whose prober arms are
 * host-attested personas and rewrites the prober's sealed context on EVERY prober exchange (probe included), so the
 * prober's arms stay `same_wire` with each other and differ from the owner's:
 *   - `swap_context_atom`: every non-vault context atom of the prober takes another value (a switched selector cookie);
 *   - `add_context_atom`: the prober's session carries one more app-set jar cookie the owner's never does.
 * Every mutant must reject: a prober listing read in another context is no peer-isolation witness.
 *
 * Scope: a supplied `attackerBaselineExchange` (the base-tier `collection_absence` witness, which binds the baseline to
 * the probe alone) is out of scope; the mutator skips it. Replayed through the real kernel in
 * `tests/tenancy-peer-isolation-sibling-whole-session-context.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AM_VARIANTS = {
  moveProberSessionContext: ['swap_context_atom', 'add_context_atom'],
} as const
export type R305AMMutatorName = keyof typeof R305_AM_VARIANTS
type V = (typeof R305_AM_VARIANTS)['moveProberSessionContext'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The cookie the `add_context_atom` variant puts on the prober's session (never on the owner's). */
const R305_AM_CONTEXT_COOKIE = 'kovo_am_context'
const OTHER_CONTEXT_HMAC = 'a3'.repeat(32)

const isVaultAtom = (a: Rec): boolean => isRec(a.source) && a.source.kind === 'persona_vault'
/** An attested persona arm identity (the only shape whose context atoms the pairing compares). */
const personaArm = (v: unknown): Rec | null =>
  isRec(v) &&
  v.kind === 'attested' &&
  Array.isArray(v.atoms) &&
  isRec(v.principal) &&
  v.principal.kind === 'persona'
    ? v
    : null

/** One other hex value of the same length (deterministic; never the input value). */
const otherHmac = (h: unknown): string =>
  typeof h === 'string' && h.length > 0
    ? [...h].map(c => (c === 'a' ? 'b' : 'a')).join('')
    : OTHER_CONTEXT_HMAC

function movedContext(arm: Rec, v: V): Rec | null {
  const atoms = (arm.atoms as unknown[]).filter(isRec)
  if (v === 'swap_context_atom') {
    if (!atoms.some(a => !isVaultAtom(a))) return null
    return {
      ...arm,
      atoms: atoms.map(a => (isVaultAtom(a) ? a : { ...a, valueHmac: otherHmac(a.valueHmac) })),
    }
  }
  if (atoms.some(a => a.carrier === 'cookie' && a.name === R305_AM_CONTEXT_COOKIE)) return null
  const cookie = {
    carrier: 'cookie',
    name: R305_AM_CONTEXT_COOKIE,
    valueHmac: OTHER_CONTEXT_HMAC,
    source: { kind: 'jar_entry', guest: false },
  }
  return { ...arm, atoms: [...atoms, cookie] }
}

function moveContext(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  if (input.peerIsolation !== true) return skip('not a same-tenant peer-isolation input')
  if (input.attackerBaselineExchange !== undefined)
    return skip('a supplied collection baseline witness is out of scope')
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  const prober = probe === null ? null : str(probe.actorPersona)
  if (probe === null || prober === null || personaArm(probe.armIdentity) === null)
    return skip('the probe carries no attested persona arm')
  const moved = new Set<string>()
  const root = patchExchanges(input, ex => {
    if (str(ex.actorPersona) !== prober) return null
    const arm = personaArm(ex.armIdentity)
    const next = arm === null ? null : movedContext(arm, v)
    if (next === null) return null
    moved.add(String(ex.exchangeId))
    return { ...ex, armIdentity: next }
  })
  // The probe's own context moves with the session (else the mutant is the pre-existing swapped-read twin).
  if (!moved.has(String(probe.exchangeId)) || moved.size < 2)
    return skip('the prober session holds no context atom to move')
  return done(s, root)
}

const moveProberSessionContext =
  (v: V): Mutate =>
  s =>
    moveContext(s, v)

export const R305_AM_FACTORIES: { readonly [N in R305AMMutatorName]: (v: V) => Mutate } = {
  moveProberSessionContext,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 38,
  variants: R305_AM_VARIANTS,
  factories: R305_AM_FACTORIES,
  families: { moveProberSessionContext: 'r305_am_prober_session_context' },
} as const satisfies ParameterizedMutatorFamily<R305AMMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
