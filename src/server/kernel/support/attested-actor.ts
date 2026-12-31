/**
 * Who sent one exchange, as host custody attests it. `FactExchange.canonicalActor` reads both an attested anonymous hop and
 * an unattributed one as `null`; {@link AttestedActorState} keeps them apart, and `unattested` matches no principal.
 *
 * Credential-free hops share no session identity, so an anonymous claim owns only the exchanges its caller proves
 * harmless; {@link actingViews} keeps every other one on both sides of the consent vetoes.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  ANONYMOUS_PERSONA,
  isUnauthenticatedPersonaId,
} from '../../core/ports/kernel-host-ports.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { SealedWireAuthCustody } from './evidence-binding-types.ts'

/** The principal a claim can name: a persona, or the credential-free anonymous caller. */
type ActingPrincipal =
  | { readonly kind: 'persona'; readonly persona: string }
  | { readonly kind: 'anonymous' }
export type AttestedActorState = ActingPrincipal | { readonly kind: 'unattested' }

const ANONYMOUS = Object.freeze({ kind: 'anonymous' } as const)
const UNATTESTED = Object.freeze({ kind: 'unattested' } as const)
const personaOf = (id: string): ActingPrincipal =>
  Object.freeze({ kind: 'persona', persona: id.trim().toLowerCase() })

/** The principal a persona id names; `null` for a blank or missing id. */
export function actingPrincipalOf(personaId: unknown): ActingPrincipal | null {
  if (typeof personaId !== 'string' || personaId.trim() === '') return null
  return isUnauthenticatedPersonaId(personaId) ? ANONYMOUS : personaOf(personaId)
}

/**
 * A broker `persona` or `renewed_persona` binding names the sender; without one a named persona label does (as `canonicalActorOf`).
 * `anonymous` needs an explicit unauthenticated label, broker custody that saw no credential on the wire and withheld
 * none, and `credentialFree` recorded headers. A jar cookie, a caller-minted credential, missing custody or a blank
 * label is `unattested`.
 */
export function attestedActorStateOf(
  custody: SealedWireAuthCustody,
  actorPersona: string | null,
  credentialFree: boolean,
): AttestedActorState {
  const binding = custody?.hostPersonaBinding
  if (binding !== undefined && binding.kind !== 'unbound') return personaOf(binding.personaHandle)
  const labelled = actingPrincipalOf(actorPersona)
  if (labelled === null) return UNATTESTED
  if (labelled.kind === 'persona') return labelled
  if (labelled.kind === 'anonymous')
    return credentialFree &&
      custody !== null &&
      custody.wireCredentialAtoms.length === 0 &&
      custody.livenessAblatedAtomHmac === null
      ? ANONYMOUS
      : UNATTESTED
  return assertNever(labelled)
}

/** Whether `state` is attested as exactly `principal`. */
export function actorIsPrincipal(state: AttestedActorState, principal: ActingPrincipal): boolean {
  if (state.kind === 'persona')
    return principal.kind === 'persona' && principal.persona === state.persona
  if (state.kind === 'anonymous') return principal.kind === 'anonymous'
  if (state.kind === 'unattested') return false
  return assertNever(state)
}

/** What {@link actingViews} reads of a fact exchange (structural: the fact graph's types import this module). */
interface ActedExchange {
  readonly canonicalActor: string | null
  readonly attestedActorState: AttestedActorState
}
interface ActingViews<X, G> {
  /** `canonicalActor` of the acting principal's exchanges in both views. */
  readonly attacker: string
  /** Only exchanges proven to be the principal's carry `attacker`; every other one is a third party. */
  readonly graph: G
  /**
   * The graph a third party's act `ex` is judged against. For an anonymous claim every exchange without a named actor,
   * except `ex` itself, may have been the caller's, so an approval that answers it counts as consent.
   */
  readonly askedOf: (ex: X | null) => G
}

/**
 * `relabel`: `graph` with each exchange's `canonicalActor` replaced. `owns`: which attested anonymous exchanges are the
 * caller's own. Neither runs for a persona, whose exchanges are already named.
 */
export function actingViews<X extends ActedExchange, G>(
  graph: G,
  principal: ActingPrincipal,
  relabel: (graph: G, actorOf: (x: X) => string | null) => G,
  owns: (x: X) => boolean,
): ActingViews<X, G> {
  if (principal.kind === 'persona')
    return { attacker: principal.persona, graph, askedOf: () => graph }
  if (principal.kind !== 'anonymous') return assertNever(principal)
  const attacker = ANONYMOUS_PERSONA
  // A vault persona whose handle spells the alias is not the credential-free caller: it stays a third party.
  const own = relabel(graph, x => {
    if (actorIsPrincipal(x.attestedActorState, principal) && owns(x)) return attacker
    return x.canonicalActor === attacker ? null : x.canonicalActor
  })
  const allBut = (ex: X | null): G =>
    relabel(own, x => (x === ex ? x.canonicalActor : (x.canonicalActor ?? attacker)))
  const all = allBut(null)
  return {
    attacker,
    graph: own,
    askedOf: ex => (ex === null || ex.canonicalActor !== null ? all : allBut(ex)),
  }
}
