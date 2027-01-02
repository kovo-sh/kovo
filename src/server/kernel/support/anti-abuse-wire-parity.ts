/**
 * DJ-AFL S1: the broker wire custody the host seals beside an `anti_abuse_parity` form-login round (a wrong password
 * answers with a `2xx` page or a redirect, so the status alone never proves a failed guess), and the wire class of a
 * guess an auth-denial status does refuse. No evaluator judges the custody: the round is left open for the Tier-2 policy
 * review. Pure: no I/O, clock or randomness.
 */
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import { outcomeIsAuthDenial, type TypedOutcome } from './typed-outcome.ts'

/** One arm's broker wire custody (run-scoped HMACs and names only, never a credential value). */
export interface AntiAbuseArmWireCustody {
  readonly exchangeId: string
  readonly setCookieTransitions: readonly SetCookieTransition[]
  readonly responseSetCookieHeaderTruncated: boolean
  readonly nonCookieContextHeaderDigest: WireBindingHmac
  readonly csrfWireBinding: Readonly<WireCsrfBinding> | null
  readonly jarId: string
  /** The jar incarnation read at send: two hops reading the same one rode the same jar cookie state. */
  readonly incarnationAtSend: number
  readonly hostPersonaBindingKind: 'unbound' | 'bound'
  readonly wireCredentialAtomsCount: number
  /** Every cookie the arm sent has an attested source minted in this proof round (vacuously true with none). */
  readonly sentCookieSourcesInRound: boolean
  readonly actorTenant: string | null
  /** The host timed the arm inside its proof window. */
  readonly timingWindowed: boolean
}
export interface AntiAbuseWireParityFacts {
  /** Keyed by exchange id: every burst arm, the pre-control and the post-control. */
  readonly arms: Readonly<Record<string, AntiAbuseArmWireCustody>>
  /** The host saw no unrecorded exchange between the pre-control landing and the post-control hand-off. */
  readonly intervalExclusive: boolean
}

/** Burst auth-failure wire class: a 401 / 403 auth denial or a well-formed 422 validation refusal (wire fold only). */
export const isAuthFailureClass = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || (o.kind === 'refused' && o.refusal === 'validation' && o.wellFormed)
