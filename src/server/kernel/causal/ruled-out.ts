/**
 * A confirmation built only from harmless explanations that were ruled out (`layer: kernel` k2; pure, sync, zero-I/O).
 *
 * A veto that reads `exchanges -> veto | null` cannot tell "asked, and it does not explain the effect" from "nobody
 * asked". Here a proof names each harmless explanation once. {@link rule} decides one from the answer of a control, or
 * from a fact the host itself arranged, and {@link confirm} needs the {@link RuledOut} of every one of them: a missing
 * explanation does not compile, and a control that was lost or never sent leaves its explanation undecided.
 *
 * `./neg-control.ts` stays the one place that judges whether a refusal is a refusal: a `judge` calls it.
 */

/** Why a control that was sent has no answer to judge. */
export type LostReason =
  /** The send failed, or the connection closed first. */
  | 'no_answer'
  /** A server error, a rate limit, a timeout, or a session the target no longer knew. */
  | 'unusable_status'
  /** Sent elsewhere, such as to a sign-in page. */
  | 'redirected'
  | 'body_cut'

/** Why a control was never sent. */
export type NotSentReason =
  /** A proof stored before its host recorded this control. */
  | 'not_recorded'
  /** No address is known at which the owner is shown the value. */
  | 'place_unknown'
  /** The effect to be explained was not seen, so there was nothing to ask. */
  | 'effect_not_seen'

/** What came back for one control. `X` is the whole recorded answer; a useless one is `lost`, never `answered`. */
export type ControlAnswer<X> =
  | { readonly kind: 'answered'; readonly exchange: X }
  | { readonly kind: 'lost'; readonly why: LostReason }
  | { readonly kind: 'not_sent'; readonly why: NotSentReason }

/** A fact the host arranged itself and no request can show. */
export interface HostPremise<F> {
  readonly kind: 'host_premise'
  readonly fact: F
}

/** What an answer says of one explanation. `unclear`: it was answered, but not usefully. */
export type Finding = 'explains' | 'excludes' | 'unclear'

/** The private field makes the class nominal, and only this module can call its constructor. */
class RuledOutSeal<E extends string> {
  readonly #explanation: E
  readonly by: 'control' | 'host_premise'
  constructor(explanation: E, by: 'control' | 'host_premise') {
    this.#explanation = explanation
    this.by = by
    Object.freeze(this)
  }
  static holds(seal: unknown, explanation: string): boolean {
    return (
      typeof seal === 'object' &&
      seal !== null &&
      #explanation in seal &&
      seal.#explanation === explanation
    )
  }
}

/** Proof that explanation `E` does not hold. Only {@link rule} makes one. */
export type RuledOut<E extends string> = RuledOutSeal<E>

export type Ruling<E extends string> =
  | { readonly kind: 'ruled_out'; readonly proof: RuledOut<E> }
  | { readonly kind: 'explains' }
  | { readonly kind: 'undecided'; readonly why: 'unclear' | LostReason | NotSentReason }

function assertNeverAnswer(a: never): never {
  throw new TypeError(`unknown control answer ${JSON.stringify(a)}`)
}

/** Decides one explanation. Without an answer `judge` is never asked. */
export function rule<E extends string, X>(
  explanation: E,
  on: ControlAnswer<X> | HostPremise<X>,
  judge: (x: X) => Finding,
): Ruling<E> {
  const decide = (by: 'control' | 'host_premise', x: X): Ruling<E> => {
    const finding = judge(x)
    switch (finding) {
      case 'excludes':
        return { kind: 'ruled_out', proof: new RuledOutSeal(explanation, by) }
      case 'explains':
        return { kind: 'explains' }
      case 'unclear':
        return { kind: 'undecided', why: 'unclear' }
      default:
        return assertNeverAnswer(finding)
    }
  }
  switch (on.kind) {
    case 'answered':
      return decide('control', on.exchange)
    case 'host_premise':
      return decide('host_premise', on.fact)
    case 'lost':
    case 'not_sent':
      return { kind: 'undecided', why: on.why }
    default:
      return assertNeverAnswer(on)
  }
}

/** The ruled-out explanations a confirmation rests on, each under its own name. */
type AllRuledOut<E extends string> = { readonly [K in E]: RuledOut<K> }

/** A confirmed verdict. It carries its proofs, so no oracle can write one as a literal. */
export type Confirmed<E extends string, V extends object> = Readonly<V> & {
  readonly confirmed: true
  readonly ruledOut: AllRuledOut<E>
}

/** The only producer of a {@link Confirmed}. A forged or misnamed proof, which takes a cast, throws. */
export function confirm<E extends string, V extends object>(
  ruledOut: AllRuledOut<E>,
  evidence: V,
): Confirmed<E, V> {
  for (const [explanation, proof] of Object.entries(ruledOut))
    if (!RuledOutSeal.holds(proof, explanation))
      throw new TypeError(`"${explanation}" was not ruled out`)
  return { ...evidence, confirmed: true, ruledOut }
}
