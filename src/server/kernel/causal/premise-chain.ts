/**
 * C95 K2-W0-E (M4): the cross-round premise chain (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist).
 *
 * Round B's probe may rely on a premise round A established (the object A's `out` arm produced) only when one sealed
 * view proves the premise still held when B probed. Exactly two handoffs exist (`PremiseHandoff`), each stated as an
 * obligation-IR spec (`kernel/primitives/`) and discharged by `evaluateObligationTree`, which is the only reader of
 * sealed order, placement and binding:
 *  - `same_epoch_union`: A and B sit in ONE timeline epoch of a union view. `Same(aOut, bIn, ['object'])` binds B's
 *    input to A's object; `Before(aOut, bProbe)` and `Before(aTerminal, bProbe)` anchor both A arms in B's epoch (the
 *    view orders no cross-epoch pair); `Quiet(aOut | aTerminal, bProbe, restorativeWrites)` places every declared
 *    restorative write outside the handoff window; `Before(aOut, bIn)` and `Before(bIn, bProbe)` order B's consumption
 *    after the premise source and before the probe (R3-05: an input recorded before A produced the object, or after
 *    B's probe, never carries A's premise).
 *  - `reobserved_unchanged`: A sits in an earlier epoch. An explicit `ObservedUnchanged` re-observation inside B's
 *    epoch carries the premise: its baseline IS A's `out` arm and its readback IS the `reobserve` arm (ref identity on
 *    this view), `Same` binds A's object to the readback and the readback to B's input, `Before(reobserve, bProbe)`
 *    puts the readback in B's epoch, `Quiet(reobserve, bProbe, restorativeWrites)` closes the window after it, and
 *    `Before(reobserve, bIn)` / `Before(bIn, bProbe)` order B's consumption between the readback and the probe.
 * CT8: a cross-epoch `Quiet` claim is not representable as a handoff. Fed through `same_epoch_union`, its `Before`
 * anchors read `unordered` and its window members `unplaced`, so it fails closed even with an empty write group (a
 * bare `Quiet` never checks its own window order).
 */
import type { AttestedExchangeRef, ConfirmedPremise } from '../../../shared/brands.ts'
import type { ObservedDelta } from '../ir/types-delta.ts'
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat, ObligationView } from '../primitives/obligation-types.ts'

/**
 * An `ObservedUnchanged` re-observation (the `unchanged` arm of `ObservedDelta`): the seal found the baseline and
 * readback states equal. The witness is seal-minted; its refs are bound to the declared arms on this view.
 */
export type ObservedUnchangedReading = Extract<ObservedDelta, { readonly kind: 'unchanged' }>

/** The arms (host exchange ids) and restorative-write group of one premise handoff. */
export type PremiseHandoff =
  | {
      readonly kind: 'same_epoch_union'
      /** Round A's exchange that produced the premise object. */
      readonly aOut: string
      /** Round A's last exchange. */
      readonly aTerminal: string
      /** Round B's exchange that consumes the premise object. */
      readonly bIn: string
      /** Round B's probe. */
      readonly bProbe: string
      /** Host exchange ids of every recorded write that could restore the premise object. */
      readonly restorativeWrites: readonly string[]
    }
  | {
      readonly kind: 'reobserved_unchanged'
      readonly aOut: string
      /** Round B's re-observation read of the premise object (the readback of `reobservation`). */
      readonly reobserve: string
      readonly reobservation: ObservedUnchangedReading
      readonly bIn: string
      readonly bProbe: string
      readonly restorativeWrites: readonly string[]
    }
export type PremiseHandoffKind = PremiseHandoff['kind']

const SAME_EPOCH_UNION = all(
  need({ kind: 'same', a: 'aOut', b: 'bIn', axis: ['object'] }, 'premise_object_unbound'),
  need({ kind: 'before', a: 'aOut', b: 'bProbe' }, 'premise_out_epoch_unordered'),
  need({ kind: 'before', a: 'aTerminal', b: 'bProbe' }, 'premise_terminal_epoch_unordered'),
  quiet('aOut', 'bProbe', 'restorativeWrites', 'premise_restored_since_out'),
  quiet('aTerminal', 'bProbe', 'restorativeWrites', 'premise_restored_since_terminal'),
  need({ kind: 'before', a: 'aOut', b: 'bIn' }, 'premise_input_precedes_source'),
  need({ kind: 'before', a: 'bIn', b: 'bProbe' }, 'premise_input_after_probe'),
)
const REOBSERVED_UNCHANGED = all(
  need(
    { kind: 'same', a: 'aOut', b: 'reobserve', axis: ['object'] },
    'premise_reobservation_unbound',
  ),
  need({ kind: 'same', a: 'reobserve', b: 'bIn', axis: ['object'] }, 'premise_object_unbound'),
  need({ kind: 'before', a: 'reobserve', b: 'bProbe' }, 'premise_reobservation_epoch_unordered'),
  quiet('reobserve', 'bProbe', 'restorativeWrites', 'premise_restored_since_reobservation'),
  need({ kind: 'before', a: 'reobserve', b: 'bIn' }, 'premise_input_precedes_source'),
  need({ kind: 'before', a: 'bIn', b: 'bProbe' }, 'premise_input_after_probe'),
)

/** Every obligation leaf code a premise handoff can fail with. */
export type PremiseObligationCode =
  | CodesOf<typeof SAME_EPOCH_UNION>
  | CodesOf<typeof REOBSERVED_UNCHANGED>

/** Outcome of one handoff: the minted premise token, or the fail-closed reason (never a silent default). */
export type PremiseResult<K extends PremiseHandoffKind> =
  | { readonly ok: true; readonly kind: K; readonly premise: ConfirmedPremise<K> }
  | {
      readonly ok: false
      readonly kind: K
      readonly reject: 'obligation_unsat'
      readonly unsat: ObligationUnsat<PremiseObligationCode>
    }
  | {
      readonly ok: false
      readonly kind: K
      /** The re-observation's `arm` ref is not this view's ref of the declared exchange (foreign, cloned or swapped). */
      readonly reject: 'reobservation_unbound'
      readonly arm: 'baseline' | 'readback'
    }

/** Mints the value-less premise token (only after every obligation discharged on the sealed view). */
function mintPremise<K extends PremiseHandoffKind>(kind: K): PremiseResult<K> {
  const premise = Object.freeze({}) as ConfirmedPremise<K>
  return Object.freeze({ ok: true, kind, premise })
}

/** `view.ref(id)` is this view's single ref for a sealed exchange, so identity binds a reading's ref to its arm. */
function isArmRef(view: ObligationView, exchangeId: string, ref: AttestedExchangeRef): boolean {
  return view.ref(exchangeId) === ref
}

function assertNeverHandoff(handoff: never): never {
  throw new TypeError(`unknown premise handoff ${JSON.stringify(handoff)}`)
}

/**
 * Discharges round B's premise from round A on one sealed view. Success mints a `ConfirmedPremise<K>`; a missing,
 * unbound, cross-epoch or intruded arm returns the typed obligation UNSAT, and a re-observation whose refs are not the
 * declared arms' refs on this view is rejected before any obligation is evaluated.
 */
export function verifyConfirmedPremise<const H extends PremiseHandoff>(
  view: ObligationView,
  handoff: H,
): PremiseResult<H['kind']> {
  const h: PremiseHandoff = handoff
  const kind: H['kind'] = handoff.kind
  switch (h.kind) {
    case 'same_epoch_union': {
      const result = evaluateObligationTree(SAME_EPOCH_UNION, view, {
        arms: { aOut: h.aOut, aTerminal: h.aTerminal, bIn: h.bIn, bProbe: h.bProbe },
        groups: { restorativeWrites: h.restorativeWrites },
      })
      if (result.ok) return mintPremise(kind)
      return Object.freeze({ ok: false, kind, reject: 'obligation_unsat', unsat: result })
    }
    case 'reobserved_unchanged': {
      if (!isArmRef(view, h.aOut, h.reobservation.baseline))
        return Object.freeze({ ok: false, kind, reject: 'reobservation_unbound', arm: 'baseline' })
      if (!isArmRef(view, h.reobserve, h.reobservation.readback))
        return Object.freeze({ ok: false, kind, reject: 'reobservation_unbound', arm: 'readback' })
      const result = evaluateObligationTree(REOBSERVED_UNCHANGED, view, {
        arms: { aOut: h.aOut, reobserve: h.reobserve, bIn: h.bIn, bProbe: h.bProbe },
        groups: { restorativeWrites: h.restorativeWrites },
      })
      if (result.ok) return mintPremise(kind)
      return Object.freeze({ ok: false, kind, reject: 'obligation_unsat', unsat: result })
    }
    default:
      return assertNeverHandoff(h)
  }
}
