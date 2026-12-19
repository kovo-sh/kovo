/**
 * C111 W1-D k2 Stage E: the wire-effect witness of a cross-tenant write probe, decided over one sealed KIS v3 capsule
 * (`beforeRead`, `probe`, `afterRead`, `mutationCanary`).
 *
 * A write probe that answers 2xx proves nothing by itself: a clean twin that accepts and discards the write (a no-op
 * decoy) answers 2xx too. The only wire effect is the probe's own `mutationCanary` persisting into a host read
 * recorded AFTER the probe. Stage E therefore:
 *   - drops `canary_absent_after_read` when the probe answered 2xx but the complete after-read lacks the canary (the
 *     write never persisted: the clean-twin no-op decoy, killed at `$0` before any lead or prove spend);
 *   - drops `canary_present_before_probe` when the before-read already carried the canary (the probe did not author it);
 *   - fails closed (`wire_effect_capsule_unordered`, `wire_effect_after_read_unsealed`, `wire_effect_capsule_malformed`,
 *     `wire_effect_not_live_write`) on an unordered window, a missing / non-2xx / bodiless after-read, or a non-write
 *     probe, never guessing an effect;
 *   - otherwise mints a Tier 3 `WireHitUnboundCandidate` (CI exit `0`): a genuine wire hit the confirmation kernel did
 *     not bind, which is advisory lead telemetry and never a `KernelConfirmedVerdict`.
 * Pure, deterministic, synchronous: no I/O, clock, randomness or environment reads; it never confirms anything.
 */
import type { NonEmptyString, WireHitUnboundCandidate } from '../../../shared/brands.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { hostSpanOf, type HostOrderArm, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'

/** One host-recorded exchange of the capsule, reduced to the facts Stage E reads. */
export interface WireEffectFact {
  readonly exchangeId: string
  readonly method: string
  readonly status: number
  /** Prove-host event-order stamp when the request was sent (`null` = unstamped: fails closed). */
  readonly sentOrder: number | null
  /** Prove-host event-order stamp when the response completed (`null` = unstamped: fails closed). */
  readonly doneOrder: number | null
  /** The complete recorded response text (`null` = no complete body custody: never credited as an absence). */
  readonly responseText: string | null
}

/** The sealed KIS v3 capsule of one write probe. */
export interface WireEffectCapsule {
  /** Same-object host read before the probe (`null` = none recorded; absence of a prior canary is then unproven). */
  readonly beforeRead: WireEffectFact | null
  readonly probe: WireEffectFact
  readonly afterRead: WireEffectFact | null
  /** The host-minted value the write probe carried. */
  readonly mutationCanary: string
}

export type WireEffectDropReason =
  | 'canary_absent_after_read'
  | 'canary_present_before_probe'
  | 'wire_effect_capsule_unordered'
  | 'wire_effect_after_read_unsealed'
  | 'wire_effect_capsule_malformed'
  | 'wire_effect_not_live_write'

export type WireEffectAssessment =
  | { readonly kind: 'drop'; readonly reason: WireEffectDropReason }
  | { readonly kind: 'suspected'; readonly candidate: WireHitUnboundCandidate }

const is2xx = (status: number): boolean => outcomeIsOk(foldStatus(status))
const drop = (reason: WireEffectDropReason): WireEffectAssessment =>
  Object.freeze({ kind: 'drop', reason })

function nonEmpty(value: string): NonEmptyString | null {
  return value.trim().length > 0 ? (value as NonEmptyString) : null
}

/** The canary appears verbatim or in its JSON-string-escaped spelling (a JSON body escapes `"` / `\` / controls). */
function carriesCanary(text: string, canary: string): boolean {
  return text.includes(canary) || text.includes(JSON.stringify(canary).slice(1, -1))
}

/** Host order of validated spans only (`precedes` refuses every unstamped / malformed arm first). */
const STAMPED_ONLY = (): boolean => true
const armOf = (f: WireEffectFact): HostOrderArm => ({ span: hostSpanOf(f.sentOrder, f.doneOrder) })

/**
 * `a` completed strictly before `b` was sent, on the prove-host event-order span (`strictlyBeforeByHostOrder`). A
 * straddle (`a` still in flight when `b` was sent), an unstamped or a malformed arm never orders: fails closed.
 */
function precedes(a: WireEffectFact, b: WireEffectFact): boolean {
  const [x, y] = [armOf(a), armOf(b)]
  if (typeof x.span !== 'object' || typeof y.span !== 'object') return false
  return strictlyBeforeByHostOrder(x, y, STAMPED_ONLY)
}

/** Pure k2 Stage E evaluator (see the module doc). Never returns a confirmation. */
export function assessWireEffectWitness(capsule: WireEffectCapsule): WireEffectAssessment {
  const { beforeRead, probe, afterRead, mutationCanary } = capsule
  const probeId = nonEmpty(probe.exchangeId)
  if (!probeId || mutationCanary.trim().length === 0) return drop('wire_effect_capsule_malformed')
  if (isReplaySafeReadMethod(probe.method) || !is2xx(probe.status))
    return drop('wire_effect_not_live_write')
  if (!afterRead || !is2xx(afterRead.status) || afterRead.responseText === null) {
    return drop('wire_effect_after_read_unsealed')
  }
  const afterId = nonEmpty(afterRead.exchangeId)
  if (!afterId || afterId === probeId) return drop('wire_effect_capsule_malformed')
  if (!precedes(probe, afterRead) || (beforeRead && !precedes(beforeRead, probe))) {
    return drop('wire_effect_capsule_unordered')
  }
  if (beforeRead?.responseText != null && carriesCanary(beforeRead.responseText, mutationCanary)) {
    return drop('canary_present_before_probe')
  }
  if (!carriesCanary(afterRead.responseText, mutationCanary))
    return drop('canary_absent_after_read')
  const candidate = Object.freeze({
    tier: 'suspected',
    ciExitPolicy: 0,
    probeExchangeId: probeId,
    witnessExchangeId: afterId,
  }) as WireHitUnboundCandidate
  return Object.freeze({ kind: 'suspected', candidate })
}
