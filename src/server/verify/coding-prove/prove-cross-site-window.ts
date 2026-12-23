/**
 * Cross-site arm window custody (`layer: verify`): a `kovo.diff` cross-site arm is judged on the owner state its
 * `observe` readbacks bracket, so the window between the before-readback's completion and the after-readback's dispatch
 * must hold no traffic but the arm's own cross-site page hops (the `crossSiteCdp`-tagged ledger rows of the arm's own
 * browser contexts: another context's CDP row is an intruder like any other exchange) and the declared
 * in-window readbacks (the probe's pre-click stability readback). Any other round exchange overlapping that window on
 * the host's one causal axis (`prove-host-order.ts`), e.g. a direct `owner.fetch` write sent from the probe callback or
 * a write-then-revert inside the control arm, could cause or mask the state change the kernel credits, so the record
 * fails closed. A readback must be a replay-safe read with host order stamps (an unstamped bracket proves no order).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { crossSiteContextActor } from './prove-cross-site-enrol.ts'
import { CROSS_SITE_CDP_TAG } from './prove-explicit-binding-keys.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** One arm's readback bracket plus the in-window readbacks it declares. */
export interface CrossSiteArmWindow {
  readonly label: 'control' | 'probe'
  readonly before: RecordedProveExchange
  readonly after: RecordedProveExchange
  /** The browser contexts of the arm's own cross-site pages (their CDP rows are the arm's own traffic). */
  readonly browserContextIds: readonly string[]
  readonly inWindowReadbacks: readonly RecordedProveExchange[]
}

/** Why a cross-site arm window is not attributable to its cross-site page alone. */
export interface CrossSiteWindowBreach {
  readonly reasonCode: 'cross_site_window_contaminated' | 'cross_site_readback_not_read'
  readonly reason: string
}

/** The first breach across `windows` (`null`: every window holds only its arm's cross-site hops and readbacks). */
export function crossSiteWindowBreach(
  state: RoundState,
  windows: readonly CrossSiteArmWindow[],
): CrossSiteWindowBreach | null {
  for (const w of windows) {
    for (const rb of [w.before, ...w.inWindowReadbacks, w.after])
      if (!isReplaySafeReadMethod(rb.method))
        return {
          reasonCode: 'cross_site_readback_not_read',
          reason: `${w.label} arm readback ${rb.exchangeId} (${rb.method}) is not a replay-safe read: observe must only read the victim state`,
        }
    const open = roundHostOrder(state, w.before.exchangeId).doneOrder
    const close = roundHostOrder(state, w.after.exchangeId).sentOrder
    if (open === null || close === null)
      return {
        reasonCode: 'cross_site_window_contaminated',
        reason: `${w.label} arm readbacks carry no host order stamps: the window cannot be proven free of other traffic`,
      }
    const allowed = new Set([w.before, w.after, ...w.inWindowReadbacks].map(e => e.exchangeId))
    const ownActors = new Set(w.browserContextIds.map(crossSiteContextActor))
    const intruder = state.exchanges.find(e => {
      if (allowed.has(e.exchangeId)) return false
      if (e.roleTag === CROSS_SITE_CDP_TAG && ownActors.has(e.actorPersona)) return false
      const o = roundHostOrder(state, e.exchangeId)
      // Unstamped: its commit order inside the bracket is the only order fact, so it fails closed there.
      if (o.sentOrder === null || o.doneOrder === null)
        return e.seq > w.before.seq && e.seq < w.after.seq
      return o.sentOrder < close && o.doneOrder > open
    })
    if (intruder !== undefined)
      return {
        reasonCode: 'cross_site_window_contaminated',
        reason:
          `${w.label} arm window holds exchange ${intruder.exchangeId} (${intruder.method}) beside its cross-site page: the arm ` +
          'callback may only open the cross-site page (move preparation into setup)',
      }
  }
  return null
}
