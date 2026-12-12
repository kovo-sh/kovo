/** tenancy_canary stage: probe-state window, anchor readback plane and BH95 host-ordered canaryCore windows (pure). */
import type { TenancyCanaryExchange, TenancyCanaryMode } from './tenancy-canary.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { normStr, oracleFactId, safeSerialize, sameConcreteTarget } from './tenancy-visibility.ts'
import { sameRequestPlane } from './tenancy-peer-unauth.ts'
import { hasRangeHdr, targetsExactObject } from './tenancy-secondary-fk.ts'
import { mutationMayHaveCommitted } from './tenancy-window-soundness.ts'
import { mayLieInWindow, precedes } from '../support/host-window.ts'
// C-BIND-2G: this stage selects nothing on its own; the tenancy-canary.ts sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
import type { RecordedRequest } from '../support/evidence-binding.ts'

/**
 * BH49: a write/delete afterRead re-reads the victim before-read's exact request plane (concrete target, origin / Host,
 * query and raw non-transport headers in both directions, body), never a Range slice: a 404 or canary-less readback under
 * another tenant-context selector proves nothing about the probe.
 */
export const isReadbackOfAnchor = (
  x: TenancyCanaryExchange,
  y: TenancyCanaryExchange,
  a: FactExchange,
  b: FactExchange,
) =>
  sameConcreteTarget(a, b) &&
  sameRequestPlane(x, a, y, b) &&
  !hasRangeHdr(y, b) &&
  safeSerialize(a.requestJson ?? a.requestBody ?? null) ===
    safeSerialize(b.requestJson ?? b.requestBody ?? null)
/**
 * BH90: a read-mode control that may not have completed before the probe was sent witnesses the probed object's state
 * only when nothing that may have changed that state lies between the probe and the control: a committed-or-uncertain
 * mutation of the exact target (any actor: an owner privatize / delete) or any victim-tenant mutation. `seq` is
 * completion-ordered, so host order (`precedes` / `mayLieInWindow`) places the window; an unplaceable mutation in a
 * stamped run counts (fail closed). Pre-probe controls are left to the anchor -> probe window. Returns the control
 * predicate, applied to every selector's pick (boundary-witness E1, `findDeniedControl`, the unauth private witness);
 * the final pick is gated by its bare id, so every same-id exchange must pass (fail closed on id reuse).
 */
export function probeStateBound(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  anchorKey: string,
  pf: FactExchange,
  victimId: string,
  victimTenant: string,
  mode: TenancyCanaryMode,
): (c: TenancyCanaryExchange) => boolean {
  if (mode !== 'read') return () => true
  const muts: FactExchange[] = []
  for (const x of pool) {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === pf.exchangeId || f.exchangeId === anchorKey) continue
    if (f.isReadOperation || !mutationMayHaveCommitted(f)) continue
    if (targetsExactObject(x, victimId, f) || normStr(x.actorTenant) === victimTenant) muts.push(f)
  }
  return c => {
    const cf = graph.exchangesById.get(oracleFactId(c))
    if (!cf) return false
    if (precedes(cf, pf)) return true // pre-probe control: the anchor -> probe window decides
    return !muts.some(m => m.exchangeId !== cf.exchangeId && mayLieInWindow(m, pf, cf))
  }
}
/** BH95: `x` (fact `xf`) was surely sent after `y` (fact `yf`) completed; seq-less never is. */
export const surelyAfter = (
  x: TenancyCanaryExchange,
  xf: FactExchange,
  y: TenancyCanaryExchange,
  yf: FactExchange,
): boolean => typeof x.seq === 'number' && typeof y.seq === 'number' && precedes(yf, xf)
/**
 * BH95: a bound attacker collection baseline (seq strictly inside anchor -> probe) binds only when host order places it
 * surely after the anchor and surely before the probe; a seq-window-only candidate still opens the post-baseline scan.
 */
export const baselineHostBound = (
  anchorF: FactExchange,
  f: FactExchange,
  probeF: FactExchange,
): boolean => precedes(anchorF, f) && precedes(f, probeF)
/**
 * BH95: may fact `x` lie between the earliest attacker baseline (`starts`, every bound or seq-window candidate) and the
 * probe? Host event order places it (`mayLieInWindow`, the other baselines cited arms); no placed baseline: it may.
 */
export function baselineWindowOf(
  graph: EvidenceFactGraph,
  starts: readonly TenancyCanaryExchange[],
  probe: FactExchange,
): (x: FactExchange) => boolean {
  const bases = starts.flatMap(b => graph.exchangesById.get(oracleFactId(b)) ?? [])
  if (bases.length === 0) return () => true
  const open = bases.reduce((a, b) => (b.seq < a.seq ? b : a))
  const arms = bases.filter(b => b !== open)
  return x => mayLieInWindow(x, open, probe, arms)
}
/**
 * BH95: may exchange `x` have taken effect inside the anchor -> `end` proof window? `seq` is completion order, so host
 * event order places it (`mayLieInWindow`, the probe a cited arm when it is not the end); a seq-less exchange may.
 */
export function hostWindowOf(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
): (x: TenancyCanaryExchange) => boolean {
  const arm = (e: TenancyCanaryExchange) =>
    typeof e.seq === 'number' ? (graph.exchangesById.get(oracleFactId(e)) ?? null) : null
  const pa = arm(probe),
    mid = end === probe || !pa ? [] : [pa]
  return x => {
    const xa = arm(x)
    return !xa || mayLieInWindow(xa, arm(anchor), arm(end), mid)
  }
}
