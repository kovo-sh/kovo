/** tenancy_canary stage: probe-state window, anchor readback plane and BH95 host-ordered windows (pure). */
import type { TenancyCanaryExchange, TenancyCanaryMode } from './tenancy-types.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { sealFactTranscript } from './created-location-id.ts'
import { normStr } from './tenant-identity.ts'
import { targetsExactObject } from './tenancy-secondary-fk-primitives.ts'
import { mutationMayHaveCommitted } from './tenancy-window-soundness.ts'
// C-BIND-2G: this stage selects nothing on its own; the sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).

/**
 * C60-BATCH-10: one legacy host-window EvidenceView of distinct facts (a repeated exchange id seals its first fact).
 * Order and request bodies are read only through it, never from raw `seq` / body custody fields. The view reads only
 * host order and the request plane, so a statusless fact seals as status `0` (as `orderDomains` does): the seal would
 * otherwise leave it out and an unplaced statusless hop would veto every window it may not lie in.
 */
const sealFacts = (fs: Iterable<FactExchange>): EvidenceView | null => {
  const byId = new Map<string, FactExchange>()
  for (const f of fs)
    if (!byId.has(f.exchangeId)) byId.set(f.exchangeId, { ...f, status: f.status ?? 0 })
  return sealFactTranscript([...byId.values()])
}
/** The sealed ref of fact `f` in view `v` (`null` = no view, or an exchange the view never admitted). */
function factRef(v: EvidenceView | null, f: FactExchange) {
  const r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? r : null
}
/** C78-W0 `Before`: sealed host order places `a` strictly before `b` (unsealed, unordered, concurrent: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'tenancy_window_arm_not_before')
function placedBefore(v: EvidenceView | null, a: FactExchange, b: FactExchange): boolean {
  const arms = { a: a.exchangeId, b: b.exchangeId }
  return !!v && evaluateObligationTree(BEFORE, v, { arms, groups: {} }).ok
}
/** The raw-graph exchange carried a host `seq`: its fact key is `exchangeId#seq` (a seq-less fact's seq is its index). */
const sequenced = (x: TenancyCanaryExchange): boolean => oracleFactId(x) !== x.exchangeId
/**
 * May fact `x` have taken effect inside the window `open` -> `close` (`null` = unbounded on that side), whose other cited
 * arms are `arms`? Veto polarity: `x` lies outside only when sealed host order (`placeIn`) places it before `open` and
 * before every other cited arm, or after `close` and after every other cited arm. An unsealed arm, a mixed-stamp
 * (`unplaced`) or straddling (`overlapping`) placement may lie inside (fail closed). Callers never pass a cited arm as `x`.
 */
function mayLieInSealedWindow(
  v: EvidenceView | null,
  x: FactExchange,
  open: FactExchange | null,
  close: FactExchange | null,
  arms: readonly FactExchange[] = [],
): boolean {
  const rx = factRef(v, x),
    ro = open === null ? null : factRef(v, open),
    rc = close === null ? null : factRef(v, close)
  if (!v || !rx || (open !== null && !ro) || (close !== null && !rc)) return true
  const placement = v.placeIn(rx, { open: ro, close: rc })
  if (foldPlacementForVeto(placement)) return true
  const side = placement === 'before' ? [close, ...arms] : [open, ...arms]
  return !side.every(a => {
    const ra = a && factRef(v, a)
    return a === null || (!!ra && v.order(rx, ra) === placement)
  })
}
/** A committed-or-uncertain write that names object `id` (any actor), or any such write by the owner's tenant. */
export const mayChangeObject = (
  x: TenancyCanaryExchange,
  f: FactExchange,
  id: string,
  ownerTenant: string,
): boolean =>
  !f.isReadOperation &&
  mutationMayHaveCommitted(f) &&
  (targetsExactObject(x, id, f) || normStr(x.actorTenant) === ownerTenant)

/**
 * A refusal says something about the object the probe read only while that object stayed the same between the two: an
 * owner who archives a public object after the probe makes the later control a 404 on a safe app, and one who publishes
 * it after an early control makes the probe a 200. Holds when every write completed before both the probe and the control
 * were sent, or was sent after both completed, whichever of the two came first. `before` is the caller's strict host
 * order; a write it cannot place may lie between (fail closed).
 */
export const controlBindsProbeState = <T>(
  probe: T,
  control: T,
  writes: readonly T[],
  before: (a: T, b: T) => boolean,
): boolean =>
  writes.every(
    w => (before(w, probe) && before(w, control)) || (before(probe, w) && before(control, w)),
  )
/**
 * BH90: a read-mode control that may not have completed before the probe was sent witnesses the probed object's state
 * only when nothing that may have changed that state lies between the probe and the control: a committed-or-uncertain
 * mutation of the exact target (any actor: an owner privatize / delete) or any principal_b-tenant mutation. `seq` is
 * completion-ordered, so sealed host order places the window; an unplaceable mutation in a stamped run counts (fail
 * closed). A pre-probe control binds symmetrically (W2A-B P0-5, `controlBindsProbeState`). Returns the control predicate,
 * applied to every selector's pick (boundary-witness E1, `findDeniedControl`, the unauth private witness);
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
  const muts: FactExchange[] = [],
    view = sealFacts(graph.exchangesById.values())
  for (const x of pool) {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === pf.exchangeId || f.exchangeId === anchorKey) continue
    if (mayChangeObject(x, f, victimId, victimTenant)) muts.push(f)
  }
  return c => {
    const cf = graph.exchangesById.get(oracleFactId(c))
    if (!cf) return false
    const writes = muts.filter(m => m.exchangeId !== cf.exchangeId)
    return controlBindsProbeState(pf, cf, writes, (a, b) => placedBefore(view, a, b))
  }
}
/**
 * BH95: may exchange `x` have taken effect inside the anchor -> `end` proof window? `seq` is completion order, so host
 * event order places it (sealed `placeIn`, the probe a cited arm when it is not the end); a seq-less exchange may.
 */
export function hostWindowOf(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
): (x: TenancyCanaryExchange) => boolean {
  const arm = (e: TenancyCanaryExchange) =>
    sequenced(e) ? (graph.exchangesById.get(oracleFactId(e)) ?? null) : null
  const view = sealFacts(graph.exchangesById.values()),
    pa = arm(probe),
    mid = end === probe || !pa ? [] : [pa]
  return x => {
    const xa = arm(x)
    return !xa || mayLieInSealedWindow(view, xa, arm(anchor), arm(end), mid)
  }
}
