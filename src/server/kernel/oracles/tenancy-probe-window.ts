/** tenancy_canary stage: probe-state window, anchor readback plane and BH95 host-ordered canaryCore windows (pure). */
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { evaluateObligationTree, need, quiet } from '../primitives/index.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import {
  isMethodOverridden,
  requestContainsLiteral,
  sameConcreteTarget,
} from '../support/tenancy-visibility-helpers.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'
import { sameRequestPlane } from './tenancy-peer-unauth.ts'
import {
  dataPayloadContainsCanary,
  hasRangeHdr,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
} from '../support/tenancy-window-soundness.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
// C-BIND-2G: this stage selects nothing on its own; the tenancy-canary.ts sites that cite its picks bind them
// through `bindEvidence`. New kernel oracle files import the binding module (evidence-binding coverage guard).
import type { RecordedRequest } from '../support/evidence-binding.ts'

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
/** C78-W0 `Quiet`: no group member may lie in the probe -> control window (an empty group is vacuously quiet). */
const PROBE_CONTROL_QUIET = quiet(
  'probe',
  'control',
  'muts',
  'tenancy_probe_control_window_unquiet',
)
/** W2A-B P0-5: the symmetric leg: no group member may lie in the pre-probe control -> probe window. */
const CONTROL_PROBE_QUIET = quiet(
  'control',
  'probe',
  'muts',
  'tenancy_control_probe_window_unquiet',
)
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

/**
 * BH49: a write/delete afterRead re-reads the principal_b before-read's exact request plane (concrete target, origin / Host,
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
  sameSealedRequestBody(a, b)
/** Both request bodies read whole through one sealed view, and equal as the fact graph decodes them (unobservable: no). */
function sameSealedRequestBody(a: FactExchange, b: FactExchange): boolean {
  const v = sealFacts([a, b]),
    [ba, bb] = v ? [sealedRequestBody(v, a), sealedRequestBody(v, b)] : [null, null]
  return !!ba && !!bb && safeSerialize(ba.json ?? ba.text) === safeSerialize(bb.json ?? bb.text)
}
/**
 * BH90: a read-mode control that may not have completed before the probe was sent witnesses the probed object's state
 * only when nothing that may have changed that state lies between the probe and the control: a committed-or-uncertain
 * mutation of the exact target (any actor: an owner privatize / delete) or any principal_b-tenant mutation. `seq` is
 * completion-ordered, so sealed host order (`order` / `placeIn`) places the window; an unplaceable mutation in a
 * stamped run counts (fail closed). A pre-probe control binds symmetrically: nothing may lie in control -> probe
 * either (W2A-B P0-5). Returns the control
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
  const muts: FactExchange[] = [],
    view = sealFacts(graph.exchangesById.values())
  for (const x of pool) {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === pf.exchangeId || f.exchangeId === anchorKey) continue
    if (f.isReadOperation || !mutationMayHaveCommitted(f)) continue
    if (targetsExactObject(x, victimId, f) || normStr(x.actorTenant) === victimTenant) muts.push(f)
  }
  return c => {
    const cf = graph.exchangesById.get(oracleFactId(c))
    if (!cf) return false
    const group = muts.flatMap(m => (m.exchangeId === cf.exchangeId ? [] : [m.exchangeId]))
    if (group.length === 0) return true
    const arms = { probe: pf.exchangeId, control: cf.exchangeId }
    const ctx = { arms, groups: { muts: group } }
    // W2A-B P0-5: a pre-probe control (a tenant denial before a parent publish) binds probe-time state only while the
    // control -> probe window is quiet too: the veto is symmetric, never deferred to the anchor -> probe window.
    const spec = placedBefore(view, cf, pf) ? CONTROL_PROBE_QUIET : PROBE_CONTROL_QUIET
    return !!view && evaluateObligationTree(spec, view, ctx).ok
  }
}
/** BH95: `x` (fact `xf`) was surely sent after `y` (fact `yf`) completed; seq-less never is. */
export const surelyAfter = (
  x: TenancyCanaryExchange,
  xf: FactExchange,
  y: TenancyCanaryExchange,
  yf: FactExchange,
): boolean => sequenced(x) && sequenced(y) && placedBefore(sealFacts([yf, xf]), yf, xf)
/**
 * BH95: a bound principal_a collection baseline (seq strictly inside anchor -> probe) binds only when host order places it
 * surely after the anchor and surely before the probe; a seq-window-only candidate still opens the post-baseline scan.
 */
export const baselineHostBound = (
  anchorF: FactExchange,
  f: FactExchange,
  probeF: FactExchange,
): boolean => {
  const v = sealFacts([anchorF, f, probeF])
  return placedBefore(v, anchorF, f) && placedBefore(v, f, probeF)
}
/**
 * BH95: may fact `x` lie between the earliest principal_a baseline (`starts`, every bound or seq-window candidate) and the
 * probe? Sealed host order places it (`placeIn`, the other baselines cited arms); no placed baseline: it may.
 */
export function baselineWindowOf(
  graph: EvidenceFactGraph,
  starts: readonly TenancyCanaryExchange[],
  probe: FactExchange,
): (x: FactExchange) => boolean {
  const bases = starts.flatMap(b => graph.exchangesById.get(oracleFactId(b)) ?? [])
  if (bases.length === 0) return () => true
  // Outside only when placed before every baseline and the probe, or after all of them: no earliest pick is needed.
  const view = sealFacts([...graph.exchangesById.values()]),
    [open, ...arms] = bases
  return x => mayLieInSealedWindow(view, x, open!, probe, arms)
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

/**
 * GET-method state change (cross-tenant write / delete). A decoded read-op probe may settle a write / delete only as a
 * bare REST `GET` (no method override: a GraphQL query, an RPC read, `HEAD` / `OPTIONS` stay reads), beside the causal
 * durable before -> after delta and the same-target denied control canaryCore already requires, PLUS:
 *  - quiet window: once a `GET` may mutate, so may every exchange. No exchange of ANY method that may have committed
 *    (`mutationMayHaveCommitted`: only a C47 non-committing refusal stays out) may lie in the sealed `beforeRead` ->
 *    `afterRead` host window beside the three cited arms;
 *  - delete durability: the `beforeRead` canary is no one-shot slot. A second, earlier owner render of the same request
 *    plane carried it with no possibly-committing exchange between the two renders. A flash slot or a consume-on-read
 *    feed renders once, whether as HTML or as a structured JSON record keyed by the principal_b id, so no response shape
 *    skips this repeatability witness.
 * `null` = admitted (a non-read-op probe always is); every code only adds a rejection.
 */
export function getProbeReject(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  before: TenancyCanaryExchange,
):
  | 'write_delete_probe_is_read_op'
  | 'get_probe_window_uncited_exchange'
  | 'get_probe_before_canary_not_durable'
  | null {
  const probe = input.probeExchange,
    after = input.afterReadExchange,
    pf = graph.exchangesById.get(oracleFactId(probe)),
    bf = graph.exchangesById.get(oracleFactId(before))
  if (!pf?.isReadOperation) return null
  if (!bf || pf.transport !== 'rest' || pf.method.toUpperCase() !== 'GET' || isMethodOverridden(pf))
    return 'write_delete_probe_is_read_op'
  const cited = new Set([before, probe, ...(after ? [after] : [])].map(oracleFactId))
  const pool = [
    ...(input.victimSetupExchange ? [input.victimSetupExchange] : []),
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ].filter(ex => !cited.has(oracleFactId(ex)))
  // A missing afterRead rejects later (`missing_or_invalid_after_readback`); the window then opens at the probe.
  if (committedInWindow(graph, pool, before, after ?? probe, probe))
    return 'get_probe_window_uncited_exchange'
  if (input.mode !== 'delete') return null
  return secondRender(graph, pool, before, bf, input.victimCanary)
    ? null
    : 'get_probe_before_canary_not_durable'
}
/** A pool exchange that may lie in the sealed `open` -> `close` window and may have committed (any method). */
function committedInWindow(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  open: TenancyCanaryExchange,
  close: TenancyCanaryExchange,
  mid: TenancyCanaryExchange,
): boolean {
  const inWin = hostWindowOf(graph, open, close, mid)
  return pool.some(ex => {
    const ef = graph.exchangesById.get(oracleFactId(ex))
    return inWin(ex) && (!ef || mutationMayHaveCommitted(ef)) // unobservable: may have committed
  })
}
/** An earlier owner render of `before`'s exact request plane carrying the canary, quiet up to `before`. */
function secondRender(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  before: TenancyCanaryExchange,
  bf: FactExchange,
  canary: string,
): boolean {
  return pool.some(ex => {
    const ef = graph.exchangesById.get(oracleFactId(ex))
    return (
      !!ef &&
      !isAnonExchange(ex) &&
      !isStaleGenerationEvidence(ex) &&
      normStr(ex.actorPersona) === normStr(before.actorPersona) &&
      normStr(ex.actorTenant) === normStr(before.actorTenant) &&
      isHttp2xx(ef.status) &&
      ef.semanticOutcome === 'ok' &&
      !ef.hasTypedDenialError &&
      isReadbackOfAnchor(before, ex, bf, ef) &&
      !requestContainsLiteral(ef, canary) &&
      dataPayloadContainsCanary(ex, ef, canary) &&
      sequenced(ex) &&
      sequenced(before) &&
      placedBefore(sealFacts([ef, bf]), ef, bf) &&
      !committedInWindow(
        graph,
        pool.filter(p => oracleFactId(p) !== oracleFactId(ex)),
        ex,
        before,
        before,
      )
    )
  })
}
