/**
 * OB-W1C (`DECISION: OBJ-BIND-SCOPE: a`) / OB-B1: the tenancy canary's principal_b-node binding on the k2 object-binding
 * selector and graph.
 *
 * OB-B1 anchor cutover: the pure selector (`selectBoundObjectLeg`) is the sole authority on WHICH object a probe binds.
 * The binding starts from the innermost canary record of the owner anchor's response (or, when it has none, the
 * oracle's fallback id: the S6 sub-resource, the W10 created object, the CWE-306 claim's id). A read-mode selection of
 * another object (a nested-entity ancestor, a same-response minted FK, an earlier-round parent, a B10a listing FK)
 * promotes the binding to it; every other outcome (the start node itself, a veto, an unsealable transcript) leaves the
 * start node bound, so a probe that addresses no object the selector admits faces the oracle's own target gates as an
 * unpromoted claim. A `listed_fk` promotion also needs the oracle's B10a listing audience witness.
 *
 * OB-B2 PRG cutover: a server-rendered Post-Redirect-Get node binds ONLY through the k2 PRG leg (`prgNodeBinding`, over
 * the same sealed view): the oracle's W10 created-object binding reads its verdict, and no legacy PRG binding remains. A
 * refused PRG is final: it never falls through to a legacy HTML readback binding.
 *
 * OB-R5 sole graph authority: the selector's `prg_unbound` and `foreign_held` vetoes refute the claim. The graph then
 * replays the bound node on the sealed transcript at its selected mint (`graphNodeRefutation`, the one tenancy entry
 * into `resolveObjectBindingGraph`, shared with the secondary-FK oracle), consumed in REFUTATION polarity only: a graph
 * code whose `GRAPH_CODE_ROLE` is `refutes` rejects the claim; every other graph verdict leaves the binding untouched, so
 * the graph never buys recall. Baseline ids (no wire mint) and credential-free probes (no prober principal) carry no
 * node the selector or the graph can refute. OB R6: a sealed ledger creation bracket of the mint (`ledgerBracketOrigin`)
 * is replayed as a second `list_bracket_created` origin in the same refutation polarity.
 *
 * GEN10-W2 own-ID alias: a read probe addressing an own-ID alias of the bound id binds it only through
 * `bindOwnIdAlias` over the SAME sealed view the selector reads (`ownIdAlias`); the oracle supplies only its probe-side
 * eligibility and prior-run sighting reads.
 *
 * k2 module: every k3 oracle primitive it reads (the canary's anchor and alias reads, `tenancy-location-id.ts`'s
 * transcript seal) arrives through the required `VictimNodePort`, so no oracle edge enters the support layer.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { hostTenantHandle, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import type { AddressRequest } from './object-address-planes.ts'
import type { ShareFlagPredicate } from './object-binding-audience.ts'
import { ledgerBracketOrigin } from './object-binding-bracket.ts'
import { bindOwnIdAlias, resolveObjectBindingGraph } from './object-binding-graph.ts'
import { selectBoundObjectLeg } from './object-binding-legs.ts'
import type { ObjectBindingLegsCase, PriorRunExchange } from './object-binding-legs.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import type { ScopeAnchorClaim } from './object-binding-scope.ts'
import { prgObjectLeg, prgStartIds } from './object-binding-prg-legs.ts'
import type { PrgArm, PrgClaim } from './object-binding-prg-legs.ts'
import { sealedResponseHeaderValues } from './object-binding-types.ts'
import type {
  BindingExchange,
  BindingView,
  EffectClaim,
  ObjectBindingRejectCode,
  OriginProvenance,
  SlotRole,
} from './object-binding-types.ts'
import type { BoundObjectLeg, BoundObjectVeto } from './object-binding-legs.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'
import { isStaleGenerationEvidence } from './tenancy-window-soundness.ts'

/** One tenancy evaluation's principal_b-node facts (every member required: an absent fact is an explicit `null`). */
export interface VictimNodeCase {
  readonly anchor: TenancyCanaryExchange
  /** Fact id (`exchangeId#seq`) of principal_b's mint exchange (the read anchor itself in `read` mode). */
  readonly mintedFactKey: string
  /** The legacy fallback id: the S6 sub-resource, the W10 created object, or the CWE-306 claim's id (`null` = none). */
  readonly fallbackId: string | null
  /** The canary's sequenced exchange pool (anchor, probe, readbacks, controls, transcript). */
  readonly pending: readonly TenancyCanaryExchange[]
  /** OB-B1: the prior-run grants' OWN fact graph (an independent timeline, sealed apart, never merged into `graph`). */
  readonly priorRun: EvidenceFactGraph
}

/** The claim shape: a baseline id (no wire mint), a credential-free probe (CWE-306), a same-tenant peer probe. */
export interface VictimClaimShape {
  readonly isBaseline: boolean
  readonly unauth: boolean
  readonly peer: boolean
}

/** A bound principal_b node: its id (`null` = unbound). */
export interface BoundNode {
  readonly id: string | null
}

/**
 * The selector-bound principal_b node the oracle's gates read: the bound id, every id its vetoes cover (the innermost canary
 * record is kept beside a promoted id), and the probe audience (`b10a_listing`: a listing probe bound an FK).
 */
export interface AnchoredNode extends BoundNode {
  readonly vetoIds: readonly string[]
  readonly extraIds: readonly string[]
  readonly audience: 'exact' | 'b10a_listing'
}

/**
 * The bound principal_b node the oracle's gates read: the selector-bound node, widened by a GEN10-W2 own-ID alias
 * (`own_id_alias`: the alias joins `vetoIds` and `ownIds`, the principal_b-issued handle exemptions). `ownIds`: the bound id
 * and its alias.
 */
export interface BoundVictimNode extends BoundNode {
  readonly vetoIds: readonly string[]
  readonly extraIds: readonly string[]
  readonly audience: AnchoredNode['audience'] | 'own_id_alias'
  readonly ownIds: readonly string[]
}

/** The canary's own reads of the anchor and the probe (k3 oracle primitives; every member required). */
export interface AnchorReadPort {
  /** The id of the innermost record holding the canary in the anchor's response (`null`: none). */
  readonly innermostRecord: (
    graph: EvidenceFactGraph,
    anchor: TenancyCanaryExchange,
    input: TenancyCanaryInput,
  ) => string | null
  /** C10 cliff 5: bound id `id` unless the probe lists the canary off it (`null`: an off-target listed canary). */
  readonly listedTarget: (
    graph: EvidenceFactGraph,
    input: TenancyCanaryInput,
    id: string | null,
    inner: string | null,
  ) => string | null
  /** B10a: a post-probe named stranger's denial scopes the listing probe's audience of FK `fk`. */
  readonly listingAudience: (
    graph: EvidenceFactGraph,
    anchor: TenancyCanaryExchange,
    input: TenancyCanaryInput,
    pool: readonly TenancyCanaryExchange[],
    fk: string,
  ) => boolean
}

/** The canary's GEN10-W2 own-ID alias reads (k3 oracle primitives, `tenancy-created-id.ts`; every member required). */
export interface OwnIdAliasReadPort {
  /**
   * The read probe may address an own-ID alias of bound id `id`: a replay-safe, non-overridden verb (the probe could
   * not itself have changed the object) that neither addresses `id` nor lists the canary in its data.
   */
  readonly probe: (graph: EvidenceFactGraph, input: TenancyCanaryInput, id: string) => boolean
  /** Veto polarity: a prior-run exchange sighted `alias`. */
  readonly priorRunSighted: (input: TenancyCanaryInput, alias: string) => boolean
}

/** The canary's sealed-transcript primitives (`tenancy-location-id.ts`; every member required). */
export interface TranscriptSealPort {
  /** The sealed evidence view over the graph's exchanges (`null` = the seal refused the transcript). */
  readonly sealFactTranscript: (fs: readonly FactExchange[]) => EvidenceView | null
  /** The exchange's host custody principal (`null` = credential-free). */
  readonly factPrincipalKey: (f: FactExchange) => PrincipalCustodyKey | null
  /** The exchange's sealed address request in view `v`. */
  readonly sealedAddressRequest: (v: EvidenceView, f: FactExchange) => AddressRequest
}

/** Every k3 oracle primitive the principal_b-node binding reads, injected by the canary (every member required). */
export interface VictimNodePort {
  readonly anchor: AnchorReadPort
  readonly alias: OwnIdAliasReadPort
  readonly seal: TranscriptSealPort
}

export interface VictimNodeRefutation {
  readonly kind: 'refuted'
  readonly code: ObjectBindingRejectCode
  readonly detail: string
}

/** The selector-bound node (with its own-ID alias), or the graph's refutation of it. */
export type VictimNodeBinding =
  | ({ readonly kind: 'bound' } & BoundVictimNode)
  | VictimNodeRefutation

/**
 * OB-R5 sole graph authority: the role of every k2 graph code in a tenancy claim, exhaustive over
 * `ObjectBindingRejectCode` (a new graph leg fails `tsc` until it is classified here), in legacy ladder order:
 *   - `refutes`: a registered refutation (`reject-codes/tenancy.ts`) proved on wire facts the graph reads exactly as the
 *     oracle claimed them (custody: the prober is the owner or minted the id itself; the probe's own data lacks the
 *     canary): the graph rejects the claim;
 *   - `ladder`: a registered refutation of a leg the graph decides on its own model of the claim (address shape,
 *     audience, share flags, a query-plane integer's baseline-id gate) where the oracle's legacy ladder carries its own
 *     target / share / public / baseline-id gates, so the ladder surfaces it in its order and the graph never pre-empts
 *     it (a baseline-id input gate is no refutation of a clean twin's later gates);
 *   - `unjudged`: an absent proof (a custody gap, a missing control): the graph never judged the claim.
 * Refutation polarity only: no role ever credits a binding.
 */
const GRAPH_CODE_ROLE = {
  owner_is_probe_principal: 'refutes',
  canary_absent_from_probe_data: 'refutes',
  baseline_object_in_attacker_collection: 'refutes',
  baseline_id_invalid: 'ladder',
  shared_container_entitled: 'ladder',
  probe_target_object_mismatch: 'ladder',
  victim_anchor_public_or_shared: 'ladder',
  victim_object_binding_missing: 'unjudged',
  victim_anchor_unverified: 'unjudged',
  intervening_share_or_grant: 'unjudged',
  missing_same_operation_denied_control: 'unjudged',
  negative_control_missing_or_csrf: 'unjudged',
  unattested_seed_lacks_non_entitlement: 'unjudged',
  tenant_relation_undecidable: 'unjudged',
} as const satisfies Record<ObjectBindingRejectCode, 'refutes' | 'ladder' | 'unjudged'>

/**
 * OB-R5: the selector vetoes that refute the claim, surfaced as the registered code the oracle's legacy ladder names for
 * the same fact (`null`: an unaddressed or ambiguous probe leaves the start node bound for the oracle's own gates):
 *   - `foreign_held`: the probe addresses a container id a non-owner exchange holds, so its target is no owner-exclusive
 *     object of the principal_b (the ladder's `probe_target_object_mismatch`);
 *   - `prg_unbound`: the node is PRG-created and its PRG leg refused the probe, so nothing binds (OB-B2: a refused PRG is
 *     final): a read (any non-write, non-delete effect) has no principal_b object binding. A write's or delete's refused PRG is already final in the oracle's
 *     W10 created-object binding (`prgNodeBinding`), and the ladder surfaces it after its earlier gates (a missing
 *     same-object anonymous control is a re-suppliable gap, never pre-empted by a refutation), so it is left there.
 */
function vetoCode(veto: BoundObjectVeto, effect: EffectClaim): ObjectBindingRejectCode | null {
  switch (veto) {
    case 'foreign_held':
      return 'probe_target_object_mismatch'
    case 'prg_unbound':
      return effect.kind === 'write' || effect.kind === 'delete'
        ? null
        : 'victim_object_binding_missing'
    case 'not_addressed':
    case 'ambiguous':
      return null
    default: {
      const unhandled: never = veto
      return unhandled
    }
  }
}

/** The selector's veto refutation of the claim, or `null` (a selection, or a veto the oracle's gates decide). */
function vetoRefutation(leg: BoundObjectLeg, effect: EffectClaim): VictimNodeRefutation | null {
  if (leg.kind !== 'vetoed') return null
  const code = vetoCode(leg.veto, effect)
  return code === null
    ? null
    : { kind: 'refuted', code, detail: `object-binding selector ${leg.veto}: ${leg.detail}` }
}

/** Binds the victim node on the selector, then lets the object-binding graph refute it (see the module header). */
export function victimNodeBinding(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: VictimNodeCase,
  shape: VictimClaimShape,
  port: VictimNodePort,
): VictimNodeBinding {
  const { isBaseline, unauth, peer } = shape
  if (isBaseline) {
    const canary = input.victimCanary
    return {
      kind: 'bound',
      id: canary,
      vetoIds: [canary],
      extraIds: [],
      audience: 'exact',
      ownIds: [canary],
    }
  }
  const inner = port.anchor.innermostRecord(graph, c.anchor, input)
  const start = inner ?? c.fallbackId
  const inputs =
    start === null
      ? null
      : victimLegsInputs(
          graph,
          input,
          c.anchor,
          c.mintedFactKey,
          c.pending,
          start,
          port.seal,
          c.priorRun,
        )
  const leg = inputs === null ? null : selectBoundObjectLeg(inputs.legs)
  const promoted =
    inputs === null || leg === null || input.mode !== 'read' || inner === null
      ? null
      : promotionOf(inputs.legs, leg, raw =>
          port.anchor.listingAudience(graph, c.anchor, input, c.pending, raw),
        )
  const id = port.anchor.listedTarget(graph, input, promoted?.id ?? start, inner)
  const extraIds = id !== null && inner !== null && inner !== id ? [inner] : []
  const anchored: AnchoredNode = {
    id,
    vetoIds: id === null ? [] : [id, ...extraIds],
    extraIds,
    audience: promoted?.leg.leg === 'listed_fk' ? 'b10a_listing' : 'exact',
  }
  const alias = unauth || peer ? null : ownIdAlias(graph, input, c.anchor, inputs, anchored, port)
  const bind = withAlias(anchored, alias) // GEN10-W2
  const refuted =
    unauth || bind.id === null || inputs === null || leg === null
      ? null
      : (vetoRefutation(leg, inputs.effect) ??
        graphRefutation(input, inputs, replayOf(inputs, leg, bind.id)))
  return refuted ?? { kind: 'bound', ...bind }
}

/** `node` widened by its own-ID `alias` (`null`: none), see {@link BoundVictimNode}. */
function withAlias(node: AnchoredNode, alias: string | null): BoundVictimNode {
  const ownIds = node.id === null ? [] : [node.id]
  return alias === null
    ? { ...node, ownIds }
    : {
        ...node,
        vetoIds: [...node.vetoIds, alias],
        audience: 'own_id_alias',
        ownIds: [...ownIds, alias],
      }
}

/**
 * GEN10-W2: the read probe's own-ID alias of the exactly bound id (a URL slug or second own id), bound ONLY by
 * `bindOwnIdAlias` over the selector's ONE sealed view (`anchor`: the owner's co-observing exchange), when the oracle
 * admits the probe (`alias.probe`) and no prior-run exchange sighted the alias (`alias.priorRunSighted`, veto polarity).
 * `null` on any doubt: an unsealed run, an unsealable anchor, a promoted or listing binding, a non-read claim.
 */
function ownIdAlias(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: TenancyCanaryExchange,
  inputs: VictimLegsInputs | null,
  bound: AnchoredNode,
  port: VictimNodePort,
): string | null {
  const id = bound.id
  if (input.mode !== 'read' || bound.audience !== 'exact' || id === null || inputs === null)
    return null
  if (!port.alias.probe(graph, input, id)) return null
  const owner = inputs.rowOfFact(oracleFactId(anchor))
  if (owner === null) return null
  const { view, ledger, probe } = inputs.legs
  const edge = bindOwnIdAlias({
    view,
    ledger,
    owner,
    probe,
    canonical: id,
    canary: input.victimCanary,
  })
  if (edge.kind !== 'alias_bound') return null
  return port.alias.priorRunSighted(input, edge.alias) ? null : edge.alias
}

type SelectedLeg = Extract<BoundObjectLeg, { readonly kind: 'selected' }>

/**
 * The selection's promotion of the start node to another object, with that object's id exactly as the probe sends it
 * (`null`: the selection is the start node itself, a veto, or a B10a listing FK without its audience witness).
 */
function promotionOf(
  legs: ObjectBindingLegsCase,
  leg: BoundObjectLeg,
  listingAudience: (raw: string) => boolean,
): { readonly id: string; readonly leg: SelectedLeg } | null {
  if (leg.kind !== 'selected' || leg.node === legs.node) return null
  const at = resolveScopedAddress(legs.probe.request, leg.node, [])
  const raw = at.kind === 'scoped' ? at.slots.find(s => s.folded === leg.node)?.exact : undefined
  if (raw === undefined || (leg.leg === 'listed_fk' && !listingAudience(raw))) return null
  return { id: raw, leg }
}

/** The graph replay of bound id `id`: the selection's own mint and claims when it selected `id`, else none. */
function replayOf(
  inputs: VictimLegsInputs,
  leg: BoundObjectLeg,
  id: string,
): {
  readonly node: AttestedObjectId
  readonly mint: BindingExchange
  readonly anchors: readonly ScopeAnchorClaim[]
} | null {
  const node = objectBindingKey(victimPrivateObjectHandle(id))
  if (node === null) return null
  return leg.kind === 'selected' && leg.node === node && leg.nodeMint !== null
    ? { node, mint: leg.nodeMint, anchors: leg.anchors }
    : { node, mint: inputs.mintRow, anchors: [] }
}

/** `f` as one sealed graph ledger row of view `v` (`null` = the seal refused it: unobservable). */
function bindingExchange(
  v: EvidenceView,
  f: FactExchange,
  custody: PoolCustody,
  seal: TranscriptSealPort,
): BindingExchange | null {
  const ref = v.ref(f.exchangeId)
  if ('kind' in ref) return null
  return {
    ref,
    principal: seal.factPrincipalKey(f),
    credentialFingerprint: custody.fingerprints.get(f.exchangeId) ?? null,
    tenant: hostTenantHandle(f.tenant),
    roleTier: f.role === null ? { kind: 'absent' } : { kind: 'host_attested', tier: f.role },
    origin: f.origin,
    request: seal.sealedAddressRequest(v, f),
    generation: custody.current.get(f.exchangeId) === true ? 'current' : 'superseded',
    responseHeaderValues: sealedResponseHeaderValues(v, ref, Object.keys(f.responseHeaders)),
  }
}

/** The pooled exchanges' host custody by fact id: credential fingerprint and broker generation. */
interface PoolCustody {
  /** A blank fingerprint is unrecorded; a transcript repeat wins (it is later). */
  readonly fingerprints: ReadonlyMap<string, string | null>
  /** `true`: every pooled exchange of the fact id carries no `evidenceInvalid` tag (no pool match: superseded). */
  readonly current: ReadonlyMap<string, boolean>
}

function poolCustody(pool: readonly TenancyCanaryExchange[]): PoolCustody {
  const fingerprints = new Map<string, string | null>()
  const current = new Map<string, boolean>()
  for (const x of pool) {
    const id = oracleFactId(x)
    fingerprints.set(id, x.credentialFingerprint?.trim() || null)
    current.set(id, current.get(id) !== false && !isStaleGenerationEvidence(x))
  }
  return { fingerprints, current }
}

/**
 * The prior-run grants as their own sealed view (`ObjectBindingLegsCase.priorRun`): `none` without grants;
 * `unsealable` when the seal refuses the timeline, a grant never entered its fact graph, or a row cannot be sealed.
 */
function priorRunView(
  prior: EvidenceFactGraph,
  grants: readonly TenancyCanaryExchange[],
  seal: TranscriptSealPort,
): ObjectBindingLegsCase['priorRun'] {
  if (grants.length === 0 && prior.exchanges.length === 0) return { kind: 'none' }
  if (grants.some(x => !prior.exchangesById.has(oracleFactId(x)))) return { kind: 'unsealable' }
  const view = seal.sealFactTranscript(prior.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  if (view === null) return { kind: 'unsealable' }
  const custody = poolCustody(grants)
  const ledger: PriorRunExchange[] = []
  for (const f of prior.exchanges) {
    const row = bindingExchange(view, f, custody, seal)
    if (row === null) return { kind: 'unsealable' }
    const body = view.rawBodyText(row.ref, 'response')
    const lossy =
      'kind' in body && body.suffix === 'pre_parsed_lossy' && f.responseJson !== undefined
    ledger.push({
      row,
      preParsed: lossy ? { kind: 'json', value: f.responseJson } : { kind: 'none' },
    })
  }
  return { kind: 'sealed', view, ledger }
}

/** The probe's claimed effect on the node, with its owner-side readbacks (`null` = no graph effect claim). */
function effectClaim(
  input: TenancyCanaryInput,
  ref: (x: TenancyCanaryExchange | undefined) => BindingExchange['ref'] | null,
): EffectClaim | null {
  const before = ref(input.beforeReadExchange),
    after = ref(input.afterReadExchange)
  switch (input.mode) {
    case 'read':
      return { kind: 'read' }
    case 'write':
      return after === null || !input.mutationCanary
        ? null
        : { kind: 'write', mutationCanary: input.mutationCanary, ownerAfter: after }
    case 'delete':
      return before === null || after === null
        ? null
        : { kind: 'delete', ownerBefore: before, ownerAfter: after }
    default:
      return null
  }
}

/** The fact id of each host exchange id the binding ledger may cite (`null`: two facts share it, ambiguous). */
export function factIdsByHostId(
  exchanges: readonly TenancyCanaryExchange[],
): ReadonlyMap<string, string | null> {
  const out = new Map<string, string | null>()
  for (const x of exchanges) {
    const id = oracleFactId(x)
    const had = out.get(x.exchangeId)
    out.set(x.exchangeId, had === undefined || had === id ? id : null)
  }
  return out
}

const sharePair = (key: string, value: string | number | boolean): string =>
  `${typeof value}\u0000${key}\u0000${String(value)}`

/**
 * OB-W2A prep 7: the wire-attested share / grant flag projection. A JSON `(key, scalar)` pair is a share flag when an
 * exchange the host attested as a share / grant mutation (`isShareOrGrantMutation`) sent it in its sealed request body:
 * the flag is read from what the attested mutation wrote, never from key or value vocabulary. An attested mutation
 * whose sealed request the view cannot read whole (absent from the ledger, a non-JSON or duplicate-key body, a walk
 * past the ceilings) may have set any flag: every pair is flagged (fail closed).
 */
function attestedShareFlags(
  exchanges: readonly TenancyCanaryExchange[],
  rowOfFact: (factId: string) => BindingExchange | null,
): ShareFlagPredicate {
  const pairs = new Set<string>()
  for (const x of exchanges) {
    if (x.isShareOrGrantMutation !== true) continue
    const body = rowOfFact(oracleFactId(x))?.request.body
    if (body === null) continue
    if (typeof body !== 'string') return () => true
    const doc = parseWireJsonText(body)
    if (doc.kind !== 'unique') return () => true
    const walk = walkJsonBounded(
      doc.value,
      leafVisitor((value, key) => void pairs.add(sharePair(key, value))),
    )
    if (walk.kind !== 'complete') return () => true
  }
  return (key, value) => value !== null && pairs.has(sharePair(key, value))
}

/** `build`'s predicate, built on its first call only (most graph verdicts never read a share flag). */
function lazyShareFlags(build: () => ShareFlagPredicate): ShareFlagPredicate {
  let built: ShareFlagPredicate | null = null
  return (key, value) => (built ??= build())(key, value)
}

/** The PRG claim of the probe over sealed ledger rows (`ref`: the row of one canary exchange, `null` = absent). */
function prgClaimOf(
  input: PrgRunInput,
  row: (x: TenancyCanaryExchange | undefined) => BindingExchange | null,
): PrgClaim {
  switch (input.mode) {
    case 'read':
      return { kind: 'read', baseline: row(input.attackerBaselineExchange) }
    case 'write':
      return {
        kind: 'write',
        ownerBefore: row(input.beforeReadExchange),
        ownerAfter: row(input.afterReadExchange),
        mutationCanary: input.mutationCanary ?? null,
      }
    default:
      return { kind: 'delete', ownerBefore: row(input.beforeReadExchange) }
  }
}

/** One evaluation's sealed graph inputs: the bound-object selector case, its effect claim, and the ledger readers. */
export interface VictimLegsInputs {
  readonly legs: ObjectBindingLegsCase
  readonly effect: EffectClaim
  readonly mintRow: BindingExchange
  readonly pool: readonly TenancyCanaryExchange[]
  readonly rowOfFact: (factId: string) => BindingExchange | null
}

/** ONE sealed view of the graph's facts with the probe and mint rows (`null`: unsealable, or the probe / mint absent). */
interface SealedRun {
  readonly view: EvidenceView
  readonly ledger: readonly BindingExchange[]
  readonly owner: PrincipalCustodyKey
  readonly probeRow: BindingExchange
  readonly mintRow: BindingExchange
  readonly pool: readonly TenancyCanaryExchange[]
  readonly refOf: (factId: string) => BindingExchange['ref'] | null
  readonly rowOfFact: (factId: string) => BindingExchange | null
  readonly row: (x: TenancyCanaryExchange | undefined) => BindingExchange | null
}

export function sealedRun(
  graph: EvidenceFactGraph,
  input: PrgRunInput,
  mintKey: string,
  pending: readonly TenancyCanaryExchange[],
  seal: TranscriptSealPort,
): SealedRun | null {
  const view = seal.sealFactTranscript(graph.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  const mint = graph.exchangesById.get(mintKey)
  const owner = mint ? seal.factPrincipalKey(mint) : null
  if (view === null || mint === undefined || owner === null) return null
  const pool = [...pending, ...(input.transcript ?? [])]
  const custody = poolCustody(pool)
  const rows = graph.exchanges.map(f => bindingExchange(view, f, custody, seal))
  const ledger = rows.filter((r): r is BindingExchange => r !== null)
  const refOf = (id: string) => ledger.find(r => r.ref === view.ref(id))?.ref ?? null
  const rowOfFact = (id: string) => {
    const ref = refOf(id)
    return ref === null ? null : (ledger.find(x => x.ref === ref) ?? null)
  }
  const row = (x: TenancyCanaryExchange | undefined) =>
    x === undefined ? null : rowOfFact(oracleFactId(x))
  const probeRow = row(input.probeExchange)
  const mintRow = rowOfFact(mintKey)
  if (ledger.length !== rows.length || probeRow === null || mintRow === null) return null
  return { view, ledger, owner, probeRow, mintRow, pool, refOf, rowOfFact, row }
}

/**
 * The bound-object selector case of node `victimId` minted at fact `mintKey`, over ONE sealed view of the graph's facts
 * (`null`: the seal refused the transcript, an exchange is unsealable, or the probe / mint / effect claim is absent).
 */
export function victimLegsInputs(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: TenancyCanaryExchange,
  mintKey: string,
  pending: readonly TenancyCanaryExchange[],
  victimId: string,
  seal: TranscriptSealPort,
  priorRun: EvidenceFactGraph,
): VictimLegsInputs | null {
  const mintedId = objectBindingKey(victimPrivateObjectHandle(victimId))
  const run = mintedId === null ? null : sealedRun(graph, input, mintKey, pending, seal)
  if (run === null || mintedId === null) return null
  const { view, ledger, owner, probeRow, mintRow, pool, refOf, rowOfFact } = run
  const effect = effectClaim(input, x => (x === undefined ? null : refOf(oracleFactId(x))))
  const anchorRow = run.row(anchor)
  if (effect === null) return null
  const hostIds = factIdsByHostId(pool)
  const legs: ObjectBindingLegsCase = {
    view,
    ledger,
    probe: probeRow,
    owner,
    node: mintedId,
    nodeMint: mintRow,
    shows: anchorRow === null || anchorRow === mintRow ? [mintRow] : [anchorRow, mintRow],
    canary: input.victimCanary,
    bindingLedger:
      input.bindingLedger === undefined
        ? { kind: 'absent' }
        : { kind: 'sealed', ledger: input.bindingLedger },
    refOf: id => {
      const fact = hostIds.get(id)
      return fact === undefined || fact === null ? null : refOf(fact)
    },
    priorRun: priorRunView(priorRun, input.priorRunGrants ?? [], seal),
    prg: prgClaimOf(input, run.row),
  }
  return { legs, effect, mintRow, pool, rowOfFact }
}

/** The canary input fields the sealed PRG run reads (every exchange the canary pools, plus the PRG claim). */
export type PrgRunInput = Pick<
  TenancyCanaryInput,
  | 'mode'
  | 'victimCanary'
  | 'mutationCanary'
  | 'victimSetupExchange'
  | 'attackerBaselineExchange'
  | 'beforeReadExchange'
  | 'probeExchange'
  | 'afterReadExchange'
  | 'controlExchanges'
  | 'anonExchanges'
  | 'transcript'
>

/**
 * The k2 PRG leg's verdict on the probe (OB-B2 sign-off gap 2: "not PRG" and "PRG refused" are distinct, so a refused PRG
 * never falls through to a legacy HTML binding):
 *   - `not_prg`: the mint has no PRG start id (a JSON create, no PRG source): other legs decide;
 *   - `bound`: exactly ONE PRG-created node binds (`id`: exactly as the create's `Location` / show page spells it);
 *   - `write_unlanded`: a write addresses the ONE node while its owner after-read never rendered the mutation canary (the
 *     id stands, the effect is unproven);
 *   - `refused`: the mint IS a PRG create and the leg refused the probe (or two nodes bind): nothing binds (fail closed);
 *   - `unsealed`: the seal refused the transcript, so the leg could not judge (the caller fails closed on a non-JSON
 *     create, the only kind with a PRG start id).
 */
export type PrgNodeBinding =
  | { readonly kind: 'not_prg' }
  | { readonly kind: 'bound'; readonly id: string; readonly arm: PrgArm }
  | { readonly kind: 'write_unlanded'; readonly id: string }
  | { readonly kind: 'refused'; readonly detail: string }
  | { readonly kind: 'unsealed' }

/**
 * OB-B2: the sole PRG binding of the probe over ONE sealed view of the graph's facts. The mint's PRG start id
 * (`prgStartIds`) is judged in full by the k2 PRG leg; exactly ONE bound (or write-unlanded) node binds, and anything
 * else on a PRG create (a refusal, two nodes) is `refused` (fail closed).
 */
export function prgNodeBinding(
  graph: EvidenceFactGraph,
  input: PrgRunInput,
  mintKey: string,
  seal: TranscriptSealPort,
): PrgNodeBinding {
  const opt = (x: TenancyCanaryExchange | undefined) => (x === undefined ? [] : [x])
  const pending = [
    ...opt(input.victimSetupExchange),
    input.probeExchange,
    ...opt(input.attackerBaselineExchange),
    ...opt(input.beforeReadExchange),
    ...opt(input.afterReadExchange),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]
  const run = sealedRun(graph, input, mintKey, pending, seal)
  if (run === null) return { kind: 'unsealed' }
  const sealed = {
    view: run.view,
    ledger: run.ledger,
    probe: run.probeRow,
    owner: run.owner,
    nodeMint: run.mintRow,
    canary: input.victimCanary,
    responseHeaderValues: (x: BindingExchange) => x.responseHeaderValues,
    prg: prgClaimOf(input, run.row),
  }
  type Refused = Extract<PrgNodeBinding, { kind: 'refused' }>
  const legs = prgStartIds(sealed).map((id): PrgNodeBinding => {
    const node = objectBindingKey(victimPrivateObjectHandle(id))
    const leg = node === null ? null : prgObjectLeg({ ...sealed, node })
    if (leg === null) return { kind: 'refused', detail: 'unkeyable_start_id' }
    if (leg.kind === 'bound') return { kind: 'bound', id, arm: leg.arm }
    if (leg.kind === 'not_prg') return { kind: 'not_prg' }
    if (leg.refusal === 'write_unlanded') return { kind: 'write_unlanded', id }
    return { kind: 'refused', detail: `${leg.refusal}` }
  })
  const hits = legs.filter(l => l.kind === 'bound' || l.kind === 'write_unlanded')
  if (hits.length === 1) return hits[0]!
  if (hits.length > 1) return { kind: 'refused', detail: `${hits.length} PRG nodes bind` }
  const refusals = legs.filter((l): l is Refused => l.kind === 'refused')
  return refusals.length > 0
    ? { kind: 'refused', detail: refusals.map(r => r.detail).join(', ') }
    : { kind: 'not_prg' }
}

/** The graph's refutation of the bound node replayed at `replay`, or `null` (never a credit). */
function graphRefutation(
  input: TenancyCanaryInput,
  inputs: VictimLegsInputs,
  replay: ReturnType<typeof replayOf>,
): VictimNodeRefutation | null {
  if (replay === null) return null
  const { legs, effect, pool, rowOfFact } = inputs
  const claim: GraphNodeClaim = {
    view: legs.view,
    ledger: legs.ledger,
    probe: legs.probe,
    owner: legs.owner,
    mint: replay.mint,
    node: replay.node,
    canary: input.victimCanary,
    anchors: replay.anchors,
    effect,
    // Refutation polarity only: a share flag can never turn a graph rejection into a refutation (the share veto's code
    // is a `ladder` role).
    isShareFlag: lazyShareFlags(() => attestedShareFlags(pool, rowOfFact)),
  }
  // OB R6 Primitive 2: a sealed creation bracket of the mint is the node's second origin, replayed in the same polarity.
  const bracket = ledgerBracketOrigin(legs, replay.mint, replay.node)
  return graphNodeRefutation(claim) ?? (bracket && refutationAt(claim, bracket))
}

/** One owner-minted node an oracle replays through the graph for refutation (every member required). */
export interface GraphNodeClaim {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  /** The owner exchange that minted the node (the selection's own mint, else the claim's mint exchange). */
  readonly mint: BindingExchange
  readonly node: AttestedObjectId
  readonly canary: string
  readonly anchors: readonly ScopeAnchorClaim[]
  readonly effect: EffectClaim
  readonly isShareFlag: ShareFlagPredicate
}

/**
 * The node's wire-created origin: minted on the wire at `mint`, its slot role the probe slot that carries it. An
 * unaddressed probe (a slot-free listing read) carries the node in no slot: its role is then the mint's own response
 * body (the record the owner create returned), and the graph's address leg (a `ladder` role) never refutes it.
 */
function wireCreatedOrigin(c: GraphNodeClaim): OriginProvenance {
  const at = resolveScopedAddress(c.probe.request, c.node, c.anchors)
  const slot: SlotRole = at.kind === 'scoped' ? at.target : { plane: 'body_json', slotPath: '' }
  return { kind: 'wire_created', mintRef: c.mint.ref, slot, mintedId: c.node }
}

/**
 * OB-R5: the sole tenancy authority over `resolveObjectBindingGraph` (the canary's victim node, the secondary-FK
 * oracle's FK node): the graph's rejection of the node when its code `refutes` (`GRAPH_CODE_ROLE`), else `null`. The
 * graph never credits a claim.
 */
export const graphNodeRefutation = (c: GraphNodeClaim): VictimNodeRefutation | null =>
  refutationAt(c, wireCreatedOrigin(c))

/** The graph's refuting rejection of `c`'s node replayed from `origin`, else `null` (never a credit). */
function refutationAt(c: GraphNodeClaim, origin: OriginProvenance): VictimNodeRefutation | null {
  const { view, ledger, owner, canary, anchors, effect, isShareFlag } = c
  const probe = c.probe.ref
  const v = { view, ledger, probe, owner, origin, canary, anchors, effect, isShareFlag }
  const verdict = resolveObjectBindingGraph(v)
  return verdict.kind === 'rejected' && GRAPH_CODE_ROLE[verdict.code] === 'refutes'
    ? { kind: 'refuted', code: verdict.code, detail: `object-binding graph: ${verdict.detail}` }
    : null
}
