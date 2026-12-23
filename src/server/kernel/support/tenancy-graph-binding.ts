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
 * DJ6-S1: the sealed ledger run lives in `tenancy-sealed-run.ts`, the PRG leg in `tenancy-prg-node-binding.ts`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import {
  dbPlantedObjectHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import type { ShareFlagPredicate } from './object-binding-audience.ts'
import { ledgerBracketOrigin } from './object-binding-bracket.ts'
import { bindOwnIdAlias, resolveObjectBindingGraph } from './object-binding-graph.ts'
import { selectBoundObjectLeg } from './object-binding-legs.ts'
import type { ObjectBindingLegsCase } from './object-binding-legs.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import type { ScopeAnchorClaim } from './object-binding-scope.ts'
import type {
  BindingExchange,
  BindingView,
  ColumnName,
  EffectClaim,
  ObjectBindingRejectCode,
  OriginProvenance,
  PlantedPk,
  SlotRole,
  TableName,
} from './object-binding-types.ts'
import type { BoundObjectLeg, BoundObjectVeto } from './object-binding-legs.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import { victimLegsInputs } from './tenancy-sealed-run.ts'
import type { TranscriptSealPort, VictimLegsInputs } from './tenancy-sealed-run.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'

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
  /** DB-BINDING S1: the host DB span's attestation of the fallback id (`tenancy-db-create-credit.ts`). */
  readonly dbCreate: DbCreateAttestation
}

/**
 * DB-BINDING S1: `db_create_attested`: the sealed DB span of the claim's own owner create bound `id` (the fresh row the
 * create's sender owns, spelled as the probe spells it); `mutatedInBoundRow`: a write claim's post-probe read shows the
 * mutation draw newly in that row and the owner's sealed readback serves it. `unattested`: no span credits.
 */
export type DbCreateAttestation =
  | {
      readonly kind: 'db_create_attested'
      readonly id: string
      readonly mutatedInBoundRow: boolean
    }
  | { readonly kind: 'unattested' }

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
 *     DB-BINDING S1: a start node the host's DB span attested (`dbBound`) is bound by the DB, never by the PRG leg, so
 *     its `prg_unbound` alone is no refutation; `foreign_held`, the graph refutation and every later gate still run.
 */
function vetoCode(
  veto: BoundObjectVeto,
  effect: EffectClaim,
  dbBound: boolean,
): ObjectBindingRejectCode | null {
  switch (veto) {
    case 'foreign_held':
      return 'probe_target_object_mismatch'
    case 'prg_unbound':
      return effect.kind === 'write' || effect.kind === 'delete' || dbBound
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
function vetoRefutation(
  leg: BoundObjectLeg,
  effect: EffectClaim,
  dbBound: boolean,
): VictimNodeRefutation | null {
  if (leg.kind !== 'vetoed') return null
  const code = vetoCode(leg.veto, effect, dbBound)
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
  const dbBound =
    inner === null && c.dbCreate.kind === 'db_create_attested' && start === c.dbCreate.id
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
      : (vetoRefutation(leg, inputs.effect, dbBound) ??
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
  const planted = ledgerPlantedOrigin(legs, replay.node)
  return (
    graphNodeRefutation(claim) ??
    (bracket && refutationAt(claim, bracket)) ??
    (planted && refutationAt(claim, planted))
  )
}

/**
 * G3: the node's `db_planted_exclusive` origin when the sealed binding ledger carries the owner's host-attested
 * `planted_row_custody` of an owner-FK-walked (`owned`) row whose pk folds to the node, with the owner readback the
 * ledger re-derived, else `null` (replayed in refutation polarity only, like the creation bracket). The ledger alone
 * attests it: an `unattested_read_seed` is never built here.
 */
function ledgerPlantedOrigin(
  legs: ObjectBindingLegsCase,
  node: AttestedObjectId,
): OriginProvenance | null {
  if (legs.bindingLedger.kind === 'absent') return null
  const hits = legs.bindingLedger.ledger.entries.flatMap(({ observation: o }) => {
    if (o.kind !== 'planted_row_custody' || o.row.ownerFkWalk !== 'owned') return []
    const ownerReadback = o.holders.includes(legs.owner) ? legs.refOf(o.readback) : null
    if (ownerReadback === null || objectBindingKey(dbPlantedObjectHandle(o.row.pk)) !== node)
      return []
    const { table, pkCol, markerCol, pk, fkParents } = o.row
    const row = {
      table: table as TableName,
      pkCol: pkCol as ColumnName,
      markerCol: markerCol as ColumnName,
      pk: pk as PlantedPk,
      fkParents: fkParents.map(e => ({
        fkCol: e.fkCol as ColumnName,
        parentTable: e.parentTable as TableName,
        parentPkCol: e.parentPkCol as ColumnName,
        parentPk: e.parentPk as PlantedPk,
      })),
    }
    return [{ kind: 'db_planted_exclusive' as const, row, ownerReadback }]
  })
  return hits.length === 1 ? hits[0]! : null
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
