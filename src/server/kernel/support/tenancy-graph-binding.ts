/**
 * OB-W1C (`DECISION: OBJ-BIND-SCOPE: a`): the tenancy canary's victim-node binding, cut over onto the k2 object-binding
 * graph (`resolveObjectBindingGraph`, `object-binding-graph.ts`).
 *
 * The legacy chain still picks the bound victim id: the canary resolves the fallback id (created-object binding (W10),
 * sub-resource / unauth fallback; CC-W1D: no seed-planted row pk), then this module applies the nested-entity anchor
 * binding (R3-05) and the own-ID alias (GEN10-W2). The graph then replays that node on the sealed transcript as a
 * `wire_created` node minted at the victim's mint exchange, and its verdict is consumed in REFUTATION polarity only: a
 * graph proof that the prober is the owner or minted the object id itself (`owner_is_probe_principal`, a refuted
 * lattice code) rejects the claim. Every other graph verdict (bound, or a leg that lacks evidence) leaves the legacy
 * verdict untouched, so the graph never buys recall. Baseline ids (no wire mint) and credential-free probes (no prober
 * principal) carry no node the graph can refute. OB-W2A: the node's scope-anchor claims come from host custody
 * (`resolveObjectBindingLegs`: nested-entity, PRG / HTML, earlier parent mint and binding-ledger containment legs); the
 * graph verifies them, and its refuting code is decided before any anchor is read. OB-W2A prep 5: the pure selector
 * (`selectBoundObjectLeg`) resolves the legacy node's own leg: its anchors, and its own owner mint when the legacy chain
 * promoted an ancestor minted earlier than the anchor (the graph then replays that node at its true mint). A selected
 * owner mint first-sights as the owner's server mint, so it never adds a refutation: the polarity stays refutation-only.
 *
 * k2 module: every k3 oracle primitive it reads (the canary's anchor binding, `tenancy-created-id.ts`'s own-ID alias,
 * `tenancy-location-id.ts`'s transcript seal) arrives through the required `VictimNodePort`, so no oracle edge enters
 * the support layer.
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
import { resolveObjectBindingGraph } from './object-binding-graph.ts'
import { selectBoundObjectLeg } from './object-binding-legs.ts'
import type { ObjectBindingLegsCase } from './object-binding-legs.ts'
import type { PrgClaim } from './object-binding-prg-legs.ts'
import type {
  BindingExchange,
  EffectClaim,
  ObjectBindingRejectCode,
} from './object-binding-types.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'

/** One tenancy evaluation's victim-node facts (every member required: an absent fact is an explicit `null`). */
export interface VictimNodeCase {
  readonly anchor: TenancyCanaryExchange
  /** Fact id (`exchangeId#seq`) of the victim's mint exchange (the read anchor itself in `read` mode). */
  readonly mintedFactKey: string
  /** The legacy fallback id: the S6 sub-resource, the W10 created object, or the CWE-306 claim's id (`null` = none). */
  readonly fallbackId: string | null
  /** The canary's sequenced exchange pool (anchor, probe, readbacks, controls, transcript) the R3-05 port reads. */
  readonly pending: readonly TenancyCanaryExchange[]
}

/** The claim shape: a baseline id (no wire mint), a credential-free probe (CWE-306), a same-tenant peer probe. */
export interface VictimClaimShape {
  readonly isBaseline: boolean
  readonly unauth: boolean
  readonly peer: boolean
}

/** A legacy anchor binding: its bound victim id (`null` = unbound). */
export interface BoundNode {
  readonly id: string | null
}

/** R3-05 nested-entity anchor binding over the resolved fallback id (the canary's own `anchorBinding`). */
export type AnchorBindingPort<A extends BoundNode> = (
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  input: TenancyCanaryInput,
  isBaseline: boolean,
  fallbackId: string | null,
  pool: readonly TenancyCanaryExchange[],
  peerProbe: boolean,
) => A

/** GEN10-W2 own-ID alias of the anchor-bound node (`tenancy-created-id.ts`). */
export type OwnIdAliasPort<A extends BoundNode> = (
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: TenancyCanaryExchange,
  closed: boolean,
  bound: A,
) => A & { readonly ownIds: readonly string[] }

/** The canary's sealed-transcript primitives (`tenancy-location-id.ts`; every member required). */
export interface TranscriptSealPort {
  /** The sealed evidence view over the graph's exchanges (`null` = the seal refused the transcript). */
  readonly sealFactTranscript: (fs: readonly FactExchange[]) => EvidenceView | null
  /** The exchange's host custody principal (`null` = credential-free). */
  readonly factPrincipalKey: (f: FactExchange) => PrincipalCustodyKey | null
  /** The exchange's sealed address request in view `v`. */
  readonly sealedAddressRequest: (v: EvidenceView, f: FactExchange) => AddressRequest
}

/** Every k3 oracle primitive the victim-node binding reads, injected by the canary (every member required). */
export interface VictimNodePort<A extends BoundNode> {
  readonly anchorBinding: AnchorBindingPort<A>
  readonly withOwnIdAlias: OwnIdAliasPort<A>
  readonly seal: TranscriptSealPort
}

export interface VictimNodeRefutation {
  readonly kind: 'refuted'
  readonly code: ObjectBindingRejectCode
  readonly detail: string
}

/** The bound legacy node (the anchor binding with its own-ID aliases), or the graph's refutation of it. */
export type VictimNodeBinding<A extends BoundNode> =
  | ({ readonly kind: 'bound' } & A & { readonly ownIds: readonly string[] })
  | VictimNodeRefutation

/** The graph rejections that refute the claim (prober = owner / prober's own mint); the rest never judged it. */
const GRAPH_REFUTES: ReadonlySet<ObjectBindingRejectCode> = new Set(['owner_is_probe_principal'])

/** Binds the victim node (legacy chain), then lets the object-binding graph refute it (see the module header). */
export function victimNodeBinding<A extends BoundNode>(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: VictimNodeCase,
  shape: VictimClaimShape,
  port: VictimNodePort<A>,
): VictimNodeBinding<A> {
  const { isBaseline, unauth, peer } = shape
  const closed = isBaseline || unauth || peer
  const anchored = port.anchorBinding(
    graph,
    c.anchor,
    input,
    isBaseline,
    c.fallbackId,
    c.pending,
    peer,
  ) // R3-05
  const bind = port.withOwnIdAlias(graph, input, c.anchor, closed, anchored) // GEN10-W2
  const refuted =
    isBaseline || unauth || bind.id === null
      ? null
      : graphRefutation(graph, input, c, bind.id, port.seal)
  return refuted ?? { kind: 'bound', ...bind }
}

/** `f` as one sealed graph ledger row of view `v` (`null` = the seal refused it: unobservable). */
function bindingExchange(
  v: EvidenceView,
  f: FactExchange,
  fingerprints: ReadonlyMap<string, string | null>,
  seal: TranscriptSealPort,
): BindingExchange | null {
  const ref = v.ref(f.exchangeId)
  if ('kind' in ref) return null
  return {
    ref,
    principal: seal.factPrincipalKey(f),
    credentialFingerprint: fingerprints.get(f.exchangeId) ?? null,
    tenant: hostTenantHandle(f.tenant),
    roleTier: f.role === null ? { kind: 'absent' } : { kind: 'host_attested', tier: f.role },
    origin: f.origin,
    request: seal.sealedAddressRequest(v, f),
  }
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
function factIdsByHostId(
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

/** Every sealed response header value of `ref` under the fact's recorded header names (`null`: unobservable). */
function sealedHeaderValues(
  view: EvidenceView,
  ref: BindingExchange['ref'],
  names: readonly string[] | undefined,
): readonly string[] | null {
  if (names === undefined) return null
  const out: string[] = []
  for (const name of names) {
    const lines = view.wireHeaders(ref, 'response', name)
    if ('kind' in lines) return null
    out.push(...lines.map(l => view.read(l)))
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
  input: TenancyCanaryInput,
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
      return { kind: 'delete' }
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
): VictimLegsInputs | null {
  const view = seal.sealFactTranscript(graph.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  const mint = graph.exchangesById.get(mintKey)
  const mintedId = objectBindingKey(victimPrivateObjectHandle(victimId))
  const owner = mint ? seal.factPrincipalKey(mint) : null
  if (view === null || mint === undefined || mintedId === null || owner === null) return null
  const pool = [...pending, ...(input.transcript ?? [])]
  // Every pooled exchange's host credential fingerprint (a blank one is unrecorded; a transcript repeat wins: it is later).
  const fingerprints = new Map(
    pool.map(x => [oracleFactId(x), x.credentialFingerprint?.trim() || null] as const),
  )
  const rows = graph.exchanges.map(f => bindingExchange(view, f, fingerprints, seal))
  const ledger = rows.filter((r): r is BindingExchange => r !== null)
  const refOf = (id: string) => ledger.find(r => r.ref === view.ref(id))?.ref ?? null
  const rowOf = (r: BindingExchange['ref'] | null) => ledger.find(x => x.ref === r) ?? null
  const rowOfFact = (id: string) => rowOf(refOf(id))
  const effect = effectClaim(input, x => (x === undefined ? null : refOf(oracleFactId(x))))
  const probeRow = rowOfFact(oracleFactId(input.probeExchange)),
    mintRow = rowOfFact(mintKey),
    anchorRow = rowOfFact(oracleFactId(anchor))
  if (ledger.length !== rows.length || probeRow === null || mintRow === null || effect === null)
    return null
  const hostIds = factIdsByHostId(pool)
  const headerNamesOf = (r: BindingExchange['ref']): readonly string[] | undefined => {
    const f = graph.exchanges.find(x => view.ref(x.exchangeId) === r)
    return f === undefined ? undefined : Object.keys(f.responseHeaders)
  }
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
    responseHeaderValues: x => sealedHeaderValues(view, x.ref, headerNamesOf(x.ref)),
    prg: prgClaimOf(input, x => (x === undefined ? null : rowOfFact(oracleFactId(x)))),
  }
  return { legs, effect, mintRow, pool, rowOfFact }
}

/** The graph's refutation of the legacy-bound node `victimId` minted at `c.mintedFactKey`, or `null` (never a credit). */
function graphRefutation(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: VictimNodeCase,
  victimId: string,
  seal: TranscriptSealPort,
): VictimNodeRefutation | null {
  const inputs = victimLegsInputs(
    graph,
    input,
    c.anchor,
    c.mintedFactKey,
    c.pending,
    victimId,
    seal,
  )
  if (inputs === null) return null
  const { legs, effect, mintRow, pool, rowOfFact } = inputs
  const { view, ledger, owner, node: mintedId } = legs
  const leg = selectBoundObjectLeg(legs)
  // The graph replays the legacy-bound node only: a selection of another object (a promoted container the legacy chain
  // did not bind) or a veto leaves the node at its legacy mint with no claims; the refuting code precedes every claim.
  const replay =
    leg.kind === 'selected' && leg.node === mintedId && leg.nodeMint !== null
      ? { mint: leg.nodeMint, anchors: leg.anchors }
      : { mint: mintRow, anchors: [] }
  const verdict = resolveObjectBindingGraph({
    view,
    ledger,
    probe: legs.probe.ref,
    owner,
    // The graph never reads a wire-created node's slot role; the id is the legacy-bound victim id.
    origin: {
      kind: 'wire_created',
      mintRef: replay.mint.ref,
      slot: { plane: 'body_json', slotPath: '' },
      mintedId,
    },
    canary: input.victimCanary,
    anchors: replay.anchors,
    effect,
    // Refutation polarity only: a share flag can never turn a graph rejection into a refutation (the refuting code is
    // decided before the share veto runs).
    isShareFlag: lazyShareFlags(() => attestedShareFlags(pool, rowOfFact)),
  })
  return verdict.kind === 'rejected' && GRAPH_REFUTES.has(verdict.code)
    ? { kind: 'refuted', code: verdict.code, detail: `object-binding graph: ${verdict.detail}` }
    : null
}
