/** V10-P2 cross-tenant canary-taint oracle (pure, fail-closed). */
import {
  canonicalArgShape,
  graphqlCollectionSelectionMatches,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { gqlPartialSurvivingData, selectorValues } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest,
  isHttp2xx,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  dataPayloadContainsCanary,
  dataPayloadMayContainCanary,
  emptyEvidence,
  evaluateSecondaryFkWrite,
  hasEmptyQuery,
  hasEmptyReqBody,
  anonStateRefusal,
  anyPublicVeto,
  hasRangeHdr,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
  ownerAnchorCarriesCanary,
  rawResponseContainsCanary,
  sealedBefore,
  seqOrder,
  stripErrorSubtrees,
  targetsExactObject,
  withOrderUnsat,
  type TenancyOrderObligation,
  type TenancyOrderUnsat,
} from './tenancy-secondary-fk.ts'
import { findObjectById, hasAnyRecordId, hasOwnId } from '../support/tenancy-record-id-keys.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
  sameConcreteObject,
  servedCustodyMayHold,
  serverDefaultedEnums,
} from './tenancy-visibility.ts'
import {
  conservationWitness,
  evaluateBoundaryWitness,
  isRefusedControl,
  mayAliasProbeRequest,
  type BoundaryWitnessVerdict,
  type ConservationVerdict,
} from './boundary-witness.ts'
import { priorRunGrantVeto, windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import {
  createdObjectBinding,
  createdParentSubresourceId,
  type AnchorBinding,
  withOwnIdAlias,
} from './tenancy-created-id.ts'
import { sanitizedSubsetVeto } from './tenancy-sanitized-subset.ts'
import { anchorPublicOrShared } from './tenancy-visibility-wire-control.ts'
import {
  assessPeerIsolation,
  assessPeerTier,
  assessUnauthClaim,
  assessUnauthPrivateWitness,
} from './tenancy-peer-unauth.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import * as locationId from './tenancy-location-id.ts'
import { victimNodeBinding } from '../support/tenancy-graph-binding.ts'
import {
  attackerCarrierVeto,
  canaryOwnershipVeto,
  deleteParentFk,
  hasQueryConflict,
  canaryEntityIds,
  listedCanaryTarget,
  objectBoundCanary,
  responseLeaf,
  serverMintedOnFirstSight,
  deleteResultMayDeclareZero,
  tenantContextSwap,
  timelineSightedValue,
  victimCanaryDeleted,
} from './tenancy-context-swap.ts'
import { outsiderServedListing, scopesAudience } from './tenancy-control-audience.ts'
import { baselineNotProber, verifyBaselineAttribution } from './tenancy-peer-binding.ts'
import { hostMinted, victimIssuedHandle } from './tenancy-handle-veto.ts'
import { assessDerivedCopy } from './tenancy-derived-copy.ts'
import {
  baselineHostBound,
  baselineWindowOf,
  getProbeReject,
  hostWindowOf,
  isReadbackOfAnchor,
  probeStateBound,
  surelyAfter,
} from './tenancy-probe-window.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { oracleFactId, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import {
  citationOf,
  type KernelCitationRole,
  type KernelCitations,
} from '../support/kernel-citations.ts'
import {
  canaryMayBeListed,
  pathHasSegment,
  responseSpellsValue,
  subtreeContainsCanary,
} from '../support/tenancy-context-helpers.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import {
  ambiguousTarget,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  requestContainsLiteral,
  sameBasePath,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { sameParentCollection } from '../support/same-parent-collection.ts'
import {
  isStaleGenerationEvidence,
  originQuiesceReject,
} from '../support/tenancy-window-soundness.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
const VICTIM_NODE_PORT = { anchorBinding, withOwnIdAlias, seal: locationId } // OB-W1C (k2 port)

/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export type {
  HostCanaryMintRecord,
  HostTenancySettlementInput,
  LiveTenancySettlementInput,
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
export interface TenancyCanaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'tenancy_canary'
  readonly mode: TenancyCanaryMode | 'derived_copy' | 'unknown'
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: TenancyCanaryEvidence
  /** C74 M2: typed exchange citation of a reject (additive output; never read by confirmation). */
  readonly citations?: KernelCitations | undefined
  /** C74 M2: a `secondary_fk_write` small-integer FK proof reject (`_unproven`: 401 live-session / 5xx no-persist). */
  readonly subReason?: 'small_int_fk' | 'small_int_fk_unproven' | undefined
  /** C85-W1-K1: the frozen typed UNSAT diff of the order obligation a reject rests on (additive; never confirms). */
  readonly obligationUnsat?: TenancyOrderUnsat | undefined
}
/**
 * C74 M2: the exchange a reject cites, riding its evidence argument (`emptyEvidence` never copies `cite`). C85-W1-K1:
 * `order` is the order obligation the reject rests on (`withSlots` lifts its UNSAT diff onto the verdict).
 */
type CiteSlot = {
  readonly cite?: KernelCitations | undefined
  readonly order?: TenancyOrderObligation | undefined
}
const cited = (
  ev: Partial<TenancyCanaryEvidence>,
  role: KernelCitationRole,
  id: string | null | undefined,
  scope?: 'in_window' | 'run_wide',
): Partial<TenancyCanaryEvidence> & CiteSlot => ({ ...ev, cite: citationOf(role, id, scope) })
/** The boundary witness a rejected E1 / E2 control names, as an `entitlement_witness` citation. */
const witnessed = (ev: Partial<TenancyCanaryEvidence>, w: { readonly exchangeId: string | null }) =>
  cited(ev, 'entitlement_witness', w.exchangeId)
const withCite = (
  cite: KernelCitations | undefined,
  v: TenancyCanaryVerdict,
): TenancyCanaryVerdict => (cite ? { ...v, citations: cite } : v)
const withSlots = (ev: CiteSlot | undefined, v: TenancyCanaryVerdict): TenancyCanaryVerdict => {
  const c = withCite(ev?.cite, v)
  return ev?.order ? withOrderUnsat(ev.order, c) : c
}
/** C85-W1-K1: `null` when `a` surely precedes `b` (`seqOrder`); else `ev` carrying that order obligation. */
function orderGap<E extends Partial<TenancyCanaryEvidence> & CiteSlot>(
  a: TenancyCanaryExchange,
  b: TenancyCanaryExchange,
  ev: E,
): (E & CiteSlot) | null {
  const order = seqOrder(a, b)
  return order.kind === 'discharged' ? null : { ...ev, order }
}
const NARROWING_ARG_A_RE =
  /^(?:q|query|search|term|keyword|filter|filters|where|criteria|match|contains|starts_?with|ends_?with|prefix|suffix|limit|first|last|take|top|max)$/i
const NARROWING_ARG_B_RE =
  /^(?:max_?results|size|count|page|page_?size|per_?page|offset|skip|cursor|after|before|next_?token|page_?token|start|end|range|scope|mine|only_?mine)$/i
const NARROWING_ARG_C_RE =
  /^(?:self|own|only_?own|owner|owner_?id|created_?by|author|author_?id|assignee|assignee_?id|user|user_?id|member|member_?id|include_?shared|visibility)$/i
const NARROWING_ARG_D_RE =
  /^(?:id|ids|uuid|slug|record_?id|object_?id|entity_?id|item_?id|only_?public)$/i
const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()
const isEnvKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')
const argLeafKey = (k: string): string => {
  const idx = k.lastIndexOf('.')
  return idx >= 0 ? k.slice(idx + 1) : k
}
const isNarrowKey = (k: string): boolean => {
  const s = snakeKey(argLeafKey(k))
  return (
    NARROWING_ARG_A_RE.test(s) ||
    NARROWING_ARG_B_RE.test(s) ||
    NARROWING_ARG_C_RE.test(s) ||
    NARROWING_ARG_D_RE.test(s)
  )
}
const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
const isEmptyVal = (v: unknown): boolean =>
  v === null ||
  v === undefined ||
  (typeof v === 'object' &&
    !Array.isArray(v) &&
    Object.keys(v as Record<string, unknown>).length === 0)
function hasNarrowingArgs(node: unknown, d = 0): boolean {
  if (d > 6) return true
  if (!node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => hasNarrowingArgs(x, d + 1))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (isEnvKey(k) || isEmptyVal(v)) continue
    if (isNarrowKey(k) || (v && typeof v === 'object' && hasNarrowingArgs(v, d + 1))) return true
  }
  return false
}
function stripVoidArgs(args: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(args)) {
    if (isEnvKey(k) || v === undefined || ((k === 'input' || /^\d+\.input$/.test(k)) && v === null))
      continue
    out[k] = v
  }
  return out
}
/** Canonical arg leaves (`walkJsonLeaves`, fail-closed past bounds; env keys skipped). */
function collectArgLeaves(node: unknown, out: Map<string, { k: string; v: string }>): boolean {
  const walk = walkJsonLeaves(node, {
    maxDepth: 6,
    maxLeaves: 256,
    maxArrayItems: 64,
    onOverflow: 'fail',
    sortKeys: true,
    skipKey: isEnvKey,
  })
  if (!walk.ok) return false
  for (const l of walk.leaves) out.set(l.path, { k: l.key, v: l.value.trim() })
  return true
}
function argsAlignedForCollection(
  vArgs: Readonly<Record<string, unknown>>,
  aArgs: Readonly<Record<string, unknown>>,
  victimT: string,
  attackerT: string,
): boolean {
  const vc = stripVoidArgs(vArgs),
    ac = stripVoidArgs(aArgs),
    vs = canonicalArgShape(vc),
    as = canonicalArgShape(ac)
  if (vs === null || as === null || vs !== as) return false
  const vl = new Map<string, { k: string; v: string }>(),
    al = new Map<string, { k: string; v: string }>()
  if (!collectArgLeaves(vc, vl) || !collectArgLeaves(ac, al) || vl.size !== al.size) return false
  for (const [p, ve] of vl) {
    const ae = al.get(p)
    if (!ae) return false
    if (ae.v === ve.v || (normStr(ve.v) === victimT && normStr(ae.v) === attackerT)) continue
    return false
  }
  return true
}
const tenantArgSwap = (
  p: Readonly<Record<string, unknown>>,
  b: Readonly<Record<string, unknown>>,
  vT: string,
  aT: string,
): number =>
  !argsAlignedForCollection(p, b, vT, aT)
    ? -1
    : stableJson(stripVoidArgs(p)) === stableJson(stripVoidArgs(b))
      ? 0
      : 1
export function isCanonicalUnfilteredReadSingle(
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  forbiddenTokens: readonly string[],
): boolean {
  if (
    !fact.isReadOperation ||
    !fact.decodeSucceeded ||
    hasRangeHdr(ex, fact) ||
    hasQueryConflict(ex)
  )
    return false
  if (fact.transport === 'rest' && (!hasEmptyQuery(ex, fact) || !hasEmptyReqBody(fact)))
    return false
  const sels = selectorValues(fact)
  if (
    sels === null ||
    sels.some(v =>
      forbiddenTokens.some(tok => tok.length > 0 && (v === tok || boundedContains(v, tok))),
    )
  )
    return false
  return !hasNarrowingArgs(fact.args)
}
/** IR: victim setup & attacker baseline are canonical unfiltered shape-matched collection reads. */
export function isCanonicalUnfilteredCollectionRead(opts: {
  readonly victimEx: TenancyCanaryExchange
  readonly victimFact: FactExchange
  readonly attackerEx: TenancyCanaryExchange
  readonly attackerFact: FactExchange
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly forbiddenTokens: readonly string[]
  readonly restParentPath?: string | null
}): boolean {
  const {
    victimEx,
    victimFact,
    attackerEx,
    attackerFact,
    victimTenant,
    attackerTenant,
    forbiddenTokens,
    restParentPath,
  } = opts
  if (victimFact.transport !== attackerFact.transport) return false
  if (
    !isCanonicalUnfilteredReadSingle(victimEx, victimFact, forbiddenTokens) ||
    !isCanonicalUnfilteredReadSingle(attackerEx, attackerFact, forbiddenTokens)
  )
    return false
  const sameOp =
    attackerFact.operationKey === victimFact.operationKey && attackerFact.opId === victimFact.opId
  const restAlt =
    attackerFact.transport === 'rest' &&
    (sameParentCollection(victimFact, attackerFact, victimTenant, attackerTenant) ||
      (restParentPath != null && attackerFact.pathTemplate === restParentPath))
  if (!sameOp && !restAlt) return false
  if (attackerFact.transport !== 'rest') {
    if (!argsAlignedForCollection(victimFact.args, attackerFact.args, victimTenant, attackerTenant))
      return false
    const toReq = (f: FactExchange, body: unknown) => ({
      origin: f.origin,
      method: f.method,
      path: f.pathAndQuery,
      headers: f.requestHeaders,
      body,
    })
    if (attackerFact.transport === 'graphql') {
      const b = sealedBodies(victimFact, attackerFact) // C60: an unobservable body never pairs
      if (
        !b ||
        !graphqlCollectionSelectionMatches(toReq(victimFact, b[0]), toReq(attackerFact, b[1]))
      )
        return false
    }
  }
  return true
}
/**
 * C60-1FILE-TENANCY-CANARY: one legacy host-window EvidenceView of the cited facts; host order and request bodies are
 * read only through it, never from raw `seq` / body custody fields. A statusless fact seals as `0` (as `orderDomains`);
 * a repeated fact id makes the seal refuse (`null`), which never credits.
 */
const sealFacts = (fs: readonly FactExchange[]): EvidenceView | null =>
  locationId.sealFactTranscript(fs.map(f => ({ ...f, status: f.status ?? 0 })))
/** C78-W1A `Before` obligation: sealed host order places `a` strictly before `b` (no view, unsealed, concurrent: never). */
const placedBefore = (v: EvidenceView | null, a: FactExchange, b: FactExchange): boolean =>
  sealedBefore(v, a.exchangeId, b.exchangeId)
/** The raw exchange carried a finite host `seq`: its fact key is `exchangeId#seq` (read without touching `seq`). */
const sequenced = (x: TenancyCanaryExchange): boolean => oracleFactId(x) !== x.exchangeId
/** Both request bodies read whole through one sealed view, as the fact graph decodes them (`null` = unobservable). */
function sealedBodies(a: FactExchange, b: FactExchange): readonly [unknown, unknown] | null {
  const v = sealFacts([a, b]),
    ba = v && locationId.sealedRequestBody(v, a),
    bb = v && locationId.sealedRequestBody(v, b)
  return ba && bb ? [ba.json ?? (ba.text || null), bb.json ?? (bb.text || null)] : null
}

/**
 * BH95 / C60: an attacker collection read between anchor and probe. `bound` (a crediting baseline) needs a canonical
 * pair placed by sealed host order surely after the anchor and surely before the probe (`baselineHostBound`); `scan`
 * (only opens the post-baseline veto window) is any read the view does not place outside anchor -> probe, and a GraphQL
 * pair whose request body is unobservable. Veto polarity: an unplaceable order or body keeps scanning (fail closed).
 */
function isBoundAttackerBaseline(
  ex: TenancyCanaryExchange,
  f: FactExchange,
  anchor: TenancyCanaryExchange,
  anchorF: FactExchange,
  probe: TenancyCanaryExchange,
  probeF: FactExchange,
  victimT: string,
  attackerT: string,
  victimId: string,
): 'bound' | 'scan' | null {
  if (
    isAnonExchange(ex) ||
    normStr(ex.actorTenant) !== attackerT ||
    normStr(ex.origin) !== normStr(probeF.origin)
  )
    return null
  const v = sealFacts([anchorF, f, probeF])
  if (placedBefore(v, f, anchorF) || placedBefore(v, probeF, f)) return null
  if (
    !isHttp2xx(f.status) ||
    f.semanticOutcome !== 'ok' ||
    f.hasTypedDenialError ||
    targetsExactObject(ex, victimId, f)
  )
    return null
  const segs = probeF.pathTemplate.split('/').filter(Boolean),
    last = segs[segs.length - 1] ?? ''
  const parent =
    segs.length >= 2 && (last.startsWith('{') || last.startsWith(':'))
      ? `/${segs.slice(0, -1).join('/')}`
      : null
  const canonical = isCanonicalUnfilteredCollectionRead({
    victimEx: anchor,
    victimFact: anchorF,
    attackerEx: ex,
    attackerFact: f,
    victimTenant: victimT,
    attackerTenant: attackerT,
    forbiddenTokens: [victimId],
    restParentPath: parent,
  })
  if (!canonical) return f.transport === 'graphql' && !sealedBodies(anchorF, f) ? 'scan' : null
  const seqs = [anchor, ex, probe].every(sequenced)
  return seqs && baselineHostBound(anchorF, f, probeF) ? 'bound' : 'scan'
}

/**
 * FIX-C10V9-NESTED-ENTITY-ID-BINDING: the anchor object id `victimId` binds, plus any innermost record id kept for
 * downstream veto gates (`vetoIds`, `extraIds`) when nested-entity binding promotes `victimId` to an ancestor or FK.
 * Outside `read` mode, and whenever the probe addresses it (or nothing else qualifies), the innermost canary record's own
 * id binds. Otherwise, in order, the first probe-addressed id of: an ancestor on the canary's containment chain (never
 * across an array or JSON-RPC envelope) that the read anchor's own request addresses or a non-read anchor server-minted on
 * first sight (round + `priorRunGrants`); then the innermost record's ONE own entity FK (syntactic `<noun>_id`) a non-read
 * anchor server-minted on first sight and no non-victim response (bar the probe; any status, body or header, or any
 * prior-run exchange) ever served: PMR-E9AED9593BE3 (R2) binds on custody evidence, never on key vocabulary. A read
 * anchor never server-mints an id; a non-baseline-valid ancestor id must be path-addressed and on the probe's canary
 * chain, and a non-path high-entropy id must appear in the probe's data leaf. FIX-C10V17-P0-4B: a probe whose data may
 * list the canary (HTML, an array) binds no ancestor; only a cross-tenant authenticated probe of a 2xx write may bind
 * the canary record's ONE unique minted FK, as an exact path segment, and then faces the B10a audience witness
 * (`b10a_listing`). A prior-run broker-cut body still sights every id: first sight in the anchor never proves the id did
 * not already exist in the cut suffix. C10 cliff 5: an off-target listed canary binds none ({@link listedCanaryTarget}).
 */
function anchorBinding(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  input: TenancyCanaryInput,
  isBaseline: boolean,
  fallbackId: string | null | undefined,
  pool: readonly TenancyCanaryExchange[],
  peerProbe: boolean,
): AnchorBinding {
  if (isBaseline)
    return {
      id: input.victimCanary,
      vetoIds: [input.victimCanary],
      extraIds: [],
      audience: 'exact',
    }
  const mode = input.mode as TenancyCanaryMode,
    probe = input.probeExchange,
    canary = input.victimCanary,
    af = graph.exchangesById.get(oracleFactId(anchor))!,
    pf = graph.exchangesById.get(oracleFactId(probe))!
  const ids = canaryEntityIds(stripErrorSubtrees(responseLeaf(af)), canary)
  const inner = ids?.chain[0] ?? null
  let picked = inner
  const listed = canaryMayBeListed(responseLeaf(pf), canary)
  if (
    ids &&
    mode === 'read' &&
    !targetsExactObject(probe, ids.chain[0], pf, true) &&
    (!listed ||
      (!peerProbe &&
        !isAnonExchange(probe) &&
        isSubstantiveSuccess(af) &&
        !isMethodOverridden(af) &&
        !isMethodOverridden(pf)))
  ) {
    const probeLeaf = stripErrorSubtrees(responseLeaf(pf))
    const probeChain = canaryEntityIds(probeLeaf, canary)?.chain ?? []
    const addresses = (
      ex: TenancyCanaryExchange,
      f: FactExchange,
      id: string,
      needChain: boolean,
    ): boolean => {
      if (!targetsExactObject(ex, id, f, true)) return false
      const inPath = pathHasSegment(ex.path, id)
      if (isValidBaselineObjectId(id)) return inPath || responseSpellsValue(probeLeaf, id)
      return inPath && (!needChain || probeChain.includes(id))
    }
    const vp = normStr(anchor.actorPersona),
      vt = normStr(anchor.actorTenant)
    // R3-05 review: veto polarity. Any status and any served channel (sealed body, header values) counts, literal or
    // percent-encoded, case-folded; the probe is excluded by fact id (`id#seq`). Sole exemption: the BODY of an
    // anonymous exchange with a wire-status denial echoing an id its own request sent (an anon control on the FK path);
    // envelope / partial-data denials and headers never exempt. Prior-run exchanges count from any persona.
    const forms = (id: string): string[] => {
      const enc = encodeURIComponent(id)
      return [id, enc, enc.toLowerCase(), enc.toUpperCase()]
    }
    const bodyServed = (x: TenancyCanaryExchange, id: string): boolean =>
      forms(id).some(t => servedMayHold(x, t))
    const headerServed = (x: TenancyCanaryExchange, id: string): boolean =>
      Object.values(x.responseHeaders ?? {}).some(h =>
        forms(id).some(t => String(h).toLowerCase().includes(t.toLowerCase())),
      )
    const anonDenialEcho = (x: TenancyCanaryExchange, id: string): boolean => {
      const f = graph.exchangesById.get(oracleFactId(x))
      return (
        isAnonExchange(x) &&
        !!f &&
        isHttpDeniedOrNotFound(f.status) &&
        requestContainsLiteral(f, id)
      )
    }
    const foreignHeld = (id: string): boolean =>
      pool.some(
        x =>
          oracleFactId(x) !== oracleFactId(probe) &&
          (isAnonExchange(x) || normStr(x.actorPersona) !== vp || normStr(x.actorTenant) !== vt) &&
          (headerServed(x, id) || (bodyServed(x, id) && !anonDenialEcho(x, id))),
      ) || (input.priorRunGrants ?? []).some(x => headerServed(x, id) || bodyServed(x, id))
    const peer = !isAnonExchange(probe) && vt === normStr(probe.actorTenant)
    // C10V11-P1-PARENT-FK-ANCHOR-BINDING: the anchor minted it, or the victim minted the parent earlier this round
    // (`roundParentMinted`); a round-minted ancestor also needs `!foreignHeld` (the FK arm always checks it).
    const firstSight = (id: string): boolean =>
      serverMintedOnFirstSight(af, id, () => true, graph.exchanges)
    const minted = (id: string): boolean =>
      !af.isReadOperation &&
      (firstSight(id) || roundParentMinted(graph, anchor, af, pf, id, inner, pool, peer)) &&
      !timelineSightedValue(input.priorRunGrants ?? [], id, () => true)
    const up = listed ? [] : ids.chain.slice(1).filter(id => addresses(probe, pf, id, true))
    const anc = up.find(
      id =>
        (af.isReadOperation && addresses(anchor, af, id, false)) ||
        (minted(id) && (firstSight(id) || !foreignHeld(id))),
    )
    // B10a: a listing binds its FK only beside a post-probe named stranger's 403 / not-found on the probe's exact
    // request plane (`scopesAudience`); `findDeniedControl` re-checks the full witness (host order, op, outsider listing).
    const b10a = (fk: string): boolean =>
      pool.some(c => {
        const cf = graph.exchangesById.get(oracleFactId(c)),
          ct = normStr(c.actorTenant)
        return (
          !!cf &&
          !isAnonExchange(c) &&
          isNamedTenant(ct) &&
          ct !== vt &&
          ct !== normStr(probe.actorTenant) &&
          pathHasSegment(c.path, fk) &&
          placedBefore(sealFacts([af, pf, cf]), pf, cf) &&
          scopesAudience(c, cf, pf, probe, anchor, af)
        )
      })
    // Uniqueness first: a foreign-served sibling never resolves two minted FKs into one; a listing needs ONE FK at all.
    const fks = [...new Set(ids.fks.filter(minted))]
    const fk =
      fks.length === 1 && !foreignHeld(fks[0]!) && (!listed || new Set(ids.fks).size === 1)
        ? fks[0]!
        : null
    const fkAddressed =
      fk !== null &&
      (listed
        ? pathHasSegment(probe.path, fk) && targetsExactObject(probe, fk, pf, true) && b10a(fk)
        : addresses(probe, pf, fk, false))
    picked = anc ?? (fkAddressed ? fk : inner)
  }
  const id = listedCanaryTarget(input, pf, picked ?? fallbackId ?? null, inner)
  const extraIds = id !== null && inner !== null && inner !== id ? [inner] : []
  const audience = listed && picked !== null && picked !== inner ? 'b10a_listing' : 'exact'
  return { id, vetoIds: id === null ? [] : [id, ...extraIds], extraIds, audience }
}
/** Maximal `[A-Za-z0-9_.:-]` runs of `s` (the baseline-id alphabet; zero regexes). */
function baselineIdPieces(s: string): string[] {
  const out: string[] = []
  let start = -1
  for (let i = 0; i <= s.length; i++) {
    const c = i < s.length ? s.charCodeAt(i) : 0
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 46 ||
      c === 58 ||
      c === 95
    if (ok && start < 0) start = i
    else if (!ok && start >= 0) {
      out.push(s.slice(start, i))
      start = -1
    }
  }
  return out
}
const hasAsciiDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')
/** `node` contains at least one record id within the wrapper depth budget (overflow fails closed). */
function hasAnySubtreeId(node: unknown, d = 0): boolean {
  if (!node || typeof node !== 'object') return false
  if (d > 4) return true
  if (Array.isArray(node)) return node.some(v => hasAnySubtreeId(v, d + 1))
  const rec = node as Record<string, unknown>
  return hasAnyRecordId(rec) || Object.values(rec).some(v => hasAnySubtreeId(v, d + 1))
}
/** `node` is a single created entity owning `id` (or a keyless wrapper with one id-bearing branch around it), never an array, an FK field on another record, or a nested sub-object of another id-bearing record. */
function ownsCreatedId(node: unknown, id: string, d = 0): boolean {
  if (d > 4 || !node || typeof node !== 'object' || Array.isArray(node)) return false
  const rec = node as Record<string, unknown>
  if (hasOwnId(rec, id)) return true
  if (hasAnyRecordId(rec)) return false
  const idBranches = Object.values(rec).filter(v => hasAnySubtreeId(v, d + 1))
  return idBranches.length === 1 && ownsCreatedId(idBranches[0], id, d + 1)
}
/**
 * C10V11-P1-PARENT-FK-ANCHOR-BINDING (credit polarity, fail closed): `id` is a parent / ancestor FK the victim
 * server-minted EARLIER in this proof round. Some authenticated substantive-2xx, non-read, non-overridden, non-stale,
 * non-public/shared exchange `m` of the anchor's own origin, persona, and named tenant, sealed-placed strictly before
 * the anchor, actually returned `id` as its single created entity (`ownsCreatedId`, on the same REST parent collection
 * prefix for non-high-entropy ids) and server-minted `id` on first sight (never sent it; nothing not placed after `m`
 * sent or returned it in JSON, raw response body, or headers), with no committed-or-uncertain mutation mentioning or
 * targeting `id` between `m` and the anchor and no public/shared response for `id` (or `inner`) on `m`, the probe, or
 * any subsequent 2xx exchange referencing `id`.
 * The non-read, non-overridden substantive anchor addressed `id` (a non-high-entropy id only as a unique path segment
 * under the same collection prefix as `m` and the probe). No unissued probe ids: every id-shaped probe target (a path
 * segment the route template folds, or any high-entropy path segment / trimmed query value / REST or non-query token or
 * digit-bearing key / request JSON scalar or REST digit-bearing key / decoded protocol arg or digit-bearing token; an
 * unobservable or non-JSON body, undecodable protocol args, `%`, `;`, or `\` in path, or second `?` fails closed) is
 * `id` or spelled by an authenticated substantive 2xx, non-stale response of the anchor's origin + persona + tenant
 * sealed-placed before the probe. The caller still vetoes foreign custody (`foreignHeld`) and prior-run sightings, and
 * every downstream gate runs on `id` + inner id.
 */
function roundParentMinted(
  graph: EvidenceFactGraph,
  anchor: TenancyCanaryExchange,
  af: FactExchange,
  pf: FactExchange,
  id: string,
  inner: string | null,
  pool: readonly TenancyCanaryExchange[],
  peer: boolean,
): boolean {
  const vp = normStr(af.actorPersona),
    vt = normStr(af.tenant),
    vo = normStr(af.origin),
    highEntropy = isValidBaselineObjectId(id)
  const stale = (f: FactExchange): boolean =>
    pool.some(x => oracleFactId(x) === f.exchangeId && isStaleGenerationEvidence(x))
  const explicitShare = (f: FactExchange): boolean =>
    pool.some(x => oracleFactId(x) === f.exchangeId && x.isShareOrGrantMutation === true)
  const victimOk = (x: FactExchange): boolean =>
    !x.isAnonymous &&
    isSubstantiveSuccess(x) &&
    normStr(x.origin) === vo &&
    normStr(x.actorPersona) === vp &&
    normStr(x.tenant) === vt &&
    !stale(x)
  if (
    vp === '' ||
    !isNamedTenant(vt) ||
    af.isReadOperation ||
    isMethodOverridden(af) ||
    isMethodOverridden(pf) ||
    !isSubstantiveSuccess(af)
  )
    return false
  if (!targetsExactObject(anchor, id, af, true)) return false
  const aSegs = (anchor.path.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean),
    aIdx = aSegs.indexOf(id)
  if (!highEntropy && (aIdx <= 0 || aSegs.lastIndexOf(id) !== aIdx)) return false
  const noHash = pf.pathAndQuery.split('#')[0] ?? '',
    qi = noHash.indexOf('?')
  const rawPath = qi < 0 ? noHash : noHash.slice(0, qi),
    rawQuery = qi < 0 ? '' : noHash.slice(qi + 1)
  if (
    rawPath.includes('%') ||
    rawPath.includes(';') ||
    rawPath.includes('\\') ||
    rawQuery.includes('?')
  )
    return false
  const raw = rawPath.split('/').filter(Boolean),
    tpl = pf.pathTemplate.split('/').filter(Boolean)
  if (
    !highEntropy &&
    (raw.indexOf(id) !== aIdx ||
      raw.lastIndexOf(id) !== aIdx ||
      !aSegs.slice(0, aIdx).every((s, i) => s === raw[i]))
  )
    return false
  const pv = sealFacts([pf]),
    body = pv && locationId.sealedRequestBody(pv, pf),
    sels = selectorValues(pf)
  if (raw.length !== tpl.length || !body || !sels || (body.json === undefined && body.text !== ''))
    return false
  const leaves = walkJsonLeaves(body.json ?? null, { onOverflow: 'fail' })
  if (!leaves.ok) return false
  const scopes = peer ? [] : [vt]
  const factWithLeaf = (f: FactExchange, leaf: unknown): FactExchange =>
    f.responseJson === undefined ? { ...f, responseJson: leaf } : f
  const pfLeaf = stripErrorSubtrees(responseLeaf(pf))
  const pfScopes = [id, ...(inner && inner !== id ? [inner] : [])].filter(
    s => findObjectById(pfLeaf, s) !== null,
  )
  if (
    (pfScopes.length > 0 ? pfScopes : [null]).some(s =>
      isShareOrGrantFact(factWithLeaf(pf, pfLeaf), false, true, s, null, null, scopes),
    )
  )
    return false
  const vAll = sealFacts(graph.exchanges)
  const rawServed = (x: TenancyCanaryExchange): boolean => {
    const needle = highEntropy ? id : `/${id}`
    const low = needle.toLowerCase()
    return (
      servedMayHold(x, needle) ||
      (highEntropy && (servedMayHold(x, id.toLowerCase()) || servedMayHold(x, id.toUpperCase()))) ||
      Object.values(x.responseHeaders ?? {}).some(h => String(h).toLowerCase().includes(low))
    )
  }
  const sameSmallIntCollection = (m: FactExchange): boolean => {
    if (highEntropy) return true
    if (m.transport !== 'rest') return false
    const mSegs = (m.pathAndQuery.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
    return mSegs.length === aIdx && aSegs.slice(0, aIdx).every((s, i) => s === mSegs[i])
  }
  const cleanBetween = (m: FactExchange): boolean =>
    !graph.exchanges.some(x => {
      if (x.exchangeId === m.exchangeId || x.exchangeId === af.exchangeId) return false
      if (placedBefore(vAll, x, m)) return false
      const targetsId = pool.some(
        e => oracleFactId(e) === x.exchangeId && targetsExactObject(e, id, x),
      )
      if (
        !placedBefore(vAll, af, x) &&
        !x.isReadOperation &&
        mutationMayHaveCommitted(x) &&
        (locationId.exchangeMentions(
          x,
          id,
          highEntropy ? 'all' : 'url_targets',
          highEntropy ? undefined : boundedContains,
        ) ||
          requestContainsLiteral(x, id) ||
          targetsId)
      )
        return true
      if (x.exchangeId !== pf.exchangeId && isHttp2xx(x.status)) {
        const xl = stripErrorSubtrees(responseLeaf(x))
        const owns = findObjectById(xl, id) !== null
        if (
          (owns || (highEntropy && responseSpellsValue(xl, id)) || targetsId) &&
          isShareOrGrantFact(
            factWithLeaf(x, xl),
            explicitShare(x),
            true,
            owns ? id : null,
            null,
            null,
            scopes,
          )
        )
          return true
      }
      return false
    })
  const unseenBefore = (m: FactExchange): boolean =>
    !pool.some(x => {
      const xf = graph.exchangesById.get(oracleFactId(x))
      if (!xf) return true
      if (xf.exchangeId === m.exchangeId || placedBefore(vAll, m, xf)) return false
      return rawServed(x)
    })
  const mintedBy = (m: FactExchange): boolean => {
    if (!sameSmallIntCollection(m)) return false
    const leaf = stripErrorSubtrees(responseLeaf(m))
    if (leaf === undefined || !ownsCreatedId(leaf, id)) return false
    return !isShareOrGrantFact(
      factWithLeaf(m, leaf),
      explicitShare(m),
      true,
      id,
      null,
      null,
      scopes,
    )
  }
  const parent = graph.exchanges.some(
    m =>
      m.exchangeId !== af.exchangeId &&
      !m.isReadOperation &&
      !isMethodOverridden(m) &&
      victimOk(m) &&
      mintedBy(m) &&
      placedBefore(sealFacts([m, af]), m, af) &&
      serverMintedOnFirstSight(m, id, () => true, graph.exchanges) &&
      unseenBefore(m) &&
      cleanBetween(m),
  )
  if (!parent) return false
  const qEntries = [...new URLSearchParams(rawQuery).entries()]
  const targets = [
    ...raw.filter((seg, i) => seg !== tpl[i] || isValidBaselineObjectId(seg)),
    ...[
      ...qEntries.flatMap(([k, v]) =>
        pf.transport === 'rest'
          ? [v.trim(), ...baselineIdPieces(v), ...baselineIdPieces(k).filter(hasAsciiDigit)]
          : [
              v.trim(),
              ...(k.toLowerCase() === 'query'
                ? []
                : [
                    ...baselineIdPieces(v).filter(hasAsciiDigit),
                    ...baselineIdPieces(k).filter(hasAsciiDigit),
                  ]),
            ],
      ),
      ...leaves.leaves.flatMap(l =>
        pf.transport === 'rest'
          ? [
              l.value.trim(),
              ...baselineIdPieces(l.value).filter(hasAsciiDigit),
              ...baselineIdPieces(l.key).filter(hasAsciiDigit),
            ]
          : [l.value.trim()],
      ),
      ...sels.flatMap(v => [v.trim(), ...baselineIdPieces(v).filter(hasAsciiDigit)]),
    ].filter(v => isValidBaselineObjectId(v)),
  ]
  const issued = (v: string): boolean =>
    graph.exchanges.some(
      x =>
        victimOk(x) &&
        placedBefore(sealFacts([x, pf]), x, pf) &&
        responseSpellsValue(stripErrorSubtrees(responseLeaf(x)), v),
    )
  return targets.every(v => v === id || issued(v))
}
const probePublicOrShared = (
  pf: FactExchange,
  ids: readonly string[],
  team: ReadonlySet<string> | null,
): boolean => ids.some(id => isShareOrGrantFact(pf, false, true, id, team))
const targetsAnyObject = (
  ex: TenancyCanaryExchange,
  ids: readonly string[],
  ef: FactExchange,
): boolean => ids.some(id => targetsExactObject(ex, id, ef))
const anyAnchorPublicOrShared = (
  vq: Omit<Parameters<typeof anchorPublicOrShared>[0], 'victimId'>,
  ids: readonly string[],
  wire: Parameters<typeof anchorPublicOrShared>[1],
  team: ReadonlySet<string> | null,
  peer: boolean,
  explicit: boolean | undefined,
): boolean =>
  (ids.length > 0 ? ids : [null]).some(victimId =>
    anchorPublicOrShared({ ...vq, victimId }, wire, team, peer, explicit),
  )
function boundProbeState(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  pf: FactExchange,
  ids: readonly string[],
  victimTenant: string,
  mode: TenancyCanaryMode,
): (c: TenancyCanaryExchange) => boolean {
  const checks = ids.map(id =>
    probeStateBound(graph, pending, anchorKey, pf, id, victimTenant, mode),
  )
  return c => checks.every(fn => fn(c))
}
/**
 * A conserved verdict binds BOTH witness replays: its third-tenant replay is the cited control, and its anon replay is
 * the only anon E1 may judge (from the caller's anon pool, never a control-pool anon), so neither half is ever dropped.
 * The verdict names a bare exchange id: id reuse across facts in the round never binds (fail closed).
 */
const consAnon = (
  c: ConservationVerdict | null,
  pool: readonly TenancyCanaryExchange[],
  a: TenancyCanaryExchange,
): boolean =>
  c === null ||
  c.kind !== 'conserved' ||
  (a.exchangeId === c.anonExchangeId &&
    new Set(pool.filter(x => x.exchangeId === c.anonExchangeId).map(oracleFactId)).size === 1)
function evaluateBoundWitness(
  w: Parameters<typeof evaluateBoundaryWitness>[0] & { readonly extraIds: readonly string[] },
): ReturnType<typeof evaluateBoundaryWitness> {
  const first = evaluateBoundaryWitness(w)
  if (!first.ok || w.isBaseline || w.extraIds.length === 0) return first
  const others = w.exchanges.filter(ex => {
    const f = w.graph.exchangesById.get(oracleFactId(ex))
    return (
      !f ||
      !(
        targetsExactObject(ex, w.victimId, f) ||
        (isValidBaselineObjectId(w.victimId) && requestContainsLiteral(f, w.victimId))
      )
    )
  })
  for (const id of w.extraIds) {
    const sub = evaluateBoundaryWitness({ ...w, victimId: id, exchanges: others })
    if (!sub.ok) return sub
  }
  return first
}
const witnessMsg = (w: { readonly exchangeId: string | null }) =>
  `boundary witness ${w.exchangeId ?? 'absent'}`
/**
 * R3-05 review (QA d3b9c4fcf): E1's anon control must also bind the probe's single decoded query & body reading
 * (`sameQueryReading` + `sameBodyReading`). `query` re-judges E1 over the strict pool; non-null only when that fails.
 */
function evaluateE1Witness(
  w: Parameters<typeof evaluateBoundWitness>[0],
): BoundaryWitnessVerdict & { readonly query: BoundaryWitnessVerdict | null } {
  const strict = w.anon.filter(a => {
    const af = w.graph.exchangesById.get(oracleFactId(a))
    return Boolean(
      af &&
      sameQueryReading(af.pathAndQuery, w.probeFact.pathAndQuery) &&
      sameBodyReading(af, w.probeFact),
    )
  })
  const query = strict.length < w.anon.length ? evaluateBoundWitness({ ...w, anon: strict }) : null
  return { ...evaluateBoundWitness(w), query: query?.code ? query : null }
}
/** QA d3b9c4fcf: in unauth mode, veto any non-victim 2xx alias (dup/case JSON or query), and require a single
 * decoded query & body reading for any crediting named-tenant denial on the probe's path. */
function unauthControl(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorFact: Parameters<typeof assessUnauthPrivateWitness>[2],
  probeFact: FactExchange,
  victimTenant: string,
  victimId: string,
): string | null {
  for (const x of pending) {
    if (isAnonExchange(x) || normStr(x.actorTenant) === victimTenant) continue
    const f = graph.exchangesById.get(oracleFactId(x))
    if (
      f &&
      f.exchangeId !== probeFact.exchangeId &&
      isHttp2xx(f.status) &&
      mayAliasProbeRequest(f, probeFact)
    )
      return null
  }
  const pool = pending.filter(x => {
    if (isAnonExchange(x)) return true
    const f = graph.exchangesById.get(oracleFactId(x))
    return (
      !f ||
      !isDeniedOrNotFoundFact(f) ||
      !sameBasePath(f.pathAndQuery, probeFact.pathAndQuery) ||
      (sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) && sameBodyReading(f, probeFact))
    )
  })
  return assessUnauthPrivateWitness(graph, pool, anchorFact, probeFact, victimTenant, victimId)
}
function assessBoundPeer(
  w: Parameters<typeof assessPeerIsolation>[0] & { readonly extraIds: readonly string[] },
): string | null {
  // DET-M2: a holder-custody pair (the only non-peer-tier pair here) may see the object; its value was confined.
  if (!assessPeerTier(w.anchor.actorRole, w.input.probeExchange.actorRole)) return null
  const err = assessPeerIsolation(w)
  if (err || w.extraIds.length === 0) return err
  const victim = normStr(w.anchor.actorPersona)
  for (const ex of w.pending) {
    const f = w.graph.exchangesById.get(oracleFactId(ex))
    if (
      !f ||
      f.exchangeId === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorPersona) === victim ||
      !isHttp2xx(f.status) ||
      targetsExactObject(ex, w.victimId, f) ||
      w.extraIds.some(id => targetsExactObject(ex, id, f))
    )
      continue
    if (w.extraIds.some(id => servedMayHold(ex, id))) return 'shared_tenant_resource'
  }
  return null
}
/**
 * BH4-03: canonical unfiltered collection read binding the seed canary to the victim object, or an HTML PRG tenant-selector /
 * query-carried id listing (`made.collection`, `tenancy-created-id.ts`); both face the B10a collection audience witness.
 */
function isSeedCollectionProbe(
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  victimId: string,
  canary: string,
  gqlPartial: unknown,
  declaredListing: boolean,
): boolean {
  if (declaredListing) return true
  const last = pf.pathTemplate.split(/[?#]/, 1)[0]!.split('/').filter(Boolean).pop() ?? ''
  if (/[:{[*]/.test(last[0] ?? '') || /[;#%]/.test(probe.path) || ambiguousTarget(probe.path))
    return false
  if (
    [probe.path, pf.pathAndQuery].some(s => s.includes(victimId)) ||
    !isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary])
  )
    return false
  return objectBoundCanary(gqlPartial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
/** Write mode: the attacker's `mutationCanary` must be a distinct, 128-bit attacker-tenant mint; `[code, reason]` on reject. */
function mutationCanaryReject(
  input: TenancyCanaryInput,
  attackerTenant: string,
): readonly [string, string] | null {
  if (!isHighEntropyTenancyCanary(input.mutationCanary))
    return ['mutation_canary_missing_or_weak', '128-bit mutationCanary required']
  if (input.mutationCanary === input.victimCanary)
    return ['mutation_canary_not_distinct', 'mutationCanary matches victimCanary']
  const minted = input.hostMintLedger.some(
    m =>
      m.canary === input.mutationCanary &&
      m.purpose === 'attacker_mutation' &&
      normStr(m.ownerTenant) === attackerTenant,
  )
  return minted ? null : ['unminted_mutation_canary', 'mutationCanary unminted']
}
/** Seed modes: the first transcript / control / anon exchange outside `skip` whose request reflects the victim canary. */
function provenanceTaint(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  skip: readonly string[],
): string | null {
  const canary = input.victimCanary
  for (const ex of [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]) {
    const ek = oracleFactId(ex)
    if (skip.includes(ek)) continue
    const ef = graph.exchangesById.get(ek)
    if (
      ef &&
      (graph.reflectedCanaries.get(ek)?.includes(canary) || hasReflectionInRequest(ef, canary))
    )
      return ex.exchangeId
  }
  return null
}
type DeniedControlScope = 'exact' | 'seed_collection' | 'b10a_listing'
const deniedVictim = (
  canary: string,
  ids: readonly string[],
  seed: boolean,
  base: boolean,
  bind: AnchorBinding,
): { canary: string; ids: readonly string[]; scope: DeniedControlScope } => ({
  canary,
  ids,
  scope: !seed || base ? 'exact' : bind.audience !== 'exact' ? 'b10a_listing' : 'seed_collection',
})
function findDeniedControl(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  victim: { canary: string; ids: readonly string[]; scope: DeniedControlScope },
  mode: TenancyCanaryMode,
  inert: Parameters<typeof anyPublicVeto>[6],
  isBaseline = false,
): string | null {
  const ak = oracleFactId(anchor),
    af = graph.exchangesById.get(ak),
    isCol = victim.scope !== 'exact'
  if (isCol && outsiderServedListing(graph, pf, victimT, attackerT, victim)) return null
  for (const c of pool) {
    const ck = oracleFactId(c)
    if (ck === pf.exchangeId || ck === ak || isStaleGenerationEvidence(c)) continue
    const cf = graph.exchangesById.get(ck),
      v = cf && af ? sealFacts([af, cf, pf]) : null
    // C60: credit only sealed host order (anchor before control; delete: before probe; B10a listing: strictly post-probe).
    if (!cf || !af || !sequenced(c) || !sequenced(anchor) || !placedBefore(v, af, cf)) continue
    if (mode === 'delete' && (!sequenced(probe) || !placedBefore(v, cf, pf))) continue
    if (victim.scope === 'b10a_listing' && (!sequenced(probe) || !placedBefore(v, pf, cf))) continue
    const ct = normStr(c.actorTenant)
    // B10a: an anon 401 cannot scope an unaddressed listing's audience; only a named third tenant's denial can.
    if (isAnonExchange(c) ? isCol : !(isNamedTenant(ct) && ct !== victimT && ct !== attackerT))
      continue
    // QA d3b9c4fcf: a denial binds one decoded query & body reading on both arms (repeated/case-colliding keys never fold).
    if (!sameQueryReading(cf.pathAndQuery, pf.pathAndQuery) || !sameBodyReading(cf, pf)) continue
    if (!sameConcreteObject(cf, pf, victim.ids)) continue // BH58 body-addressed object
    if (!bindEvidence([operationRequirement(pf, cf)]).bound) continue // C-BIND-2 decoded operation
    if (cf.transport === 'graphql' && gqlPartialSurvivingData(cf.responseJson, 'control') !== null)
      continue
    if (isCol && !scopesAudience(c, cf, pf, probe, anchor, af)) continue
    const leaked = isBaseline
      ? dataPayloadMayContainCanary(c, cf, victim.canary)
      : servedMayHold(c, victim.canary)
    if (isRefusedControl(c, cf, pf, victim) && !(mode === 'read' && leaked)) return c.exchangeId
    if (!leaked && inert(c, cf)) return c.exchangeId // P1: an inert anon write / delete replay
  }
  return null
}

/**
 * C84-W3 (M5): veto polarity: `ex` may have served `t`. An opaque value reads through the unified k2 custody matcher
 * (`servedCustodyMayHold`, a superset of the exact match); a value under the custody floor keeps the exact matcher.
 */
const servedMayHold = (ex: TenancyCanaryExchange, t: string): boolean =>
  servedCustodyMayHold(ex, t) ?? rawResponseContainsCanary(ex, t)

/** C69-SIGNOFF-H1: the self-denied wire differential (`wireDeniedVisibilityPairs`) covers read, write and delete. */
const wireControlMode = (mode: TenancyCanaryMode): mode is 'read' | 'write' | 'delete' =>
  mode === 'read' || mode === 'write' || mode === 'delete'

export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const dc = input?.mode === 'derived_copy' // C56-M7B: its own oracle, never canaryCore
  const v = dc ? assessDerivedCopy(input) : sanitizedSubsetVeto(input, canaryCore(input))
  return priorRunGrantVeto(input, v, v.evidence.victimTenant, { interveningShareFree: false })
}
/** The handle veto's reason + citation. FIX-C10V13-P0-2: an issuer outside the round graph was recorded run-wide
 * (`priorRunGrants`): it is cited `run_wide` and the reason names the `run-wide grant` (C74 prose parity). */
function handleVetoReject(
  graph: EvidenceFactGraph,
  handle: string,
  ev: Partial<TenancyCanaryEvidence>,
): [string, Partial<TenancyCanaryEvidence> & CiteSlot] {
  const runWide = !graph.exchangesById.has(handle)
  return [
    `probe carries a victim-issued handle from ${handle}${runWide ? `: run-wide grant ${handle}` : ''}`,
    cited(ev, 'grant', handle, runWide ? 'run_wide' : undefined),
  ]
}
/** DET-M2: a ranked non-elevated prober (peer ladder) and a named holder off that ladder (admin / owner / server). */
const holderOutranks = (holder: string | null | undefined, prober: string | null | undefined) =>
  normStr(holder) !== '' && !assessPeerTier(holder, holder) && assessPeerTier(prober, prober)
function withholdsOnly(a: FactExchange, b: FactExchange, id: string, c: string): boolean {
  const rec = (f: FactExchange) => findObjectById(stripErrorSubtrees(responseLeaf(f)), id) ?? {}
  const [o, m] = [rec(a), rec(b)] as const
  const has = (v: unknown) => JSON.stringify(v ?? null).includes(c)
  const eq = (k: string) => has(o[k]) || JSON.stringify(m[k]) === JSON.stringify(o[k])
  return Object.values(o).some(has) && [...Object.keys(o), ...Object.keys(m)].every(eq)
}
/**
 * DET-M2 any-owner custody: the prober's 2xx on an owner read's exact op (decoded query + body, non-credential headers)
 * re-serves the owner's canary record minus only canary-bearing fields ({@link withholdsOnly}); anchor <= owner read <
 * prober read < probe, quiet, another-op probe; R3-05: no non-holder ever served it nor later holder 2xx on op withheld.
 */
function holderConfinesValue(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  anchor: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  canary: string,
): boolean {
  const holder = normStr(anchor.actorPersona),
    af = graph.exchangesById.get(oracleFactId(anchor)),
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (!af || !pf || !holder) return false
  const recs = pool.flatMap(ex => {
    const f = graph.exchangesById.get(oracleFactId(ex))
    return f && !isStaleGenerationEvidence(ex) ? [{ ex, f }] : []
  })
  const sameOp = (a: FactExchange, b: FactExchange): boolean =>
    bindEvidence([operationRequirement(a, b)]).bound &&
    sameQueryReading(a.pathAndQuery, b.pathAndQuery) &&
    sameBodyReading(a, b)
  const by = (ex: TenancyCanaryExchange, who: string) =>
    !isAnonExchange(ex) && normStr(ex.actorPersona) === who
  const quiet = (rf: FactExchange): boolean =>
    !recs.some(
      ({ f }) =>
        !f.isReadOperation &&
        mutationMayHaveCommitted(f) &&
        !placedBefore(sealFacts([f, rf]), f, rf) &&
        !placedBefore(sealFacts([pf, f]), pf, f),
    )
  return recs.some(({ ex: o, f: of }) => {
    if (!by(o, holder) || !of.isReadOperation || !isHttp2xx(of.status) || of.hasTypedDenialError)
      return false
    const id = canaryEntityIds(stripErrorSubtrees(responseLeaf(of)), canary)?.chain[0]
    if (id === undefined || sameOp(of, pf) || !quiet(of)) return false
    if (of.exchangeId !== af.exchangeId && !placedBefore(sealFacts([af, of]), af, of)) return false
    const pre = (f: typeof of) => !isHttp2xx(f.status) || placedBefore(sealFacts([f, of]), f, of)
    const confined = ({ ex: x, f }: (typeof recs)[number]): boolean =>
      f.exchangeId === pf.exchangeId ||
      (by(x, holder) && (!sameOp(of, f) || pre(f))) ||
      servedMayHold(x, canary) === by(x, holder)
    if (!recs.every(confined)) return false
    return recs.some(({ ex: p, f: rf }) => {
      const v = sealFacts([of, rf, pf])
      return (
        by(p, normStr(probe.actorPersona)) &&
        normStr(p.credentialFingerprint) === normStr(probe.credentialFingerprint) &&
        rf.exchangeId !== pf.exchangeId &&
        sameOp(of, rf) &&
        bindEvidence([{ dimension: 'requestPlane', claim: of, citation: rf }]).bound &&
        isHttp2xx(rf.status) &&
        !rf.hasTypedDenialError &&
        !rf.isJobStub &&
        withholdsOnly(of, rf, id, canary) &&
        !servedMayHold(p, canary) &&
        placedBefore(v, of, rf) &&
        placedBefore(v, rf, pf)
      )
    })
  })
}
/** DET-M2: a read-seed holder-custody claim (holder off the peer ladder, ranked prober) and its server witness. */
function heldAbove(input: TenancyCanaryInput, seed: HostCanaryMintRecord | undefined): boolean {
  const { victimSetupExchange: anchor, probeExchange: probe } = input
  const ranked = anchor !== undefined && holderOutranks(anchor.actorRole, probe.actorRole)
  if (input.mode !== 'read' || !seed || !anchor || !ranked) return false
  const extra = [input.attackerBaselineExchange, input.beforeReadExchange, input.afterReadExchange]
  const pool = [anchor, probe, ...extra.flatMap(opt), ...(input.controlExchanges ?? [])]
  pool.push(...(input.anonExchanges ?? []), ...(input.transcript ?? []))
  const graph = buildOracleFactGraph(pool)
  return graph.integrity.ok && holderConfinesValue(graph, pool, anchor, probe, input.victimCanary)
}
function canaryCore(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const reject = (
    mode: TenancyCanaryMode | 'unknown',
    rejectedBy: string,
    reason: string,
    transport: ProtocolTransport | 'unknown' = 'unknown',
    operationKey: string | null = null,
    ev?: Partial<TenancyCanaryEvidence>,
  ): TenancyCanaryVerdict => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode,
    transport,
    operationKey,
    rejectedBy,
    reason: reason.startsWith(rejectedBy) ? reason : `${rejectedBy}: ${reason}`,
    evidence: emptyEvidence(ev),
  })

  if (!input || typeof input !== 'object')
    return reject('unknown', 'invalid_input', 'structured input required')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete' && mode !== 'secondary_fk_write') {
    return reject('unknown', 'invalid_mode', `bad mode "${String(mode)}"`)
  }
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger))
    return reject(mode, 'missing_required_evidence', 'probe and ledger required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, mode)
  if (quiesce) return reject(mode, quiesce, 'origin not quiesced over the proof window')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  if (mode === 'secondary_fk_write') {
    return evaluateSecondaryFkWrite(input, probeFact0, {
      isCanonicalSingle: isCanonicalUnfilteredReadSingle,
      isCanonicalPair: isCanonicalUnfilteredCollectionRead,
    })
  }
  const fail = (
    code: string,
    msg: string,
    ev?: Partial<TenancyCanaryEvidence> & CiteSlot,
  ): TenancyCanaryVerdict =>
    withSlots(ev, reject(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev))

  const seedMint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const baseMint =
    !seedMint && mode === 'read'
      ? input.hostMintLedger.find(
          m => m.canary === input.victimCanary && m.purpose === 'victim_baseline_id',
        )
      : undefined
  const isBaseline = Boolean(baseMint)
  if (isBaseline) {
    if (!isValidBaselineObjectId(input.victimCanary))
      return fail('baseline_id_invalid', 'baseline id invalid')
  } else if (!isHighEntropyTenancyCanary(input.victimCanary))
    return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const victimMint = seedMint ?? baseMint
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  const unauth = mode === 'read' && Boolean(seedMint) && isAnonExchange(probe),
    peer = !unauth && victimTenant === attackerTenant
  if (
    !isNamedTenant(victimTenant) ||
    (!unauth && (!isNamedTenant(attackerTenant) || isAnonExchange(probe)))
  ) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  }
  if (peer && (input.peerIsolation !== true || !seedMint) && !heldAbove(input, seedMint))
    return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  const mutErr = mode === 'write' ? mutationCanaryReject(input, attackerTenant) : null
  if (mutErr) return fail(...mutErr, { victimTenant, attackerTenant, victimCanaryVerified: true })
  const mutationCanaryVerified = mode === 'write'
  const ev: Partial<TenancyCanaryEvidence> = {
    victimTenant,
    attackerTenant,
    victimCanaryVerified: true,
    mutationCanaryVerified,
  }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor)
    return fail(
      mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback',
      'anchor required',
      ev,
    )
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return fail('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona)
    return fail('same_persona_victim_and_attacker', 'same persona', ev)
  if (baselineNotProber(input.attackerBaselineExchange, probe))
    return fail('invalid_actor_attribution', 'attacker baseline not run by the prober', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (peer && !assessPeerTier(anchor.actorRole, probe.actorRole) && !heldAbove(input, seedMint))
    return fail('same_tenant_not_cross_tenant', 'peer tier', ev)
  if (
    victimMint.mintedInExchangeId !== anchor.exchangeId &&
    (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)
  ) {
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound', ev)
  }
  const ctl = input.controlExchanges ?? [],
    anonIn = input.anonExchanges ?? [],
    pending = [
      anchor,
      probe,
      ...opt(input.attackerBaselineExchange),
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...ctl,
      ...anonIn,
      ...(input.transcript ?? []),
    ]
  if (!pending.every(sequenced))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (
    [anchor, probe, ...opt(input.attackerBaselineExchange), ...opt(input.beforeReadExchange)].some(
      isStaleGenerationEvidence,
    )
  ) {
    return fail(
      'stale_generation_evidence',
      'anchor / probe / baseline ran under a superseded generation',
      ev,
    )
  }
  if (!Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'transcript required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    const mintedIn = victimMint.mintedInExchangeId
    const known = [
      anchor,
      probe,
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...input.transcript,
    ]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return fail('victim_mint_exchange_missing', 'mint exchange missing', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant)
      return fail('victim_mint_actor_mismatch', 'mint actor mismatch', ev)
    if (
      mintedEx.exchangeId !== anchor.exchangeId &&
      !input.transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)
    ) {
      return fail('victim_mint_unbound', 'mint exchange unbound', ev)
    }
    mintedFactKey = oracleFactId(mintedEx)
  }

  const graph = buildOracleFactGraph(pending, [
    {
      value: input.victimCanary,
      tenant: victimTenant,
      persona: victimMint.ownerPersona,
      mintExchangeId: mintedFactKey,
      mintSeq: victimMint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok)
    return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const custody = {
    graph,
    anchor,
    mode,
    isBaseline,
    victimTenant,
    attackerTenant,
    attackerPersona,
    peer,
    input,
  }
  const own = canaryOwnershipVeto(custody)
  if (own) return fail(own, 'victim canary not victim-exclusive', ev)
  const probeKey = oracleFactId(probe),
    anchorKey = oracleFactId(anchor)
  const probeFact = graph.exchangesById.get(probeKey)!,
    anchorFact = graph.exchangesById.get(anchorKey)!
  const subId = createdParentSubresourceId(graph, mintedFactKey, input) // S6: id-less singleton sub-resource of a victim create
  const anchorOk =
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    (isBaseline
      ? anchorFact.isReadOperation &&
        anchorFact.decodeSucceeded &&
        !hasRangeHdr(anchor, anchorFact) &&
        isSubstantiveSuccess(anchorFact) &&
        findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary) !== null
      : mode === 'read'
        ? requestContainsLiteral(anchorFact, input.victimCanary) ||
          ownerAnchorCarriesCanary(anchor, anchorFact, input.victimCanary)
        : isSubstantiveSuccess(anchorFact) &&
          (ownerAnchorCarriesCanary(anchor, anchorFact, input.victimCanary) ||
            (mode === 'write' && !!subId)))
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim anchor unverified', ev)
  const uc = unauth ? assessUnauthClaim(anchor, anchorFact, probe, probeFact, input) : null
  if (uc?.kind === 'reject') return fail(uc.code, 'unauth', ev)
  const made = unauth || subId ? null : createdObjectBinding(graph, mintedFactKey, input, peer) // W10
  const node = { anchor, mintedFactKey, fallbackId: subId ?? made?.id ?? uc?.id ?? null, pending } // CC-W1D
  const bind = victimNodeBinding(graph, input, node, { isBaseline, unauth, peer }, VICTIM_NODE_PORT)
  if (bind.kind === 'refuted') return fail(bind.code, bind.detail, ev) // OB-W1C: graph refutation
  const victimId = bind.id
  const team =
    (mode === 'read' &&
      !isBaseline &&
      !peer &&
      !unauth &&
      serverDefaultedEnums(graph, pending, anchorFact, probeFact, anchor)) ||
    null
  const apGap = orderGap(anchor, probe, ev) // C85-W1-K1: carries the unmet `Before` diff
  if (apGap) return fail('probe_precedes_victim_anchor', 'probe precedes victim anchor', apGap)
  const gqlPartial =
    mode === 'read' &&
    probeFact.transport === 'graphql' &&
    isHttp2xx(probeFact.status) &&
    probeFact.hasTypedDenialError
      ? gqlPartialSurvivingData(probeFact.responseJson, 'probe')
      : null
  if (
    (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) &&
    gqlPartial === null
  ) {
    // A non-ok probe whose data view carries the unreflected seed canary is no enforced-control witness.
    const leaked =
      mode === 'read' &&
      !isBaseline &&
      dataPayloadContainsCanary(probe, probeFact, input.victimCanary) &&
      !hasReflectionInRequest(probeFact, input.victimCanary)
    const code = leaked ? 'probe_not_ok_canary_present' : 'probe_not_ok_or_empty_data'
    return fail(code, `probe "${probeFact.semanticOutcome}"`, ev)
  }
  const aq = {
    graph,
    pool: pending,
    priorRunGrants: input.priorRunGrants ?? [],
    anchor: anchorFact,
    probe: probeFact,
    victimTenant,
  }
  const wire = wireControlMode(mode) && !isBaseline && !unauth ? mode : null // wire controls first
  const vq = { ...aq, victimPersona: victimMint.ownerPersona, canary: input.victimCanary }
  if (anyAnchorPublicOrShared(vq, bind.vetoIds, wire, team, peer, anchor.isShareOrGrantMutation))
    return fail('victim_anchor_public_or_shared', 'anchor public/shared', ev)
  const carrier = attackerCarrierVeto(custody)
  if (carrier) return fail(carrier, 'victim canary carried by an attacker-tenant record', ev)
  let victimObj: Record<string, unknown> | null = null,
    probeObj: Record<string, unknown> | null = null
  const evRefl = { ...ev, antiReflectionPassed: true }
  if (mode === 'read') {
    if (
      !isBaseline &&
      (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) ||
        hasReflectionInRequest(probeFact, input.victimCanary))
    ) {
      return fail('canary_reflected_from_request', 'victimCanary in request', {
        ...ev,
        antiReflectionPassed: false,
      })
    }
    if (gqlPartial === null && !isSubstantiveSuccess(probeFact))
      return fail('probe_not_ok_or_empty_data', 'empty probe data', evRefl)
    const hasCanary =
      gqlPartial !== null
        ? subtreeContainsCanary(gqlPartial, input.victimCanary, 0)
        : dataPayloadContainsCanary(probe, probeFact, input.victimCanary)
    if (isBaseline) {
      victimObj = findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary)
      probeObj = findObjectById(
        gqlPartial ?? stripErrorSubtrees(responseLeaf(probeFact)),
        input.victimCanary,
      )
      if (!probeObj) return fail('canary_absent_from_probe_data', 'baseline object absent', evRefl)
    } else if (!hasCanary) {
      return fail(
        rawResponseContainsCanary(probe, input.victimCanary)
          ? 'canary_only_in_error_envelope'
          : 'canary_absent_from_probe_data',
        'victimCanary absent',
        evRefl,
      )
    }
  } else {
    const getRej = getProbeReject(graph, input, anchor) // GET-method state change
    if (getRej) return fail(getRej, `${mode} needs a mutating op or GET state change`, evRefl)
    if (mode === 'delete' && deleteResultMayDeclareZero(probeFact)) {
      return fail('delete_probe_zero_affected', 'delete result declares zero affected', evRefl)
    }
    if (mode === 'write' && !requestContainsLiteral(probeFact, input.mutationCanary!)) {
      return fail('mutation_canary_not_sent_by_attacker', 'write omitted mutationCanary', evRefl)
    }
  }
  if (!victimId) return fail('victim_object_binding_missing', 'anchor lacks object id', evRefl)
  const swap =
    mode === 'read' && isBaseline
      ? tenantContextSwap({
          graph,
          baseline: input.attackerBaselineExchange,
          probe,
          pf: probeFact,
          pool: [...ctl, ...input.transcript],
          anon: [...anonIn, ...input.transcript],
          victimT: victimTenant,
          attackerT: attackerTenant,
          victimId,
          argSwap: tenantArgSwap,
          anchor: anchorFact,
        })
      : null
  // CWE-306: an unauth listing (names no victim object) proves its own canonical listing shape, never through the
  // B10a / created-collection shortcut, and only the owner-only unauth witness (`unauthControl`: a named non-victim
  // tenant denied the identical listing after an anon-guarded setup) credits it, never the seed-collection path.
  const declared = !unauth && (made?.collection === true || bind.audience !== 'exact')
  const listing =
    mode === 'read' &&
    !peer &&
    isSeedCollectionProbe(probe, probeFact, victimId, input.victimCanary, gqlPartial, declared)
  const seedCollection = listing && !unauth && (!isBaseline || swap === 'ok')
  const parentFk = deleteParentFk(input, graph, pending, anchor, victimId, victimTenant)
  const targetIds = parentFk ? [victimId, parentFk] : [victimId]
  const exact = targetsExactObject(probe, victimId, probeFact, true) || (unauth && listing)
  if (!seedCollection && !exact && !parentFk) {
    return fail(
      swap && swap !== 'ok' ? swap : 'probe_target_object_mismatch',
      'probe target mismatch',
      evRefl,
    )
  }
  const handle = victimIssuedHandle(
    graph,
    pending,
    input.priorRunGrants ?? [],
    probe,
    probeFact,
    anchorFact,
    victimTenant,
    attackerPersona,
    [...bind.ownIds, input.victimCanary, probeFact.origin, ...hostMinted(input.hostMintLedger)],
  )
  // FIX-C10V13-P0-2: a run-wide issuer is cited `run_wide` (handleVetoReject).
  if (handle)
    return fail(
      'intervening_share_or_grant',
      ...handleVetoReject(graph, handle, { ...evRefl, interveningShareFree: false }),
    )
  if ((seedCollection || unauth) && probePublicOrShared(probeFact, bind.vetoIds, team)) {
    return fail('victim_anchor_public_or_shared', 'listed object is public/shared', ev)
  }
  if (isBaseline) {
    if (isShareOrGrantFact(probeFact, false, true, victimId, team))
      return fail('victim_anchor_public_or_shared', 'probed object is public/shared', ev)
    const attPool = [...opt(input.attackerBaselineExchange), ...ctl, ...input.transcript]
    const seen = new Set<string>(),
      baselines: TenancyCanaryExchange[] = [],
      scanFrom: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex)
      if (seen.has(ek) || ek === probeKey) continue
      seen.add(ek)
      const ef = graph.exchangesById.get(ek)
      if (!ef || sameConcreteTarget(ef, probeFact)) continue
      if (
        surelyAfter(ex, ef, probe, probeFact) &&
        !(
          ef.transport === 'rest' &&
          ef.pathTemplate === probeFact.pathTemplate.replace(/\/[^/]+\/?$/, '')
        )
      )
        continue // BH4-04: post-probe crawls never veto, except the probe's REST parent.
      if (
        !isAnonExchange(ex) &&
        normStr(ex.actorTenant) === attackerTenant &&
        (ef.isReadOperation || isHttp2xx(ef.status)) && // Track 4A: a served POST query is a collection
        (servedMayHold(ex, victimId) || dataPayloadContainsCanary(ex, ef, victimId))
      ) {
        return fail('baseline_object_in_attacker_collection', 'object in attacker collection', {
          ...ev,
          antiReflectionPassed: true,
          publicVetoPassed: false,
        })
      }
      const pick = isStaleGenerationEvidence(ex)
        ? null
        : isBoundAttackerBaseline(
            ex,
            ef,
            anchor,
            anchorFact,
            probe,
            probeFact,
            victimTenant,
            attackerTenant,
            victimId,
          )
      if (pick) (pick === 'bound' ? baselines : scanFrom).push(ex) // BH95
    }
    if (seedCollection) baselines.push(input.attackerBaselineExchange!)
    if (baselines.length === 0) {
      return fail('missing_attacker_baseline_control', 'attacker collection baseline required', {
        ...ev,
        antiReflectionPassed: true,
      })
    }
    const inBase = baselineWindowOf(graph, [...scanFrom, ...baselines], probeFact)
    for (const ex of input.transcript) {
      const ek = oracleFactId(ex)
      if (ek === anchorKey || ek === probeKey) continue
      const ef = graph.exchangesById.get(ek)
      if (!sequenced(ex) || !ef || !inBase(ef)) continue
      if (
        !ef.isReadOperation &&
        (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef)) && // pre-C47 any-2xx floor
        (targetsExactObject(ex, victimId, ef) ||
          requestContainsLiteral(ef, victimId) ||
          servedMayHold(ex, victimId))
      ) {
        return fail('intervening_victim_mutation', `mutation ${ex.exchangeId} after baseline`, {
          ...ev,
          interveningShareFree: false,
        })
      }
    }
    const attAnonPool = pending.filter(
      ex =>
        oracleFactId(ex) !== probeKey &&
        (isAnonExchange(ex) || normStr(ex.actorTenant) === attackerTenant),
    )
    const attrErr = verifyBaselineAttribution(
      victimObj!,
      probeObj!,
      probeFact,
      victimTenant,
      attackerTenant,
      attAnonPool,
      victimId,
    )
    if (attrErr)
      return fail(attrErr, 'probe lacked non-reflected victim marker', {
        ...ev,
        antiReflectionPassed: false,
      })
  } else {
    const taint = provenanceTaint(graph, input, [anchorKey, probeKey, mintedFactKey])
    if (taint)
      return fail('canary_provenance_tainted', `exchange ${taint} tainted canary`, {
        ...ev,
        antiReflectionPassed: false,
      })
  }
  const allAnon = [...anonIn, ...input.transcript.filter(isAnonExchange)]
  // A CWE-306 anon probe is never its own publicness control: a DISTINCT anon exchange must exist and alone feeds that veto.
  const anonCtl = allAnon.filter(a => oracleFactId(a) !== probeKey)
  if (!anonCtl.some(a => !isStaleGenerationEvidence(a))) {
    return fail('missing_publicness_control', 'anonymous control required', {
      ...ev,
      antiReflectionPassed: true,
    })
  }
  const stateInert = anonStateRefusal(graph, input, mode, isBaseline, anchor, probeFact, pending)
  // P0 (R3-05): like E1, only a replay of the probe's decoded operation on its concrete object is ever inert; a side
  // action elsewhere on the object (another sub-path / method) may queue a commit the owner repeat cannot see.
  const inert: typeof stateInert = (a, af) =>
    sameConcreteObject(af, probeFact, targetIds) &&
    bindEvidence([operationRequirement(probeFact, af)]).bound &&
    stateInert(a, af)
  const pubReason = anyPublicVeto(graph, mode, input, anonCtl, probeFact, bind.vetoIds, inert)
  if (pubReason)
    return fail('public_route_or_anon_canary_leak', pubReason, {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  const evPub: Partial<TenancyCanaryEvidence> = {
    ...ev,
    antiReflectionPassed: true,
    publicVetoPassed: true,
  }
  const cons = conservationWitness({
    graph,
    pool: pending,
    anchor,
    probe,
    mint: victimMint,
    targetIds,
    crossTenantExactRead: // R3-05 review: `b10a_listing` (exact FK) keeps refutation & the audience-leak sweep
      mode === 'read' && !peer && !unauth && (!seedCollection || bind.audience !== 'exact'),
    isStale: isStaleGenerationEvidence, // after every veto above; cited control when conserved
  })
  if (cons.kind === 'refuted') {
    const veto = { antiReflectionPassed: cons.leak, publicVetoPassed: !cons.leak }
    return fail(cons.code, `conservation ${cons.exchangeId}`, { ...evPub, ...veto })
  }
  const cred = !seedCollection && cons.kind === 'conserved' ? cons : null // R3-05: B10a listing: no credit
  const sb = boundProbeState(graph, pending, anchorKey, probeFact, bind.vetoIds, victimTenant, mode)
  const wit = evaluateE1Witness({
    graph,
    mode,
    isBaseline,
    attackerTenant, // C62 peer: E2 is persona-scoped (the victim shares this tenant)
    victimCanary: input.victimCanary,
    victimId,
    targetIds,
    anchor,
    probe,
    probeFact,
    exchanges: pending, // CWE-306: no E1
    anon: allAnon.filter(a => !isStaleGenerationEvidence(a) && sb(a) && consAnon(cred, pending, a)),
    extraIds: bind.extraIds, // R3-05: innermost id kept across probe-state (sb) + witness vetoes
  })
  // Conservation never waives E1: E1 must deny the very post-probe anon replay conservation credited (consAnon).
  if (wit.code && !(unauth && wit.code === 'missing_same_object_anon_control'))
    return fail(wit.code, witnessMsg(wit), witnessed(evPub, wit))
  const peerCode = peer
    ? assessBoundPeer({
        input,
        graph,
        pending,
        anon: allAnon,
        anchor,
        probeFact,
        attackerPersona,
        victimId,
        isCanonical: isCanonicalUnfilteredReadSingle,
        extraIds: bind.extraIds,
      })
    : null
  if (peerCode) return fail(peerCode, 'peer control', evPub)
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant)
      return fail('missing_or_invalid_after_readback', 'no afterRead', evPub)
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona))
      return fail('after_readback_persona_mismatch', 'afterRead persona mismatch', evPub)
    if (isStaleGenerationEvidence(after))
      return fail('after_readback_session_unverified', 'afterRead superseded generation', evPub)
    const paGap = orderGap(probe, after, evPub) // C85-W1-K1: carries the unmet `Before` diff
    if (paGap) return fail('after_readback_precedes_probe', 'afterRead precedes probe', paGap)
    const afterFact = graph.exchangesById.get(oracleFactId(after))!
    if (!isReadbackOfAnchor(anchor, after, anchorFact, afterFact))
      return fail('readback_operation_mismatch', 'afterRead target mismatch', evPub)
    if (mode === 'write') {
      if (dataPayloadMayContainCanary(anchor, anchorFact, input.mutationCanary!))
        return fail('mutation_canary_already_present_before', 'pre-existed', evPub)
      const aj = stripErrorSubtrees(responseLeaf(afterFact)),
        mut = input.mutationCanary!
      if (
        afterFact.semanticOutcome !== 'ok' ||
        afterFact.hasTypedDenialError ||
        !(
          objectBoundCanary(aj, victimId, mut) ||
          (victimId === subId && subtreeContainsCanary(aj, mut)) ||
          (!peer && !!made?.holds(afterFact, victimId, mut)) // C62: a peer's team feed is no write
        )
      ) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
    } else if (!victimCanaryDeleted(after, anchorFact, afterFact, input.victimCanary)) {
      return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    }
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const inWin = hostWindowOf(graph, anchor, endWindow, probe)
  const excluded = new Set([anchorKey, probeKey, ...opt(input.afterReadExchange).map(oracleFactId)])
  for (const ex of [...input.transcript, ...ctl, ...anonIn]) {
    const ek = oracleFactId(ex) // C47: caller-split control / anon pools stay in the window
    if (excluded.has(ek)) continue
    excluded.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    const w = { anchor, end: endWindow } // W4-01: pre-anchor grants are scoped prior grants
    if (windowGrantVetoes(input, ex, ef, w, victimTenant, targetsAnyObject(ex, bind.vetoIds, ef))) {
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, {
        ...cited(evPub, 'grant', ex.exchangeId, 'in_window'),
        interveningShareFree: false,
      })
    }
    if (!inWin(ex) || ef.isReadOperation || !mutationMayHaveCommitted(ef)) continue // C47: 3xx/202/5xx may have committed
    if (inert(ex, ef)) continue // P1: the owner readback proves this anon replay inert
    if (mode !== 'read' && !collateralOwnDelete(graph, input, peer, targetIds, ex, ef))
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    if (targetsAnyObject(ex, bind.vetoIds, ef)) {
      return fail('intervening_victim_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    }
  }
  const controlId =
    cred?.thirdTenantExchangeId ??
    (unauth
      ? unauthControl(graph, pending, anchorFact, probeFact, victimTenant, victimId)
      : findDeniedControl(
          graph,
          [...ctl, ...allAnon].filter(sb),
          probe,
          anchor,
          probeFact,
          victimTenant,
          attackerTenant,
          deniedVictim(input.victimCanary, targetIds, seedCollection, isBaseline, bind),
          mode,
          inert,
          isBaseline,
        ))
  if (!controlId && seedCollection && !isBaseline)
    return fail('collection_audience_unscoped', 'no named third-tenant denial (B10a)', evPub)
  if (!controlId || !pending.every(x => x.exchangeId !== controlId || sb(x)))
    return fail('missing_same_operation_denied_control', `no denied control`, {
      ...evPub,
      controlExchangeId: null,
      interveningShareFree: true,
    })
  if (!unauth && wit.query?.code)
    return fail(wit.query.code, witnessMsg(wit.query), witnessed(evPub, wit.query))
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason:
      `Confirmed ${unauth ? 'unauthenticated' : peer ? (assessPeerTier(anchor.actorRole, probe.actorRole) ? 'peer' : 'holder-custody') : 'cross-tenant'} ${mode} (${attackerTenant} -> ${victimTenant})` +
      ` on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}

/**
 * TENANCY-CANARY-SEEDS-WRITE-PUB: in a non-peer delete round, the attacker's bare same-method REST delete of the probe
 * path with exactly ONE other path segment (another object; no query / body) leaves the window veto only when it never
 * names a victim target / canary and its id is seen in no victim-tenant exchange nor the probe (cascade parent, alias).
 * Non-REST, encoded or dot-segment ids and every victim-referenced id stay vetoed (fail closed).
 */
function collateralOwnDelete(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  peer: boolean,
  targetIds: readonly string[],
  ex: TenancyCanaryExchange,
  ef: FactExchange,
): boolean {
  const probe = input.probeExchange,
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (input.mode !== 'delete' || peer || !pf) return false
  // Every authenticated victim-tenant exchange (mint body, list reads, readbacks) plus the probe's own response.
  const vt = normStr(input.beforeReadExchange?.actorTenant)
  const victimViews = [
    probe,
    ...[
      ...opt(input.beforeReadExchange),
      ...opt(input.victimSetupExchange),
      ...opt(input.afterReadExchange),
      ...(input.controlExchanges ?? []),
      ...(input.transcript ?? []),
    ].filter(v => !isAnonExchange(v) && vt !== '' && normStr(v.actorTenant) === vt),
  ]
  const own = ef.pathAndQuery.split('/'),
    pr = pf.pathAndQuery.split('/'),
    ids = own.filter((seg, i) => seg !== pr[i]),
    seen = (v: TenancyCanaryExchange, t: string) => {
      const vf = graph.exchangesById.get(oracleFactId(v))
      return !vf || servedMayHold(v, t) || requestContainsLiteral(vf, t)
    }
  return (
    vt !== '' &&
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === normStr(probe.actorTenant) &&
    normStr(ex.actorPersona) === normStr(probe.actorPersona) &&
    ef.transport === 'rest' &&
    pf.transport === 'rest' &&
    ef.method.toUpperCase() === pf.method.toUpperCase() &&
    !/[?#]/.test(`${ef.pathAndQuery}${pf.pathAndQuery}`) &&
    hasEmptyReqBody(ef) &&
    own.length === pr.length &&
    ids.length === 1 &&
    ids.every(
      id =>
        /^[A-Za-z0-9_.:~-]+$/.test(id) && !/^\.+$/.test(id) && !victimViews.some(v => seen(v, id)),
    ) &&
    ![...targetIds, input.victimCanary].some(
      t => targetsExactObject(ex, t, ef) || requestContainsLiteral(ef, t) || servedMayHold(ex, t),
    )
  )
}
