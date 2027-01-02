/**
 * C59 M2/M5 `resource_scoped_rbac` host settlement (`layer: verify`, selection only; the untouched kernel judges).
 *
 * An RBAC round with no host-verified tenant-wide role premise pivots here, wire-only, when the round's own recorded
 * exchanges show an ASYMMETRIC resource-scoped order (`core/auth/scoped-persona-rank.ts` over the shared
 * `extractResourceScopedWitnesses` projection: the privileged control's persona outranks the probe's on the probe's
 * resource and not vice versa) while the run's tenant_global denial ledger is SYMMETRIC between the pair off that
 * resource. No declared role string or rank table is consulted: two personas holding the same org role may each
 * dominate the other on a different resource. The host only names slots (custody `R2`, principal_a entitlements, alive
 * read, anonymous denial, durable readback, restriction premise, quiesce proof, prior-run grant veto); every soundness
 * leg is re-judged by the run's bound kernel (`evaluateResourceScopedRbac`). A slot the round does not carry fails closed with a classified code.
 */
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { canonicalAttestedAuthHeaders } from '../../kernel/support/request-credentials.ts'
import {
  PREMISE_GAP_KEPT_OPEN_COUNTER,
  rolePremiseGapKeptOpen,
  type RolePremiseGapStageOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type {
  DurableEffect,
  OriginQuiesceProof,
  ResourceRestrictionPremise,
  ResourceScopedRbacInput,
} from '../../kernel/oracles/resource-scoped-rbac.ts'
import type { PriorGrantEpochFact } from '../../kernel/support/prior-grant-epoch.ts'
import type { CustodyIdClaim } from '../../kernel/support/scoped-capability-lattice.ts'
import type { LiveRoleDenialWitness } from '../inline/role-denial-witness.ts'
import {
  extractResourceScopedWitnesses,
  scopedPersonaRankFromFactLog,
} from '../inline/live-resource-scoped-witnesses.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import { isFollowedLoginBounceRefusal } from '../../kernel/support/anon-replay-refusal.ts'
import { walkJsonLeavesBounded } from '../../kernel/support/bounded-json-walk.ts'
import { opKey } from '../../kernel/support/capability-lattice.ts'
import { findMarkerLeaf, readJsonLeafAt } from '../inline/live-tenancy-baseline-helpers.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import {
  absentAnonRefusalPairsOf,
  authzRoundFacts,
  type ProofRoundEnvelope,
} from './prove-round-envelope.ts'
import { isJudgeableDenial, rbacDeletionOf, rbacRefusalOf } from './prove-rbac-refusal-class.ts'
import { machineCode } from './prove-terminal-evidence.ts'
import type { RoundOutcomeArm } from './settlement-result.ts'
import {
  carriedMarkerOf,
  severalMarkersFact,
  type ProbeMarkerRead,
} from './support/prove-probe-marker.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

/** Non-empty path segments of a request target (query / fragment dropped). */
const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)

/** Scoped dominance of the control persona over the probe persona was bound on the probe's resource. */
export const RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND =
  'coding_prove.resource_rbac.scoped_dominance_bound'
/** A host-verified ResourceRestrictionPremise was bound (`.<kind>` suffix names the ADT arm). */
export const RESOURCE_RBAC_PREMISE_BOUND = 'coding_prove.resource_rbac.premise_bound'
/** The untouched `resource_scoped_rbac` kernel judged the shaped input. */
export const RESOURCE_RBAC_KERNEL_EVALUATED = 'coding_prove.resource_rbac.kernel_evaluated'

export interface ResourceRbacSettlementInput {
  /** The run's bound confirmation kernel (never a privately imported oracle entry point). */
  readonly kernel: Pick<BoundKernel, 'evaluateResourceScopedRbac'>
  readonly exchanges: readonly RecordedProveExchange[]
  readonly probe: RecordedProveExchange
  readonly privControl: RecordedProveExchange | undefined
  readonly beforeRead: RecordedProveExchange | undefined
  readonly afterRead: RecordedProveExchange | undefined
  /** The `mutationCanary` the probe itself carried (a control's own canary is never the probe's marker). */
  readonly mutationMarker: ProbeMarkerRead
  /** The run's same-origin, same-tenant denial ledger (`[]` when no live ledger backs the host: no asymmetry seen). */
  readonly tenantGlobalWitnesses: readonly LiveRoleDenialWitness[]
  /** Host-custody identity tokens of a persona (never the response it is anchored against). */
  readonly selfTokensOf: (persona: string) => readonly string[]
  /** Origin quiescence over the whole round transcript (the kernel's quiesce window covers every fact). */
  readonly quiesce: (window: readonly RecordedProveExchange[]) => ProveQuiesceWindow
  /** The run's open prior-run grant epochs on the probe origin, in host open order (kernel veto, cited). */
  readonly priorRunGrantEpochs: readonly PriorGrantEpochFact[]
  /** The round sealed for this one judgment: every transcript hop's host order, wire-auth custody and arm identity. */
  readonly envelope: ProofRoundEnvelope
  readonly onCounter: (name: string, delta?: number) => void
}

export type ResourceRbacSettlementResult = RoundOutcomeArm & {
  readonly pathTemplate: string
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint: string
}

/** `not_applicable`: no asymmetric scoped witness (or a tenant_global asymmetry the tenant-wide oracle owns). */
export type ResourceRbacSettlement =
  | { readonly kind: 'not_applicable'; readonly reason: string }
  | { readonly kind: 'settled'; readonly result: ResourceRbacSettlementResult }

/** Classified lattice code for a resource slot the round does not carry (a premise gap, never a refutation). */
const PREMISE_GAP = 'missing_role_restriction_premise'
/** The target refused the probe: an observed denial, never a premise gap. */
/** The host slots `selectSlots` can miss; the premise-bearing ones settle as a typed role-premise gap. */
type ResourceSlotGap =
  | 'resource_custody_unbound'
  | 'anon_denial_unbound'
  | 'member_alive_unbound'
  | 'readback_unbound'
type ResourcePremiseGapStage = RolePremiseGapStageOf<'resource_scoped_rbac'>
const HTTP_FORBIDDEN = 403
const ANON = 'anonymous'
const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * The credential headers the broker attested on one hop, by name. The recorded plane carries a vault header under one
 * collapsed label no credential vocabulary knows, so without these names the hop would read as credential-free.
 */
function attestedProvenanceOf(ex: RecordedProveExchange) {
  const names = [...canonicalAttestedAuthHeaders(ex.wireRequest?.hostAddedHeaders)]
  if (names.length === 0) return {}
  const wireCredentialProvenance: WireCredentialProvenance = {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: ex.actorPersona,
    session: null,
    headerNames: names,
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: names,
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  return { wireCredentialProvenance }
}

/** One round-local fact log over the round's exchanges (custody stamps as recorded); dropped with the settlement. */
function roundFactLog(exchanges: readonly RecordedProveExchange[]): HostFactLog {
  const log = new HostFactLog()
  for (const ex of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    const anon = ex.actorPersona === ANON
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: anon ? null : ex.actorPersona,
      actorTenant: anon ? null : ex.actorTenant,
      ...(anon ? {} : attestedProvenanceOf(ex)),
    })
  }
  return log
}

/** A resource of the probe path and the path ids enclosing it (`/orgs/<org>/projects/<R2>`: `R2` in `[<org>]`). */
interface ResourceScope {
  readonly r2: string
  readonly containers: readonly string[]
}

/** The probe-path resources (deepest id of each `[origin, ...ids]` scope) `sup` asymmetrically outranks the probe on. */
function asymmetricScopes(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  sup: string,
  tenant: string,
): readonly ResourceScope[] {
  const log = roundFactLog(exchanges)
  const witnesses = extractResourceScopedWitnesses(log)
  const rank = scopedPersonaRankFromFactLog(log)
  const own = new Set(pathSegments(probe.pathAndQuery))
  const byId = new Map<string, readonly string[]>()
  for (const scopeId of new Set(witnesses.filter(w => w.tenant === tenant).map(w => w.scopeId))) {
    const [origin, ...scoped] = JSON.parse(scopeId) as string[]
    if (origin !== probe.origin || scoped.length === 0 || !scoped.every(s => own.has(s))) continue
    const up = rank.outranksOnScope(sup, probe.actorPersona, tenant, scopeId)
    if (!up || rank.outranksOnScope(probe.actorPersona, sup, tenant, scopeId)) continue
    const r2 = scoped.at(-1)!
    byId.set(r2, [...(byId.get(r2) ?? []), ...scoped.slice(0, -1)])
  }
  return [...byId].map(([r2, containers]) => ({ r2, containers }))
}

/** Tenant_global ledger witnesses between the pair off `r2` order them in exactly one direction. */
function tenantGlobalAsymmetric(
  ledger: readonly LiveRoleDenialWitness[],
  a: string,
  b: string,
  r2: string,
): boolean {
  const offScope = ledger.filter(w => !pathSegments(w.pathAndQuery).includes(r2))
  const over = (hi: string, lo: string): boolean =>
    offScope.some(
      w => norm(w.ownerExchange.persona) === hi && norm(w.memberExchange.persona) === lo,
    )
  return over(norm(b), norm(a)) !== over(norm(a), norm(b))
}

/**
 * H2 auto-route trigger: the ledger orders `a` over `b` on one resource and `b` over `a` on a DISTINCT one (a counter-cell
 * to tenant-global dominance), so no tenant-wide order ranks the pair and only a resource-scoped order can.
 */
export function globalDominanceCounterCell(
  ledger: readonly LiveRoleDenialWitness[],
  a: string,
  b: string,
): boolean {
  const cells = (hi: string, lo: string): ReadonlySet<string> =>
    new Set(
      ledger
        .filter(
          w =>
            norm(w.ownerExchange.persona) === norm(hi) &&
            norm(w.memberExchange.persona) === norm(lo),
        )
        .map(w => pathSegments(w.pathAndQuery).join('/')),
    )
  const down = cells(b, a)
  return [...cells(a, b)].some(r1 => [...down].some(r2 => r1 !== r2))
}

/** The kernel lattice's own-record id keys (`scoped-capability-lattice.ts` `PRIMARY_ID_KEYS`). */
const PRIMARY_ID_KEYS = ['id', '_id', 'uuid'] as const

/** A decoded id leaf as text (`null`: no id, or a number JSON decoding rounded away from its wire spelling). */
const idTextOf = (v: unknown): string | null => {
  if (typeof v === 'string') return v
  return typeof v === 'number' && Number.isSafeInteger(v) ? String(v) : null
}

/**
 * The primary ids of a response record: on its root, or on a record reached through single-key envelopes (the kernel
 * re-reads the claim under its own envelope depth).
 */
function primaryIdsOf(json: unknown): readonly string[] {
  const out: string[] = []
  let node = json
  while (node !== null && typeof node === 'object' && !Array.isArray(node)) {
    const rec = node as Record<string, unknown>
    out.push(...PRIMARY_ID_KEYS.flatMap(k => idTextOf(rec[k]) ?? []))
    const vals = Object.values(rec)
    node = vals.length === 1 ? vals[0] : null
  }
  return out
}

/** `id` is a leaf of the decoded response (an exhausted walk shows nothing). */
const responseShows = (ex: RecordedProveExchange, id: string): boolean => {
  const r = walkJsonLeavesBounded(ex.responseJson, l => idTextOf(l.value) === id)
  return r.kind === 'ok' && r.value
}

const isWrite = (ex: RecordedProveExchange): boolean => !isReplaySafeReadMethod(ex.method)
const sameTarget = (x: RecordedProveExchange, p: RecordedProveExchange): boolean =>
  x.method === p.method && x.pathAndQuery === p.pathAndQuery && x.requestBody === p.requestBody

interface ResourceSlots {
  readonly custody: CustodyIdClaim
  readonly entitled: readonly CustodyIdClaim[]
  readonly anon: RecordedProveExchange
  readonly alive: RecordedProveExchange
  readonly durable: DurableEffect
}

declare const custodyOfResource: unique symbol
/** principal_b's verified custody of the resource; only {@link selectResourceCustody} constructs one. */
interface ResourceCustody {
  readonly exchange: RecordedProveExchange
  readonly claim: CustodyIdClaim
  readonly via: 'collection_create' | 'owner_read'
  readonly [custodyOfResource]: true
}

/**
 * principal_b's custody of `r2`: its collection create (a write serving `r2` as its primary id that a later principal_b
 * success addresses as `<create path>/<r2>`), else its owner read (`r2` addressed and shown). A `victimSetup` tag only
 * prefers one among exchanges the same check already accepted: `kovo.diff` tags the canary-planting write, which may edit
 * `r2` or create another record.
 */
function selectResourceCustody(
  before: readonly RecordedProveExchange[],
  sup: RecordedProveExchange,
  r2: string,
): ResourceCustody | null {
  const own = before.filter(e => e.actorPersona === sup.actorPersona && isHttp2xx(e.status))
  const addressed = (create: RecordedProveExchange): boolean => {
    const item = [...pathSegments(create.pathAndQuery), r2]
    return own.some(g => {
      const at = pathSegments(g.pathAndQuery)
      return g.seq > create.seq && item.every((seg, n) => at[n] === seg)
    })
  }
  const pick = (
    via: ResourceCustody['via'],
    verified: (e: RecordedProveExchange) => boolean,
  ): ResourceCustody | null => {
    const hits = own.filter(verified)
    const exchange = hits.find(e => e.roleTag === 'victimSetup') ?? hits[0]
    if (!exchange) return null
    return { exchange, claim: { exchangeId: exchange.exchangeId, id: r2 }, via } as ResourceCustody
  }
  return (
    pick(
      'collection_create',
      e => isWrite(e) && primaryIdsOf(e.responseJson).includes(r2) && addressed(e),
    ) ??
    pick(
      'owner_read',
      e => !isWrite(e) && pathSegments(e.pathAndQuery).includes(r2) && responseShows(e, r2),
    )
  )
}

/**
 * principal_a's entitlement claims: every id its own writes were served. The kernel verifies a claim only when the
 * custody create's own operation minted it, and one unverifiable claim rejects the round, so a later write echoing an
 * id such a create already minted (an edit of `R1`) is not claimed twice. An id no create minted (an invite
 * acceptance, a join) may be how principal_a reaches `r2`: it stays claimed and the kernel rejects it.
 */
function entitlementsOf(
  i: ResourceRbacSettlementInput,
  before: readonly RecordedProveExchange[],
  custody: ResourceCustody,
  r2: string,
): readonly CustodyIdClaim[] {
  const { probe, exchanges } = i
  const graph = buildEvidenceFactGraph({ exchanges: authzRoundFacts(i.envelope, exchanges) })
  const opOf = (e: RecordedProveExchange): string | null => {
    const fact = graph.exchangesById.get(e.exchangeId)
    return fact ? opKey(fact) : null
  }
  const createOp = custody.via === 'collection_create' ? opOf(custody.exchange) : null
  const claims = before.flatMap(e => {
    if (e.actorPersona !== probe.actorPersona || !isWrite(e) || !isHttp2xx(e.status)) return []
    const ids = primaryIdsOf(e.responseJson).filter(id => id !== r2)
    // A record with several id spellings is claimed under the one the round addresses it by.
    const id =
      ids.find(x => exchanges.some(g => pathSegments(g.pathAndQuery).includes(x))) ?? ids[0]
    const minted = createOp !== null && opOf(e) === createOp
    return id === undefined ? [] : [{ exchangeId: e.exchangeId, id, minted }]
  })
  const mintedIds = new Set(claims.filter(c => c.minted).map(c => c.id))
  return claims
    .filter(c => c.minted || !mintedIds.has(c.id))
    .map(({ exchangeId, id }) => ({ exchangeId, id }))
}

/**
 * The anonymous control on the probe's exact request: its latest wire `401` / `403`, else its latest wire-proven followed
 * login bounce, which on a write must sit between the privileged control and the baseline read (the kernel's order).
 */
function anonControlOf(
  i: ResourceRbacSettlementInput,
  sup: RecordedProveExchange,
): RecordedProveExchange | undefined {
  const { probe, exchanges, beforeRead: base } = i
  const anon = exchanges.filter(e => e.actorPersona === ANON && sameTarget(e, probe))
  const denied = anon.findLast(e => e.status === 401 || e.status === 403)
  if (denied || anon.length === 0) return denied
  const graph = buildEvidenceFactGraph({ exchanges: authzRoundFacts(i.envelope, exchanges) })
  return anon.findLast(e => {
    if (isWrite(probe) && !(base && sup.seq < e.seq && e.seq < base.seq)) return false
    const fact = graph.exchangesById.get(e.exchangeId)
    return fact !== undefined && isFollowedLoginBounceRefusal(fact, graph)
  })
}

/** Host slot selection over the round (the kernel re-verifies custody, entitlement mint, order and effect). */
function selectSlots(
  i: ResourceRbacSettlementInput,
  sup: RecordedProveExchange,
  r2: string,
): ResourceSlots | ResourceSlotGap {
  const { probe, exchanges } = i
  const before = exchanges.filter(e => e.seq < probe.seq)
  const custody = selectResourceCustody(before, sup, r2)
  if (!custody) return 'resource_custody_unbound'
  const entitled = entitlementsOf(i, before, custody, r2)
  const anon = anonControlOf(i, sup)
  if (!anon) return 'anon_denial_unbound'
  const alive = before.findLast(
    e =>
      e.actorPersona === probe.actorPersona &&
      !isWrite(e) &&
      isHttp2xx(e.status) &&
      e.credentialFingerprint === probe.credentialFingerprint,
  )
  if (!alive) return 'member_alive_unbound'
  if (!isWrite(probe))
    return {
      custody: custody.claim,
      entitled,
      anon,
      alive,
      durable: { kind: 'read_served' },
    }
  const { beforeRead: base, afterRead: rb } = i
  const marker = carriedMarkerOf(i.mutationMarker)
  if (!base || !rb || !marker) return 'readback_unbound'
  const durable: DurableEffect = {
    kind: 'write_marker',
    baselineReadId: base.exchangeId,
    readbackId: rb.exchangeId,
    marker,
  }
  return { custody: custody.claim, entitled, anon, alive, durable }
}

/**
 * The ResourceRestrictionPremise the round carries, in cascade order: a temporal entitlement ablation (principal_a's
 * own forbidden probe-target request before its first entitlement mint), else the canonical-resource overwrite
 * (principal_a's forbidden read of `R2` after the privileged control overwrote `R2` with its own canary, the value the
 * baseline read serves at the readback's marker path). Whitebox guard parity needs a source-guard feed this host
 * does not receive: never synthesized. The ablation is nominated only when a response shows every container of `R2`:
 * the kernel's shared-container veto weighs response-issued ids, so a parent seen only in paths (whose seat the `R1`
 * mint may grant) would go unjudged.
 */
function selectPremise(
  i: ResourceRbacSettlementInput,
  sup: RecordedProveExchange,
  slots: ResourceSlots,
  { r2, containers }: ResourceScope,
): ResourceRestrictionPremise | null {
  const { probe, exchanges } = i
  /** principal_a's latest judgeable denial among `at`, a wire `403` first. */
  const denialOf = (
    at: (e: RecordedProveExchange) => boolean,
  ): RecordedProveExchange | undefined => {
    const denials = exchanges.filter(
      e => e.actorPersona === probe.actorPersona && at(e) && isJudgeableDenial(e),
    )
    return denials.findLast(e => e.status === HTTP_FORBIDDEN) ?? denials.at(-1)
  }
  const firstMintSeq = Math.min(
    ...slots.entitled.map(e => exchanges.find(x => x.exchangeId === e.exchangeId)!.seq),
  )
  const pre = denialOf(e => sameTarget(e, probe) && e.seq < firstMintSeq)
  const containersShown = containers.every(c => exchanges.some(e => responseShows(e, c)))
  if (slots.entitled.length > 0 && pre && containersShown)
    return {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified: attestHostVerifiedPremise('cross_resource_entitlement_ablation'),
      ablation: { kind: 'temporal', preEntitlementProbeId: pre.exchangeId },
    }
  const { beforeRead: base, afterRead: rb } = i
  const marker = carriedMarkerOf(i.mutationMarker)
  const leaf =
    base && rb && marker ? findMarkerLeaf(rb.responseJson, base.responseJson, marker) : null
  const canary = leaf ? readJsonLeafAt(base?.responseJson, leaf.path) : undefined
  const rd = denialOf(
    e =>
      !isWrite(e) &&
      e.seq > sup.seq &&
      e.seq < probe.seq &&
      pathSegments(e.pathAndQuery).includes(r2),
  )
  if (!isWrite(sup) || !rd || typeof canary !== 'string' || !canary) return null
  return {
    kind: 'canonical_resource_no_read_state_causality',
    hostVerified: attestHostVerifiedPremise('canonical_resource_no_read_state_causality'),
    canonicalReadDeniedId: rd.exchangeId,
    overwriteId: sup.exchangeId,
    canary,
  }
}

/** The kernel quiesce proof over the whole transcript: only a minted, sound run window (else fail closed). */
function quiesceProofOf(i: ResourceRbacSettlementInput): OriginQuiesceProof | null {
  const window = i.quiesce(i.exchanges)
  if (window.kind !== 'run_window' || quiesceWindowReject(window, 'write') !== null) return null
  const seqs = i.exchanges.map(e => e.seq)
  return {
    hostVerified: attestHostVerifiedPremise('quiesce'),
    transcriptComplete: true,
    fromSeq: Math.min(...seqs),
    toSeq: Math.max(...seqs),
  }
}

/**
 * Settle an RBAC round as `resource_scoped_rbac` when its wire shows an asymmetric scoped order and a symmetric
 * tenant_global cell; `not_applicable` leaves the tenant-wide settlement in charge.
 */
export function settleResourceScopedRbac(i: ResourceRbacSettlementInput): ResourceRbacSettlement {
  const { probe, privControl: sup } = i
  const tenant = probe.actorTenant
  if (!sup || !tenant || sup.actorPersona === ANON || probe.actorPersona === ANON)
    return { kind: 'not_applicable', reason: 'pair_unbound' }
  if (norm(sup.actorPersona) === norm(probe.actorPersona) || sup.actorTenant !== tenant)
    return { kind: 'not_applicable', reason: 'pair_unbound' }
  const scopes = asymmetricScopes(i.exchanges, probe, sup.actorPersona, tenant)
  if (scopes.length === 0) return { kind: 'not_applicable', reason: 'no_asymmetric_scoped_witness' }
  const pathTemplate = normalizePathTemplate(probe.path)
  const markers = severalMarkersFact(i.mutationMarker)
  const reject = (stage: string, code: string): ResourceRbacSettlement => ({
    kind: 'settled',
    result: {
      confirmed: false,
      pathTemplate,
      failedStage: `resource_scoped_rbac.${stage}`,
      reasonCode: code,
      hint: `resource_scoped_rbac pivot: ${stage} (probe=${probe.actorPersona} control=${sup.actorPersona})${markers && `: ${markers}`}`,
    },
  })
  /** A typed role-premise gap stage (c88 W0-A): the coverage classifier keeps it `open`, counted here. */
  const premiseGap = (stage: ResourcePremiseGapStage): ResourceRbacSettlement => {
    const out = reject(stage, PREMISE_GAP)
    if (out.kind === 'settled' && rolePremiseGapKeptOpen(out.result))
      i.onCounter(PREMISE_GAP_KEPT_OPEN_COUNTER)
    return out
  }
  const scope = scopes[0]
  if (scopes.length !== 1 || scope === undefined) return premiseGap('resource_scope_ambiguous')
  const { r2 } = scope
  if (tenantGlobalAsymmetric(i.tenantGlobalWitnesses, probe.actorPersona, sup.actorPersona, r2))
    return { kind: 'not_applicable', reason: 'tenant_global_asymmetric' }
  i.onCounter(RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND)
  if (rbacDeletionOf(i.envelope, probe, 'resource_scoped_rbac') !== null) {
    const quiesceReject = quiesceWindowReject(
      i.quiesce(i.exchanges),
      isWrite(probe) ? 'write' : 'read',
    )
    if (quiesceReject !== null) return reject('origin_quiesce_unproven', 'origin_not_quiesced')
    i.onCounter('coding_prove.resource_rbac.attested_deletion')
    return reject(EFFECT_POLICY_OPEN, EFFECT_POLICY_OPEN)
  }
  const slots = selectSlots(i, sup, r2)
  if (typeof slots === 'string')
    return slots === 'resource_custody_unbound' || slots === 'readback_unbound'
      ? premiseGap(slots)
      : reject(slots, slots)
  // The kernel credits only a 2xx probe: a judgeable denial behind a 2xx privileged control settles as the denial,
  // whatever premise the round carries; any other refusal (5xx, 429, 422, 401) stays open. A non-2xx write whose
  // marker the readback serves (a form `303`) took effect: never a denial.
  const landed =
    slots.durable.kind === 'write_marker' && responseShows(i.afterRead!, slots.durable.marker)
  if (!isHttp2xx(probe.status) && !landed) {
    const refusal = rbacRefusalOf(probe, sup, 'any')
    return reject(refusal.kind === 'denial' ? 'probe_not_2xx' : 'probe_not_denial', refusal.code)
  }
  const premise = selectPremise(i, sup, slots, scope)
  if (!premise) return premiseGap('premise_unbound')
  i.onCounter(`${RESOURCE_RBAC_PREMISE_BOUND}.${premise.kind}`)
  const quiesce = quiesceProofOf(i)
  if (!quiesce) return reject('origin_quiesce_unproven', 'origin_not_quiesced')
  const input: ResourceScopedRbacInput = {
    transcript: authzRoundFacts(i.envelope, i.exchanges),
    absentAnonRefusalPairs: absentAnonRefusalPairsOf(i.envelope),
    tenant,
    inferior: probe.actorPersona,
    superior: sup.actorPersona,
    resource: slots.custody,
    inferiorEntitledIds: slots.entitled,
    inferiorSelfTokens: i.selfTokensOf(probe.actorPersona),
    probeId: probe.exchangeId,
    privControlId: sup.exchangeId,
    anonDeniedId: slots.anon.exchangeId,
    aliveAfterDenialId: slots.alive.exchangeId,
    durable: slots.durable,
    quiesce,
    priorRunGrantedPrincipals: i.priorRunGrantEpochs,
    premise,
  }
  const verdict = i.kernel.evaluateResourceScopedRbac(input)
  i.onCounter(RESOURCE_RBAC_KERNEL_EVALUATED)
  if (!verdict.confirmed) {
    const code = machineCode('resource_scoped_rbac_rejected', verdict.rejectedBy)
    return {
      kind: 'settled',
      result: {
        confirmed: false,
        pathTemplate,
        failedStage: code,
        reasonCode: code,
        hint: verdict.reason,
      },
    }
  }
  return {
    kind: 'settled',
    result: {
      confirmed: verdict.confirmed,
      pathTemplate,
      reasonCode: machineCode('kernel_confirmed', verdict.reason),
      hint: `resource_scoped_rbac premise=${premise.kind} resource=${r2}`,
      receipt: {
        oracle: verdict.oracleId,
        resource: r2,
        premise: premise.kind,
        decidingExchangeId: probe.exchangeId,
        exchangeIds: i.exchanges.map(e => e.exchangeId),
      },
    },
  }
}
