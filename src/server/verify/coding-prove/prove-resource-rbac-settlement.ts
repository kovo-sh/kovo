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
import {
  PREMISE_GAP_KEPT_OPEN_COUNTER,
  rolePremiseGapKeptOpen,
  type RolePremiseGapStageOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type {
  DurableEffect,
  OriginQuiesceProof,
  ResourceRestrictionPremise,
  ResourceScopedRbacInput,
} from '../../kernel/oracles/resource-scoped-rbac.ts'
import type { PriorGrantEpochFact } from '../../kernel/support/prior-grant-epoch.ts'
import type { CustodyIdClaim } from '../../kernel/support/scoped-capability-lattice.ts'
import type { LiveDynamicDenialWitness } from '../inline/live-dynamic-role-premises.ts'
import {
  extractResourceScopedWitnesses,
  scopedPersonaRankFromFactLog,
} from '../inline/live-resource-scoped-witnesses.ts'
import { pathSegments } from '../../kernel/oracles/tenancy-peer-denial-witness.ts'
import { findMarkerField } from '../inline/live-tenancy-baseline-helpers.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { machineCode } from './prove-terminal-evidence.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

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
  readonly mutationMarker: string | undefined
  /** The run's same-origin, same-tenant denial ledger (`[]` when no live ledger backs the host: no asymmetry seen). */
  readonly tenantGlobalWitnesses: readonly LiveDynamicDenialWitness[]
  /** Host-custody identity tokens of a persona (never the response it is anchored against). */
  readonly selfTokensOf: (persona: string) => readonly string[]
  /** Origin quiescence over the whole round transcript (the kernel's quiesce window covers every fact). */
  readonly quiesce: (window: readonly RecordedProveExchange[]) => ProveQuiesceWindow
  /** The run's open prior-run grant epochs on the probe origin, in host open order (kernel veto, cited). */
  readonly priorRunGrantEpochs: readonly PriorGrantEpochFact[]
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  readonly onCounter: (name: string, delta?: number) => void
}

export interface ResourceRbacSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate: string
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint: string
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

/** `not_applicable`: no asymmetric scoped witness (or a tenant_global asymmetry the tenant-wide oracle owns). */
export type ResourceRbacSettlement =
  | { readonly kind: 'not_applicable'; readonly reason: string }
  | { readonly kind: 'settled'; readonly result: ResourceRbacSettlementResult }

/** Classified lattice code for a resource slot the round does not carry (a premise gap, never a refutation). */
const PREMISE_GAP = 'missing_role_restriction_premise'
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
    })
  }
  return log
}

/** The single-id resource scopes of the probe path (`[origin, id]`) that `sup` dominates `inf` on, asymmetrically. */
function asymmetricScopes(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  sup: string,
  tenant: string,
): { readonly ids: readonly string[]; readonly multiId: boolean } {
  const log = roundFactLog(exchanges)
  const witnesses = extractResourceScopedWitnesses(log)
  const rank = scopedPersonaRankFromFactLog(log)
  const own = new Set(pathSegments(probe.pathAndQuery))
  const ids = new Set<string>()
  let multiId = false
  for (const scopeId of new Set(witnesses.filter(w => w.tenant === tenant).map(w => w.scopeId))) {
    const [origin, ...scoped] = JSON.parse(scopeId) as string[]
    if (origin !== probe.origin || scoped.length === 0 || !scoped.every(s => own.has(s))) continue
    const up = rank.outranksOnScope(sup, probe.actorPersona, tenant, scopeId)
    if (!up || rank.outranksOnScope(probe.actorPersona, sup, tenant, scopeId)) continue
    if (scoped.length === 1) ids.add(scoped[0]!)
    else multiId = true
  }
  return { ids: [...ids], multiId }
}

/** Tenant_global ledger witnesses between the pair off `r2` order them in exactly one direction. */
function tenantGlobalAsymmetric(
  ledger: readonly LiveDynamicDenialWitness[],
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
  ledger: readonly LiveDynamicDenialWitness[],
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

const primaryIdOf = (json: unknown): string | null => {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) return null
  const id = (json as Record<string, unknown>).id
  return typeof id === 'string' || typeof id === 'number' ? String(id) : null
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

/** Host slot selection over the round (the kernel re-verifies custody, entitlement mint, order and effect). */
function selectSlots(
  i: ResourceRbacSettlementInput,
  sup: RecordedProveExchange,
  r2: string,
): ResourceSlots | ResourceSlotGap {
  const { probe, exchanges } = i
  const before = exchanges.filter(e => e.seq < probe.seq)
  const custodyEx =
    exchanges.find(e => e.roleTag === 'victimSetup') ??
    before.find(
      e =>
        e.actorPersona === sup.actorPersona &&
        isHttp2xx(e.status) &&
        (primaryIdOf(e.responseJson) === r2 || pathSegments(e.pathAndQuery).includes(r2)),
    )
  if (!custodyEx) return 'resource_custody_unbound'
  const entitled = before.flatMap(e => {
    const id = primaryIdOf(e.responseJson)
    const own = e.actorPersona === probe.actorPersona && isWrite(e) && isHttp2xx(e.status)
    return own && id !== null && id !== r2 ? [{ exchangeId: e.exchangeId, id }] : []
  })
  const anon = exchanges.findLast(
    e => e.actorPersona === ANON && (e.status === 401 || e.status === 403) && sameTarget(e, probe),
  )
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
      custody: { exchangeId: custodyEx.exchangeId, id: r2 },
      entitled,
      anon,
      alive,
      durable: { kind: 'read_served' },
    }
  const { beforeRead: base, afterRead: rb, mutationMarker: marker } = i
  if (!base || !rb || !marker) return 'readback_unbound'
  const durable: DurableEffect = {
    kind: 'write_marker',
    baselineReadId: base.exchangeId,
    readbackId: rb.exchangeId,
    marker,
  }
  return { custody: { exchangeId: custodyEx.exchangeId, id: r2 }, entitled, anon, alive, durable }
}

/**
 * The ResourceRestrictionPremise the round carries, in cascade order: a temporal entitlement ablation (principal_a's
 * own forbidden probe-target request before its first entitlement mint), else the canonical-resource overwrite
 * (principal_a's forbidden read of `R2` after the privileged control overwrote `R2` with its own canary, the value the
 * baseline read serves in the readback's marker field). Whitebox guard parity needs a source-guard feed this host
 * does not receive: never synthesized.
 */
function selectPremise(
  i: ResourceRbacSettlementInput,
  sup: RecordedProveExchange,
  slots: ResourceSlots,
  r2: string,
): ResourceRestrictionPremise | null {
  const { probe, exchanges } = i
  const byA = (e: RecordedProveExchange): boolean =>
    e.actorPersona === probe.actorPersona && e.status === HTTP_FORBIDDEN
  const firstMintSeq = Math.min(
    ...slots.entitled.map(e => exchanges.find(x => x.exchangeId === e.exchangeId)!.seq),
  )
  const pre = exchanges.findLast(e => byA(e) && sameTarget(e, probe) && e.seq < firstMintSeq)
  if (slots.entitled.length > 0 && pre)
    return {
      kind: 'cross_resource_entitlement_ablation',
      hostVerified: attestHostVerifiedPremise('cross_resource_entitlement_ablation'),
      ablation: { kind: 'temporal', preEntitlementProbeId: pre.exchangeId },
    }
  const { beforeRead: base, afterRead: rb, mutationMarker: marker } = i
  const field =
    base && rb && marker ? findMarkerField(rb.responseJson, base.responseJson, marker) : null
  const canary = field ? (base?.responseJson as Record<string, unknown> | null)?.[field] : undefined
  const rd = exchanges.findLast(
    e =>
      byA(e) &&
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

/** Kernel fact view of a round exchange (raw recorded wire, host persona / tenant / role stamps, host order). */
function toFact(i: ResourceRbacSettlementInput, ex: RecordedProveExchange): RawFactExchangeInput {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.actorPersona,
    tenant: ex.actorTenant,
    role: ex.actorRole,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    attestedAuthHeaders: ex.wireRequest?.hostAddedHeaders ?? null,
    requestBody: ex.requestBody ?? null,
    requestJson: ex.requestJson,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    ...i.hostOrder(ex.exchangeId),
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
  if (scopes.ids.length === 0 && !scopes.multiId)
    return { kind: 'not_applicable', reason: 'no_asymmetric_scoped_witness' }
  const pathTemplate = normalizePathTemplate(probe.path)
  const reject = (stage: string, code: string): ResourceRbacSettlement => ({
    kind: 'settled',
    result: {
      confirmed: false,
      pathTemplate,
      failedStage: `resource_scoped_rbac.${stage}`,
      reasonCode: code,
      hint: `resource_scoped_rbac pivot: ${stage} (probe=${probe.actorPersona} control=${sup.actorPersona})`,
    },
  })
  /** A typed role-premise gap stage (c88 W0-A): the coverage classifier keeps it `open`, counted here. */
  const premiseGap = (stage: ResourcePremiseGapStage): ResourceRbacSettlement => {
    const out = reject(stage, PREMISE_GAP)
    if (out.kind === 'settled' && rolePremiseGapKeptOpen(out.result))
      i.onCounter(PREMISE_GAP_KEPT_OPEN_COUNTER)
    return out
  }
  const r2 = scopes.ids[0]
  if (scopes.ids.length !== 1 || scopes.multiId || r2 === undefined)
    return premiseGap('resource_scope_ambiguous')
  if (tenantGlobalAsymmetric(i.tenantGlobalWitnesses, probe.actorPersona, sup.actorPersona, r2))
    return { kind: 'not_applicable', reason: 'tenant_global_asymmetric' }
  i.onCounter(RESOURCE_RBAC_SCOPED_DOMINANCE_BOUND)
  const slots = selectSlots(i, sup, r2)
  if (typeof slots === 'string')
    return slots === 'resource_custody_unbound' || slots === 'readback_unbound'
      ? premiseGap(slots)
      : reject(slots, slots)
  const premise = selectPremise(i, sup, slots, r2)
  if (!premise) return premiseGap('premise_unbound')
  i.onCounter(`${RESOURCE_RBAC_PREMISE_BOUND}.${premise.kind}`)
  const quiesce = quiesceProofOf(i)
  if (!quiesce) return reject('origin_quiesce_unproven', 'origin_not_quiesced')
  const input: ResourceScopedRbacInput = {
    transcript: i.exchanges.map(ex => toFact(i, ex)),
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
        exchangeIds: i.exchanges.map(e => e.exchangeId),
      },
    },
  }
}
