/**
 * PROVE-DX W1 (`layer: verify`): typed witnesses of a rejected tenancy round, computed from host-recorded exchanges
 * the kernel's verdict already rests on. Facts only — the kernel's rejection stands and nothing here re-derives a
 * kernel classifier:
 *   - `grant_veto`: the exact comparisons between the grant exchange a kernel `intervening_share_or_grant` veto cites
 *     and the round's probe (same actor persona, same credential fingerprint, grant tenant = resource owner, citation
 *     scope, a second cited grant the round itself recorded). The veto decision and its blast radius stay kernel-owned.
 *   - `object_binding_gap`: the anchor's id facts behind a `victim_object_binding_missing` rejection (the owner response
 *     the kernel skips, the anchor root's id keys, a created `Location`'s unaddressed static tail, candidate vs observed
 *     ids), projected verbatim on the verdict's `why: fact` line.
 *   - `tenancy_topology_gap`: a `same_tenant_not_cross_tenant` pair's attested personas + tenants and its RBAC pivot
 *     (`tenancyTopologyGapOf`, shared with the RBAC premise gap's advisory `crossTenantDenialPivotOf`).
 *   - `public_veto`: the anonymous publicness controls behind a `public_route_or_anon_canary_leak` veto (their steps,
 *     the 2xx ones, and the ones whose recorded response carries the owner canary).
 *   - `seed_custody_fact`: a missing-owner read round whose owner read back a pre-seeded marker without `DbPlant`
 *     custody (`seedCustodyFactsOf`, a typed witness: never a prose line).
 * `tenancySettledResult` also relays the kernel's typed `subReason` and the probe's observability, so an absence the
 * kernel never observed settles as a registered inconclusive host gap, never as the refuted code it rides on.
 */
import type { KernelCitations } from '../../kernel/primitives/index.ts'
import type { TenancyCanaryVerdict } from '../../kernel/index.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/support/share-grant-visibility.ts'
import { isRefusedExchange } from '../../kernel/support/canonical-refusal.ts'
import { isIdSegment } from '../../kernel/support/id-segment.ts'
import { isAnonExchange, normStr } from '../../kernel/support/tenant-identity.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { GrantSeedBinding } from './prove-grant-seed-binding.ts'
import { anchorRootIdsOf, ownerLineageAfter } from './prove-object-binding-facts.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import { withSettledProbe } from './prove-receipt-probe.ts'
import type {
  RoundRejectFacts,
  TenancyTopologyGapFacts,
  TopologyPivot,
} from './prove-reject-facts-types.ts'
import { citedIdsOf } from './prove-rejection-facts.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isTenantAttributedActor, pathSegmentsOf } from './prove-request-targets.ts'
import { proveOperationKeyOf } from './support/prove-exchange-custody-leaves.ts'
import { tenancyVerdictResult, type RoundExecutionResult } from './prove-round-state.ts'
import type { TenancyStandingCode } from './prove-tenancy-standing.ts'

type GrantVetoFacts = Extract<RoundRejectFacts, { kind: 'grant_veto' }>
type ObjectBindingGapFacts = Extract<RoundRejectFacts, { kind: 'object_binding_gap' }>
type PublicVetoFacts = Extract<RoundRejectFacts, { kind: 'public_veto' }>
type SeedCustodyFacts = Extract<RoundRejectFacts, { kind: 'seed_custody_fact' }>

/** The cited grant's principal as the kernel read it (round hop: its own stamps; run-wide: the fact-log actor). */
interface GrantPrincipal {
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly credentialFingerprint: string | null
}

/** A run-wide cited grant's principal (the run's fact log); `null`: not recorded there. */
type RunWideGrantLookup = (exchangeId: string) => GrantPrincipal | null

/** The run fact log's cited grant principal (`null`: no log bound, or the id is not recorded / has no actor). */
export function runWideGrantPrincipalOf(
  core: ProveHostCore,
  exchangeId: string,
): GrantPrincipal | null {
  const fact = evidenceFactLog(core.evidence)?.getExchange(exchangeId)
  if (!fact?.actor) return null
  return {
    actorPersona: fact.actor,
    actorTenant: fact.actorTenant,
    credentialFingerprint: credentialFingerprintOf(core, fact.actor),
  }
}

/**
 * `grant_veto` facts of a kernel grant citation (`null`: no grant citation, or the cited grant is recorded neither in
 * the round nor in the run's fact log — the witness never invents a principal).
 */
function grantVetoFactsOf(
  citations: KernelCitations | undefined,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  ownerTenant: string | null,
  runWide: RunWideGrantLookup,
): GrantVetoFacts | null {
  const cited = citedIdsOf(citations, 'grant')
  const citedExchangeId = cited[0]
  if (citedExchangeId === undefined) return null
  const inRound = (id: string) => exchanges.find(e => e.exchangeId === id)
  const roundGrant = inRound(citedExchangeId)
  const grant = roundGrant ?? runWide(citedExchangeId)
  if (grant === null) return null
  const probeFp = probe.credentialFingerprint
  const other = cited.slice(1).find(id => inRound(id) !== undefined)
  return {
    kind: 'grant_veto',
    citationScope: citations?.scope ?? (roundGrant ? 'in_window' : 'run_wide'),
    citedExchangeId,
    grantActorIsProbePersona: normStr(grant.actorPersona) === normStr(probe.actorPersona),
    sameCredentialFingerprint: probeFp !== null && grant.credentialFingerprint === probeFp,
    grantTenantIsOwner: ownerTenant !== null && normStr(grant.actorTenant) === normStr(ownerTenant),
    reanchor:
      other === undefined ? { kind: 'none' } : { kind: 'in_window_grant', exchangeId: other },
  }
}

const stepOf = (exchanges: readonly RecordedProveExchange[], ex: RecordedProveExchange): number =>
  exchanges.indexOf(ex) + 1

/** The id segments of a path (a templated `:id` slot or the kernel's `isIdSegment` shape), canary-carrying ones dropped. */
function idSegmentsOf(path: string, canary: string): string[] {
  const raw = path.split('?')[0] ?? ''
  const segs = pathSegmentsOf(raw).filter(Boolean)
  const tpl = normalizePathTemplate(raw).split('/').filter(Boolean)
  const aligned = tpl.length === segs.length
  return segs.filter(
    (seg, i) => !seg.includes(canary) && ((aligned && tpl[i] === ':id') || isIdSegment(seg)),
  )
}

/**
 * `object_binding_gap` facts of a `victim_object_binding_missing` rejection (`null`: no anchor recorded, so there is
 * no object whose binding could be described).
 */
function objectBindingGapFactsOf(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
): ObjectBindingGapFacts | null {
  if (anchor === undefined) return null
  const skipped = ownerLineageAfter(exchanges, anchor)[0]
  const ids = anchorRootIdsOf(anchor, canary)
  const location = createdLocationDocument(anchor)?.location.path ?? []
  const shape = normalizePathTemplate(`/${location.join('/')}`)
    .split('/')
    .filter(Boolean)
  const tail = location.at(-1)
  const probeSegs = pathSegmentsOf(probe.path.split('?')[0] ?? '')
  // A static last segment after an id segment (`/<collection>/<id>/<view>`), never addressed by the probe.
  const staticTail =
    tail !== undefined &&
    !tail.includes(canary) &&
    shape.at(-1) !== ':id' &&
    shape.slice(0, -1).includes(':id') &&
    !probeSegs.includes(tail)
  return {
    kind: 'object_binding_gap',
    skippedOwnerResponseStep: skipped ? stepOf(exchanges, skipped) : null,
    anchorRootIds: ids.keys,
    locationStaticTail: staticTail ? tail : null,
    candidateIds: [...new Set([...ids.values, ...idSegmentsOf(`/${location.join('/')}`, canary)])],
    observedIds: idSegmentsOf(probe.path, canary),
  }
}

/** The kernel's anonymous publicness veto of a tenancy claim. */
const PUBLIC_VETO_CODE = 'public_route_or_anon_canary_leak'

/**
 * `public_veto` facts of a kernel publicness veto: the round's anonymous exchanges other than the probe (the kernel's
 * own `isAnonExchange` stamp predicate), the 2xx ones, and those whose recorded response carries the owner canary.
 */
function publicVetoFactsOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  canary: string,
): PublicVetoFacts {
  const anon = exchanges.filter(e => e !== probe && isAnonExchange(e))
  const steps = (xs: readonly RecordedProveExchange[]) => xs.map(e => stepOf(exchanges, e))
  return {
    kind: 'public_veto',
    anonControlSteps: steps(anon),
    anonOkSteps: steps(anon.filter(e => e.status >= 200 && e.status < 300)),
    canaryEchoSteps: steps(anon.filter(e => canary.length > 0 && e.responseBody.includes(canary))),
  }
}

/**
 * The typed `seed_custody_fact` witness of a blocked `unattested_read_seed` grant seed (else null): the owner read back
 * an operator-seeded object no planted row attests (e.g. the lab refused to plant a table with no declared FK graph),
 * so a retry on that pre-seeded id can never bind; only an object the owner creates in-round under a host mint can.
 */
export function seedCustodyFactsOf(b: GrantSeedBinding): SeedCustodyFacts | null {
  if (b.kind !== 'unattested_read_seed') return null
  return {
    kind: 'seed_custody_fact',
    status: b.kind,
    blockedMarkers: b.blockedMarkers,
    missingLeg: 'db_plant_custody',
    remedy: 'create_fresh_object_in_round',
    tier2JudgedEligible: true,
  }
}

/** The kernel's same-tenant tenancy reject: the pair is a same-tenant RBAC pair (`intra_tenant_rbac`). */
const SAME_TENANT_PIVOT: TopologyPivot = {
  gap: 'same_tenant_not_cross_tenant',
  oracle: 'intra_tenant_rbac',
  mode: 'bfla',
}

/**
 * `tenancy_topology_gap` facts of a round the kernel rejected on its tenant boundary: the probe's attested persona +
 * tenant and the round's other tenant-stamped personas on the pivot's side of it (same tenant for an RBAC pivot,
 * another tenant for a tenancy pivot). Attested stamps only; the kernel's reject code names the gap.
 */
export function tenancyTopologyGapOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  pivot: TopologyPivot,
): TenancyTopologyGapFacts {
  const sameSide = pivot.gap === 'same_tenant_not_cross_tenant'
  const peers = exchanges.filter(
    e =>
      e.actorTenant !== null &&
      normStr(e.actorPersona) !== normStr(probe.actorPersona) &&
      (normStr(e.actorTenant) === normStr(probe.actorTenant)) === sameSide,
  )
  return {
    kind: 'tenancy_topology_gap',
    pivot,
    probePersona: probe.actorPersona,
    probeTenant: probe.actorTenant,
    peers: [...new Set(peers.map(e => e.actorPersona))],
  }
}

/**
 * The advisory tenancy pivot of an RBAC premise gap, from the round's raw recorded facts: the named-tenant personas of
 * another tenant whose request on the probe's own operation the target refused (the kernel's canonical refusal
 * reading), and the tenancy route + mode of that operation. `null` when the round recorded no such refusal.
 */
export function crossTenantDenialPivotOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange & { readonly isReadOperation: boolean },
): TenancyTopologyGapFacts | null {
  const operationKey = proveOperationKeyOf(probe)
  const denials = exchanges.filter(e => {
    if (!isTenantAttributedActor(e) || normStr(e.actorTenant) === normStr(probe.actorTenant))
      return false
    if (proveOperationKeyOf(e) !== operationKey) return false
    const view = toRbacExchange(e)
    const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
    return fact !== undefined && isRefusedExchange(fact)
  })
  const gap = 'cross_tenant_denial_observed'
  const pivot: TopologyPivot = probe.isReadOperation
    ? { gap, oracle: 'cross_tenant_read', mode: 'read' }
    : {
        gap,
        oracle: 'cross_tenant_write',
        mode: probe.method.toUpperCase() === 'DELETE' ? 'delete' : 'write',
      }
  const facts = tenancyTopologyGapOf(denials, probe, pivot)
  return facts.peers.length > 0 ? facts : null
}

/** The typed witness of an authenticated round's standing code: a same-tenant pair's RBAC pivot, a public object's controls. */
export function standingRejectFactsOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  code: TenancyStandingCode,
  victimCanary: string,
): RoundRejectFacts | null {
  if (code === SAME_TENANT_PIVOT.gap)
    return tenancyTopologyGapOf(exchanges, probe, SAME_TENANT_PIVOT)
  return code === PUBLIC_VETO_CODE ? publicVetoFactsOf(exchanges, probe, victimCanary) : null
}

/** A rejected anonymous read verdict as the witness reads it (the kernel's `rejectedBy` + citation, the round's arms). */
interface TenancyRejection {
  readonly rejectedBy: string | null
  readonly citations: KernelCitations | undefined
  readonly victimSetup: RecordedProveExchange | undefined
  readonly probe: RecordedProveExchange
  readonly victimTenant: string | null
}

/**
 * The typed witness of a rejected anonymous read: an unbound owner object's binding facts, a public veto's anonymous
 * controls, else the comparisons of a kernel grant citation; `null` for every other rejection (the kernel's citation /
 * obligation diff stays its witness).
 */
export function tenancyRejectFactsOf(
  exchanges: readonly RecordedProveExchange[],
  r: TenancyRejection,
  victimCanary: string,
  runWide: RunWideGrantLookup,
): RoundRejectFacts | null {
  if (r.rejectedBy === 'victim_object_binding_missing')
    return objectBindingGapFactsOf(exchanges, r.victimSetup, r.probe, victimCanary)
  if (r.rejectedBy === PUBLIC_VETO_CODE) return publicVetoFactsOf(exchanges, r.probe, victimCanary)
  return grantVetoFactsOf(r.citations, exchanges, r.probe, r.victimTenant, runWide)
}

/**
 * The kernel's verdict on an anonymous read as a round result: its machine code, except that an absence searched in a
 * lossy text decode (the broker captured the response as non-UTF-8 bytes: `binaryCustody`) was never observed, and
 * settles as the inconclusive host gap `canary_absence_unobservable`.
 */
export function tenancySettledResult(
  verdict: TenancyCanaryVerdict,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): RoundExecutionResult {
  const result = withSettledProbe(
    tenancyVerdictResult(verdict, probe.path, exchanges),
    probe.exchangeId,
  )
  const isUnobserved =
    verdict.rejectedBy === 'canary_absent_from_probe_data' && probe.binaryCustody !== undefined
  if (!isUnobserved) return result
  const gap = 'canary_absence_unobservable'
  const why = `${gap}: the kernel searched a lossy decode of binary bytes: ${result.hint ?? ''}`
  return { ...result, reasonCode: gap, failedStage: gap, hint: why }
}
