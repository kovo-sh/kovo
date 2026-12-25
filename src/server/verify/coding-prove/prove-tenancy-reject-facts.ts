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
import { tenancySetupGapOf, type TenancySetupGap } from '../leads/reject-codes/tenancy.ts'
import type { KernelCitations } from '../../kernel/primitives/index.ts'
import type { TenancyCanaryVerdict } from '../../kernel/index.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { isRefusedExchange } from '../../kernel/support/canonical-refusal.ts'
import { isIdSegment } from '../../kernel/oracles/tenancy-created-id-html-read.ts'
import { isAnonExchange, normStr } from '../../kernel/support/tenant-identity.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isSmallIntKey } from '../../kernel/support/object-binding-scope.ts'
import { strictDenialRedirect } from '../../kernel/support/object-binding-minted-int-legs.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { GrantSeedBinding } from './prove-grant-seed-binding.ts'
import { anchorRootIdsOf, ownerLineageAfter } from './prove-object-binding-facts.ts'
import { createdLocationDocument, mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import { withSettledProbe } from './prove-receipt-probe.ts'
import type {
  RoundRejectFacts,
  TenancyTopologyGapFacts,
  TopologyPivot,
} from './prove-reject-facts-types.ts'
import { citedIdsOf } from './prove-rejection-facts.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isHttp2xx,
  isTenantAttributedActor,
  pathSegmentsOf,
  requestScalarLeaves,
  requestTargetsOf,
  smallIntIdValues,
} from './prove-request-targets.ts'
import { proveOperationKeyOf } from './support/prove-exchange-custody-leaves.ts'
import { tenancyVerdictResult, type RoundExecutionResult } from './prove-round-state.ts'

type GrantVetoFacts = Extract<RoundRejectFacts, { kind: 'grant_veto' }>
type ObjectBindingGapFacts = Extract<RoundRejectFacts, { kind: 'object_binding_gap' }>
type PublicVetoFacts = Extract<RoundRejectFacts, { kind: 'public_veto' }>
type SeedCustodyFacts = Extract<RoundRejectFacts, { kind: 'seed_custody_fact' }>
type DeniedReadPairGapFacts = Extract<RoundRejectFacts, { kind: 'denied_read_pair_gap' }>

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

/** The kernel codes an unbound small-int owner id rides on (the `denied_read_pair_gap` witness's scope). */
type UnboundOwnerIdCode = DeniedReadPairGapFacts['rejectedBy']

/** One host-recorded request path (a query, if any, is ignored). */
type RecordedPath = Pick<RecordedProveExchange, 'path'>

const isRead = (e: RecordedProveExchange): boolean => isReplaySafeReadMethod(e.method)
const pathOf = (e: RecordedPath): string[] => pathSegmentsOf(e.path.split('?')[0] ?? '')

/** A created `Location`'s resolved URL (path segments re-encoded, query kept), else null. */
function createdLocationUrl(anchor: RecordedProveExchange): string | null {
  const doc = createdLocationDocument(anchor)
  if (doc === null) return null
  const q = new URLSearchParams(doc.location.query).toString()
  return `/${doc.location.path.map(encodeURIComponent).join('/')}${q ? `?${q}` : ''}`
}

/**
 * A recorded read answered by the kernel's strict non-canonical denial redirect (`strictDenialRedirect`: one same-origin
 * `Location`, no `Refresh`, a cookie-free login sink or a path-prefix bounce dropping `id`'s path slot).
 */
function isStrictDenialRedirect(d: RecordedProveExchange, id: string): boolean {
  const location = headerCI(d.responseHeaders, 'location')
  const slot = pathOf(d)
    .filter(g => g !== '')
    .indexOf(id)
  const wire = {
    origin: d.origin,
    target: d.pathAndQuery,
    status: d.status,
    locations: location === '' ? [] : [location],
    refreshes: headerCI(d.responseHeaders, 'refresh') === '' ? 0 : 1,
    setsCookie: headerCI(d.responseHeaders, 'set-cookie') !== '',
  }
  return strictDenialRedirect(wire, id, slot < 0 ? null : slot) !== null
}

/** A path segment the route-shape normalizer folds to `:id` (UUID / pure-numeric / long-hex token). */
const isIdShaped = (seg: string): boolean =>
  normalizePathTemplate(`/${encodeURIComponent(seg)}`) === '/:id'

/** The prefix key of a path's non-empty (decoded) segments through slot `i` (that slot included). */
export const prefixKeyOf = (segs: readonly string[], i: number): string =>
  JSON.stringify(segs.slice(0, i + 1))

/**
 * Prefix keys ({@link prefixKeyOf}) of the small-int path segments the given recorded request paths share as a static
 * mount / version prefix across unrelated operations: under the same parent segments that slot only ever carries this
 * ONE id-shaped value, and at least two distinct static (non-id) segments follow it (`/1/projects/7` beside
 * `/1/users/me`: `1` roots both trees). A collection's object ids vary in that slot across the recorded objects, so an
 * id addressed beside another id of its collection is never a prefix. Recorded host paths only (no route
 * vocabulary): with one recorded tree the slot stays a candidate. One object's sibling sub-collections recorded with no
 * other object of its collection fold away too: a missed witness line only, never a kernel input. The ONE shared
 * mount-prefix helper: the denied-read witness reads it over its round, the advisory `literal id` lint
 * (`literalIdLintOf`) over the round plus {@link runWidePathsOf}.
 */
export function sharedNumericPrefixesOf(exchanges: readonly RecordedPath[]): ReadonlySet<string> {
  const slotValues = new Map<string, Set<string>>()
  const children = new Map<string, { readonly parent: string; readonly next: Set<string> }>()
  for (const e of exchanges) {
    const segs = pathOf(e).filter(g => g !== '')
    segs.forEach((seg, i) => {
      if (!isIdShaped(seg)) return
      const parent = JSON.stringify(segs.slice(0, i))
      slotValues.set(parent, (slotValues.get(parent) ?? new Set()).add(seg))
      const next = segs[i + 1]
      if (!isSmallIntKey(seg) || next === undefined || isIdShaped(next)) return
      const key = prefixKeyOf(segs, i)
      const kids = children.get(key) ?? { parent, next: new Set<string>() }
      children.set(key, { ...kids, next: kids.next.add(next) })
    })
  }
  const shared = [...children].filter(
    ([, c]) => c.next.size >= 2 && slotValues.get(c.parent)?.size === 1,
  )
  return new Set(shared.map(([key]) => key))
}

/**
 * Every request path the run's fact log recorded on an origin `round` addressed (another origin's routes say nothing
 * about this one's mounts); none when no fact log is bound, so the round's own paths are then the only evidence.
 */
export function runWidePathsOf(
  evidence: ProveEvidenceBinding,
  round: readonly RecordedProveExchange[],
): readonly RecordedPath[] {
  const origins = new Set(round.map(e => e.origin))
  const recorded = evidenceFactLog(evidence)?.orderedExchanges() ?? []
  return recorded.filter(f => origins.has(f.origin)).map(f => ({ path: f.pathAndQuery }))
}

/** A path's non-empty segments minus the shared numeric prefixes ({@link sharedNumericPrefixesOf}). */
const objectSegmentsOf =
  (prefixes: ReadonlySet<string>) =>
  (path: readonly string[]): string[] => {
    const segs = path.filter(g => g !== '')
    return segs.filter((_, i) => !prefixes.has(prefixKeyOf(segs, i)))
  }

/**
 * `denied_read_pair_gap` facts (else null): the probe targeted a small-int id the `victimSetup` owner returned (its
 * id-keyed response scalars, its GET path, or its created `Location`), and before the probe the round recorded no
 * prober 403 / 404 / strict denial-redirect read of the exact owner GET URL beside the owner's 2xx read of it (the
 * kernel's small-int FK leg (b) `deniedReadPair`). The URL is the `victimSetup` GET itself, else the owner's first later 2xx read naming the id,
 * else the created `Location`; none of those: null (the next move never invents a URL).
 */
function deniedReadPairGapFactsOf(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  rejectedBy: UnboundOwnerIdCode,
): DeniedReadPairGapFacts | null {
  if (anchor === undefined) return null
  const targets = new Set([...requestTargetsOf(probe), ...requestScalarLeaves(probe)])
  const location = createdLocationDocument(anchor)?.location.path ?? []
  const prefixes = sharedNumericPrefixesOf(exchanges)
  const objectSegments = objectSegmentsOf(prefixes)
  const mintedIds = mintedLocationSegmentsOf(anchor)
    .filter(m => !prefixes.has(prefixKeyOf(location, m.slot)))
    .map(m => m.value)
  // Path and `Location` segments are walked leaf-first: the deepest numeric segment names the object, an earlier one
  // is a numeric mount prefix (`/en/123/analytics/view-snapshot/5/` -> `5`, never `123`); a numeric segment the round
  // shares as a static prefix of unrelated routes (`/1/projects` beside `/1/users/me`) is never an object id,
  // and neither is a `Location` segment the create request's own path already carried (`mintedLocationSegmentsOf`).
  const anchorIds = [
    ...smallIntIdValues(anchor.responseJson),
    ...(isRead(anchor) ? objectSegments(pathOf(anchor)) : []).toReversed(),
    ...mintedIds.toReversed(),
  ]
  const id = anchorIds.find(v => isSmallIntKey(v) && targets.has(v))
  if (id === undefined) return null
  const sameOwner = (e: RecordedProveExchange) =>
    normStr(e.actorPersona) === normStr(anchor.actorPersona) &&
    normStr(e.actorTenant) === normStr(anchor.actorTenant)
  const window = exchanges.filter(e => e.seq >= anchor.seq && e.seq < probe.seq && e !== probe)
  const ownerOk = window.filter(e => sameOwner(e) && isRead(e) && isHttp2xx(e.status))
  const ownerGetUrl =
    ownerOk.find(e => objectSegments(pathOf(e)).includes(id))?.pathAndQuery ??
    (objectSegments(location).includes(id) ? createdLocationUrl(anchor) : null)
  if (ownerGetUrl === null) return null
  const ownerRead = ownerOk.find(e => e.pathAndQuery === ownerGetUrl)
  const proberDenied = window.some(
    d =>
      isRead(d) &&
      (d.status === 403 || d.status === 404 || isStrictDenialRedirect(d, id)) &&
      d.pathAndQuery === ownerGetUrl &&
      normStr(d.actorPersona) === normStr(probe.actorPersona),
  )
  if (ownerRead !== undefined && proberDenied) return null
  return {
    kind: 'denied_read_pair_gap',
    rejectedBy,
    smallIntId: id,
    ownerGetUrl,
    ownerReadStep: ownerRead ? stepOf(exchanges, ownerRead) : null,
    nextMove: {
      kind: 'observe_denied_read_pair',
      ownerExpect: '2xx',
      proberExpect: '403_or_404',
      order: 'before_write_probe',
    },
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

/** A rejected tenancy verdict as the witness reads it (the kernel's `rejectedBy` + citation, the round's arms). */
interface TenancyRejection {
  readonly rejectedBy: string | null
  readonly citations: KernelCitations | undefined
  readonly victimSetup: RecordedProveExchange | undefined
  readonly probe: RecordedProveExchange
  readonly victimTenant: string | null
}

/**
 * The typed witness of a rejected tenancy round: an unbound small-int owner id's missing denied-read-pair next move,
 * an unbound owner object's binding facts, a same-tenant pair's RBAC
 * pivot, a public veto's anonymous controls, else the comparisons of a kernel grant citation; `null` for every other
 * rejection (the kernel's citation / obligation diff stays its witness).
 */
export function tenancyRejectFactsOf(
  exchanges: readonly RecordedProveExchange[],
  r: TenancyRejection,
  victimCanary: string,
  runWide: RunWideGrantLookup,
): RoundRejectFacts | null {
  if (r.rejectedBy === 'victim_object_binding_missing')
    return (
      deniedReadPairGapFactsOf(exchanges, r.victimSetup, r.probe, r.rejectedBy) ??
      objectBindingGapFactsOf(exchanges, r.victimSetup, r.probe, victimCanary)
    )
  if (r.rejectedBy === 'missing_host_victim_canary') {
    const gap = deniedReadPairGapFactsOf(exchanges, r.victimSetup, r.probe, r.rejectedBy)
    if (gap !== null) return gap
  }
  if (r.rejectedBy === SAME_TENANT_PIVOT.gap)
    return tenancyTopologyGapOf(exchanges, r.probe, SAME_TENANT_PIVOT)
  if (r.rejectedBy === PUBLIC_VETO_CODE) return publicVetoFactsOf(exchanges, r.probe, victimCanary)
  return grantVetoFactsOf(r.citations, exchanges, r.probe, r.victimTenant, runWide)
}

/** The registered inconclusive host gap of a kernel tenancy reject whose refuting absence was never observed. */
export type TenancyUnobservedGap = Extract<
  TenancySetupGap,
  'small_int_fk_unproven' | 'canary_absence_unobservable'
>

/**
 * The unobserved-absence gap of a rejected tenancy verdict, else null:
 *   - `small_int_fk_unproven`: the kernel's own typed `subReason` (a small-int FK reject whose only denial pair is a 401
 *     without its live-session proof, or a 5xx control without its no-persist proof), never parsed from prose;
 *   - `canary_absence_unobservable`: `canary_absent_from_probe_data` over a probe whose response the broker captured as
 *     non-UTF-8 bytes (`binaryCustody`): the kernel searched a lossy text decode, so the absence was never observed.
 */
export function tenancyUnobservedGapOf(
  verdict: Pick<TenancyCanaryVerdict, 'confirmed' | 'rejectedBy' | 'subReason'>,
  probe: Pick<RecordedProveExchange, 'binaryCustody'>,
): TenancyUnobservedGap | null {
  if (verdict.confirmed) return null
  const gap = tenancySetupGapOf({
    rejectedBy: verdict.rejectedBy,
    subReason: verdict.subReason ?? null,
    mutationCanarySupplied: true,
    afterReadSupplied: true,
    probeBodyBinary: probe.binaryCustody !== undefined,
  })
  return gap === 'small_int_fk_unproven' || gap === 'canary_absence_unobservable' ? gap : null
}

/**
 * A tenancy kernel verdict as a round result: the kernel's machine code, except an unobserved absence
 * ({@link tenancyUnobservedGapOf}) settles as its inconclusive host gap with the kernel code kept in the hint.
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
  const gap = tenancyUnobservedGapOf(verdict, probe)
  if (gap === null) return result
  const kernelCode = verdict.subReason
    ? `${verdict.rejectedBy}/${verdict.subReason}`
    : verdict.rejectedBy
  return {
    ...result,
    reasonCode: gap,
    failedStage: gap,
    hint: `${gap}: kernel ${kernelCode} rests on an absence the round never observed: ${result.hint ?? ''}`,
  }
}
