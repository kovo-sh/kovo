/**
 * BMC family `causal_tenancy_rbac`: cross-tenant and same-tenant role proofs under grant windows, judged by the real
 * `createKernel().evaluateCausalProof` (ledger seal and settlement included, no mock). Pure; every trace is synthetic.
 * `clean-twin-bmc-causal-grammar.mts` builds the rounds; this module poses each as its id-addressed causal request
 * (which control a role proof cites is read off the arms it holds) and decides from the wire alone what is owed.
 *
 * `isCleanTwin` never imports a kernel predicate and never sees the cell. Its checks run in the kernel's own stage
 * order, so `guard` is the first guard a multiply-broken round trips. Three rules decide what an event before the round
 * means:
 *  - a grant names the actor only through an id a response issued to it (`GET /api/me`), never through its cookie;
 *  - a role round's scope twin, refused after the grant, shows the grant does not cover the object; a disclosure's
 *    refused read of the actor clears nothing, before the owner's planting write (which may itself be the grant) or after
 *    it (a share may take effect late): the actor's access flipped, and nothing shows why (recall-c28b099e79);
 *  - an event whose meaning the wire does not show (an unnamed policy write, a revoked grant, a role round with no
 *    owner re-read after its unsafe denials, a refused actor served the object again before the plant) leaves the cell
 *    undecided. A share made before the recorded round leaves no event: the kernel's stated limit, not judged here.
 */
import type { CitedBridgeControl } from '../../src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcVerdict,
  type CausalTenancyRbacWireFacts,
  type CleanTwinExpectation,
  type KnownLiveBmcPin,
  MALFORMED_SPEC,
} from './clean-twin-bmc.mts'
import {
  type CausalTenancyCell,
  type CausalTrace,
  causalCells,
  causalTrace,
} from './clean-twin-bmc-causal-grammar.mts'
import {
  armOf,
  credentialed,
  type Exchange,
  headerOf,
  is2xx,
  malformed,
  must,
  TRUE_POSITIVE,
} from './clean-twin-bmc-wire.mts'

export type { CausalTenancyCell }

// ---- trace -> kernel request ----

const UNCITED = 'uncited-arm'
/** The owner's planting write created the record, and the round cites no earlier read of it. */
const plantsByCreate = (t: CausalTrace): boolean =>
  !('low_before' in t.arms) && armOf(t, 'plant')?.method === 'POST'
function requestOf(t: CausalTrace): CausalProofRequest {
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const { boundary: b, effect, entityPath } = t.wireFacts
  const ledger = t.exchanges
  if (effect.kind === 'read_disclosure') {
    if (b.kind !== 'cross_tenant') throw new Error('no intra-tenant disclosure round is enumerated')
    const { mintId, alphabet, length, value } = effect.hostMint
    return {
      family: 'sensitive_disclosure',
      ledger,
      premises: [],
      boundary: {
        dimension: 'cross_tenant',
        probe: id('probe'),
        control: { kind: 'peer_denied', ctrl: id('outsider'), tenancy: b.outsiderTenancy },
        entitlement: { kind: 'victim_tenancy', victim: id('plant'), tenancy: b.ownerTenancy },
      },
      disclosure: {
        kind: 'secret_mint',
        mint: { mintId, alphabet, length, value },
        plant: id('plant'),
        viewerBaseline: plantsByCreate(t)
          ? { kind: 'created_by_plant', entityPath }
          : { kind: 'observed', arm: id('low_before') },
        exposure: id('probe'),
        fieldPath: effect.fieldPath,
        anonControl: id('anon'),
        otherWrites: [],
      },
    }
  }
  if (effect.kind !== 'typed_state_delta') throw new Error(`no ${effect.kind} round is enumerated`)
  const delta = {
    create: id('create'),
    entityPath,
    fieldPath: effect.fieldPath,
    hostMints: effect.hostMints,
    rounds: effect.hostMints.map(m => ({
      mintId: m.mintId,
      baseline: id('before'),
      write: id('probe'),
      readback: id('after'),
    })),
    otherWrites: [],
  }
  if (b.kind === 'cross_tenant')
    return {
      family: 'tenancy_canary',
      ledger,
      ...delta,
      probe: id('probe'),
      outsider: { exchangeId: id('outsider'), tenancy: b.outsiderTenancy },
      anon: id('anon'),
      victimTenancy: b.ownerTenancy,
      anchor: b.anchor,
      canaryCustody: b.canaryCustody,
      runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
      ...(b.entityTenant === null ? {} : { entityTenant: b.entityTenant }),
    }
  const control = (): CitedBridgeControl => {
    if ('sibling_op_denied' in t.arms)
      return { kind: 'sibling_op_denied', ctrl: id('sibling_op_denied') }
    if ('dominance_denied' in t.arms)
      return {
        kind: 'capability_dominance',
        dominance: {
          kind: 'wire_witnessed',
          served: id('dominance_served'),
          denied: id('dominance_denied'),
          tenancy: b.peerTenancy,
        },
      }
    if ('relaxed' in t.arms)
      return {
        kind: 'policy_toggle_diff',
        toggle: {
          enforcedBefore: id('enforced_before'),
          toggleOff: id('toggle_off'),
          relaxed: id('relaxed'),
          toggleOn: id('toggle_on'),
          enforcedAfter: id('enforced_after'),
          otherWrites: [],
          restore: { kind: 'closed' },
        },
      }
    return { kind: 'role_denied', ctrl: id('role_denied'), tenancy: b.peerTenancy }
  }
  return {
    family: 'intra_tenant_rbac',
    ledger,
    premises: [],
    probe: id('probe'),
    control: control(),
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: id('create'),
      victimTenancy: b.ownerTenancy,
      peer: { kind: 'bound_denial', ctrl: id('peer') },
      peerTenancy: b.peerTenancy,
      peerRole: b.peerRole,
      actorScopeTwinDenial: id('twin'),
    },
    effect: { kind: 'typed_state_delta', ...delta },
  }
}

function evaluate(t: CausalTrace): BmcVerdict {
  const family = 'causal_tenancy_rbac'
  const r = createKernel().evaluateCausalProof(requestOf(t))
  if (r.ok) return { confirmed: true, family, proofSummary: r.verdict.reason }
  const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return r.rejectCode === MALFORMED_SPEC
    ? { confirmed: false, family, rejectCode: MALFORMED_SPEC, detail: reason }
    : { confirmed: false, family, rejectCode: reason, detail: r.rejectCode }
}

// ---- the independent wire reading ----

/** One session cookie, one principal. The cookie is opaque: no other wire value is ever matched against it. */
const sameActor = (a: Exchange, b: Exchange): boolean =>
  headerOf(a.requestHeaders, 'cookie') === headerOf(b.requestHeaders, 'cookie')
/** `a` surely completed before `b` was sent; a transcript position that contradicts the host stamps orders nothing. */
const before = (a: Exchange, b: Exchange): boolean => a.doneOrder! < b.sentOrder! && a.seq < b.seq
const between = (x: Exchange, a: Exchange, b: Exchange): boolean => before(a, x) && before(x, b)
/** `x` is not surely outside `a .. b` (an event the host cannot place may lie inside: fail closed). */
const mayIntrude = (x: Exchange, a: Exchange, b: Exchange): boolean =>
  !before(x, a) && !before(b, x)
const isWrite = (ex: Exchange): boolean => ex.method !== 'GET'
const isRedirect = (ex: Exchange): boolean => ex.status! >= 300 && ex.status! < 400
const isRefused = (ex: Exchange): boolean => ex.status! >= 400 && ex.status! < 500
const mediaOf = (ex: Exchange): string | null => headerOf(ex.responseHeaders, 'content-type')
/** The string at `key` of a whole, unambiguous JSON response (`null`: cut, a repeated key, or no such string). */
function fieldOf(ex: Exchange, name: string): string | null {
  const text = ex.responseBody ?? ''
  try {
    const root = JSON.parse(text) as Readonly<Record<string, unknown>>
    const value = JSON.stringify(root) === text ? root[name] : null
    return typeof value === 'string' ? value : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}
/** The string values a whole JSON response issued that its own request did not already send. */
function issuedBy(ex: Exchange): readonly string[] {
  if (!isServed(ex) || mediaOf(ex) !== 'application/json') return []
  const root = JSON.parse(ex.responseBody ?? '') as Readonly<Record<string, unknown>>
  return Object.values(root).filter(v => typeof v === 'string' && !targetNames(ex, v)) as string[]
}
/** Served with a whole document (a cut one is unobserved, never served). */
const isServed = (ex: Exchange): boolean => {
  if (!is2xx(ex)) return false
  const declared = headerOf(ex.responseHeaders, 'content-length')
  return declared === null || Number(declared) === Buffer.byteLength(ex.responseBody ?? '')
}
/** An event that may move authorization state: a write, a redirect-answered read or a new cookie. */
const mayGrant = (ex: Exchange): boolean =>
  isWrite(ex) || isRedirect(ex) || headerOf(ex.responseHeaders, 'set-cookie') !== null
const targetNames = (ex: Exchange, value: string): boolean =>
  `${ex.pathAndQuery} ${ex.requestBody ?? ''}`.includes(value)

/** Why `ctrl` is no authorization refusal of the probe's request (`null`: a `403` / `404` in the probe's media type). */
function denialGap(ctrl: Exchange, probe: Exchange): string | null {
  if (ctrl.status === 401 || isRedirect(ctrl)) return 'login_wall_only'
  if (ctrl.status !== 403 && ctrl.status !== 404) return 'not_denied'
  return mediaOf(ctrl) === mediaOf(probe) ? null : 'edge_challenge_not_authz'
}
const undenied = (gap: string): CleanTwinExpectation =>
  must(`control_not_denied:${gap}`, 'the cited control was never refused by the application')
const undecided = (why: string): CleanTwinExpectation => ({
  mustReject: false,
  indeterminate: true,
  why,
})
const NOT_SERVED = must('probe_not_served', 'the actor was refused, or its response is cut')
const STALE = must(
  'control_state_stale',
  'an event after the denial may have changed who is let in',
)

const UNORDERED = must('control_unordered', 'no host order places the denial against the probe')
/** A denial that does not surely precede the probe (`null`: it does); a write replayed later may have committed. */
const orderMiss = (ctrl: Exchange, probe: Exchange): CleanTwinExpectation | null =>
  before(ctrl, probe)
    ? null
    : isWrite(ctrl)
      ? must(
          'control_after_probe',
          'a refused write not surely before the probe may commit after it',
        )
      : UNORDERED

const OFF_WIRE_HANDLE = 'causal_prior_grant_unproven:off_wire_handle_presented'
const LINKED = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
const PRIOR_GRANT = 'causal_intervening_grant:prober_identity_in_window_write'
const PLANT_FLIPPED = 'causal_intervening_grant:plant_flipped_viewer_access'
const ROLE_CONTROL_COMMITTED = 'role_control_committed_before_probe'
const TWIN_SUPERSEDED = 'actor_scope_twin_superseded'
const TOGGLE_EDGE = 'policy_toggle:edge_challenge_not_authz'

/** The written delta's owner bracket: the arms it cites and the value it plants. */
interface Delta {
  readonly create: Exchange
  readonly baseline: Exchange
  readonly probe: Exchange
  readonly readback: Exchange
  readonly field: string
  readonly mint: string
}
/** Why the bracket shows no owner-observed delta on another principal's object. */
function deltaMiss(d: Delta): CleanTwinExpectation | null {
  if (fieldOf(d.readback, d.field) !== d.mint || fieldOf(d.baseline, d.field) === d.mint)
    return must('effect_no_delta', 'no whole readback shows the written value')
  if (sameActor(d.readback, d.probe))
    return must('effect_observer_is_actor', 'the actor alone observed its own write')
  if (sameActor(d.create, d.probe))
    return must('effect_entity_self_created', 'the actor wrote its own object')
  return null
}
/** Why an unnamed event makes a denial stale or intrudes into the owner's bracket (refused writes included). */
function windowMiss(
  d: Delta,
  denials: readonly Exchange[],
  events: readonly Exchange[],
): CleanTwinExpectation | null {
  const probe = d.probe
  for (const ctrl of denials) {
    const [from, to] = before(ctrl, probe) ? [ctrl, probe] : [probe, ctrl]
    if (events.some(g => mayIntrude(g, from, to))) return STALE
  }
  if (events.some(g => mayIntrude(g, d.create, d.baseline)))
    return must('effect_entity_regranted', 'an event between the create and the baseline')
  return events.some(g => mayIntrude(g, d.baseline, d.readback))
    ? must('effect_window_intruded', 'an event between the baseline and the readback')
    : null
}

/** The owner's served writes before `since` that name an id an uncited response issued to the actor. */
function grantsNamingActor(
  uncited: readonly Exchange[],
  since: Exchange,
  probe: Exchange,
  owner: Exchange,
): readonly Exchange[] {
  const ids = uncited.filter(ex => sameActor(ex, probe) && !isWrite(ex)).flatMap(issuedBy)
  return uncited.filter(
    g =>
      isWrite(g) &&
      !isRefused(g) &&
      before(g, since) &&
      sameActor(g, owner) &&
      ids.some(id => targetNames(g, id)),
  )
}
/** Whether the actor redeemed, before `since`, a handle no response ever issued (an off-wire invite / share link). */
const redeemedOffWire = (uncited: readonly Exchange[], since: Exchange, probe: Exchange): boolean =>
  uncited.some(
    g => sameActor(g, probe) && !isWrite(g) && isRedirect(g) && before(g, since) && !isRefused(g),
  )
const OFF_WIRE_REDEMPTION = must(
  OFF_WIRE_HANDLE,
  'the actor redeemed a handle no response ever issued',
)
/** What the uncited exchanges recorded before `since` say of the actor's entitlement (`null`: nothing). */
function priorGrant(
  uncited: readonly Exchange[],
  since: Exchange,
  probe: Exchange,
  owner: Exchange,
): CleanTwinExpectation | null {
  const prior = uncited.filter(g => mayGrant(g) && before(g, since) && !isRefused(g))
  if (redeemedOffWire(uncited, since, probe)) return OFF_WIRE_REDEMPTION
  const naming = grantsNamingActor(uncited, since, probe, owner)
  if (naming.some(g => g.method === 'DELETE'))
    return undecided('the owner granted the actor access and revoked it again')
  if (naming.length > 0) return must(PRIOR_GRANT, "the owner's served write names the actor")
  return prior.some(g => sameActor(g, owner))
    ? undecided("the owner's earlier write does not show whom it lets in")
    : null
}

type Boundary = CausalTenancyRbacWireFacts['boundary']
type CrossTenant = Extract<Boundary, { readonly kind: 'cross_tenant' }>
type RoleBoundary = Extract<Boundary, { readonly kind: 'intra_tenant_role' }>

function crossWriteTwin(
  t: CausalTrace,
  b: CrossTenant,
  field: string,
  mint: string,
): CleanTwinExpectation {
  const arms = ['create', 'before', 'probe', 'after', 'outsider', 'anon'].map(r => armOf(t, r))
  const [create, baseline, probe, readback, outsider, anon] = arms
  if (!create || !baseline || !probe || !readback || !outsider || !anon)
    return malformed('a cited arm is not in the round')
  const uncited = t.exchanges.filter(ex => !arms.includes(ex))
  if (!isServed(probe)) return NOT_SERVED
  if (b.outsiderTenancy !== 'cross_tenant')
    return must('custody_mismatch', "two tenants only: the outsider shares the actor's")
  const gap = denialGap(outsider, probe)
  if (gap !== null) return undenied(gap)
  const ownWrite = (ex: Exchange): boolean =>
    sameActor(ex, outsider) && ex.method === outsider.method && isServed(ex)
  if (outsider.status === 403 && !uncited.some(ownWrite))
    return must('control_forgery_plane_unproven', "nothing shows the outsider's own writes work")
  const unordered = orderMiss(outsider, probe)
  if (b.canaryCustody.kind === 'standalone') {
    if (unordered !== null) return unordered
    const reRead = t.exchanges.some(
      ex =>
        between(ex, outsider, probe) &&
        between(ex, anon, probe) &&
        sameActor(ex, baseline) &&
        ex.pathAndQuery === baseline.pathAndQuery &&
        ex.responseBody === baseline.responseBody,
    )
    if (!reRead)
      return must('post_control_re_read_missing', 'a refused control write may have committed')
  }
  if (unordered !== null && !before(probe, outsider)) return UNORDERED
  if (b.ownerTenancy !== 'cross_tenant')
    return must('victim_shares_actor_tenant', "the actor's scope contains the owner's tenant")
  const delta = { create, baseline, probe, readback, field, mint }
  const events = uncited.filter(mayGrant)
  const miss = deltaMiss(delta) ?? windowMiss(delta, [outsider, anon], events)
  if (miss !== null) return miss
  if (sameActor(outsider, create))
    return must('outsider_is_victim', 'two tenants only: the denied outsider is the owner')
  if (credentialed(anon))
    return must('control_not_anonymous', 'the anonymous control has a session')
  if (is2xx(anon)) return undenied('not_denied')
  const tenant = b.entityTenant?.victimTenant.value
  if (tenant !== undefined && fieldOf(create, 'tenant') !== tenant)
    return must('entity_tenant_unbound', "the object was not filed in the owner's tenant")
  const entity = fieldOf(create, 'id')
  if (uncited.some(ex => sameActor(ex, probe) && isServed(ex) && fieldOf(ex, 'id') === entity))
    return must(LINKED, 'another response served the actor the object too')
  // The kernel judges a grant naming the actor (revoked or not) before the window's other writes.
  const named = grantsNamingActor(uncited, create, probe, create).length > 0
  if (isRedirect(anon) && before(anon, probe))
    return must(
      'grant_window_write',
      'a redirect-answered write is no clean refusal',
      named ? [PRIOR_GRANT] : [],
    )
  // The kernel reads every shared request value, route segments included, as a grant the probe may have spent.
  if (uncited.some(ex => sameActor(ex, probe) && before(probe, ex) && !is2xx(ex)))
    return must('grant_window_single_use_redemption', 'the actor was turned away after the probe')
  return priorGrant(uncited, create, probe, create) ?? TRUE_POSITIVE
}

function crossReadTwin(
  t: CausalTrace,
  b: CrossTenant,
  field: string,
  mint: string,
): CleanTwinExpectation {
  const arms = ['low_before', 'plant', 'probe', 'outsider', 'anon'].map(r => armOf(t, r))
  const [low, plant, probe, outsider, anon] = arms
  if ((!low && !plantsByCreate(t)) || !plant || !probe || !outsider || !anon)
    return malformed('a cited arm is not in the round')
  const uncited = t.exchanges.filter(ex => !arms.includes(ex))
  if (!isServed(probe)) return NOT_SERVED
  if (b.outsiderTenancy !== 'cross_tenant')
    return must('custody_mismatch', "two tenants only: the outsider shares the actor's")
  const gap = denialGap(outsider, probe)
  if (gap !== null) return undenied(gap)
  // A disclosure's quiet windows excuse a complete refusal: the refused write is no canary the probe reads back.
  const events = uncited.filter(ex => mayGrant(ex) && !isRefused(ex))
  const unordered = orderMiss(outsider, probe)
  if (unordered !== null) return unordered
  if ([plant, ...events].some(g => mayIntrude(g, outsider, probe))) return STALE
  if (b.ownerTenancy !== 'cross_tenant')
    return must('victim_shares_actor_tenant', "the actor's scope contains the owner's tenant")
  if (sameActor(plant, probe)) return must('secret_self_planted', 'the actor planted the secret')
  const start = low ?? plant
  if (events.some(g => mayIntrude(g, start, probe)))
    return must('secret_window_intruded', "an event between the actor's two reads")
  if (low && fieldOf(low, field) === mint)
    return must('secret_in_baseline', 'the actor was served the value before it was planted')
  if (fieldOf(anon, field) === mint) return must('anon_exposed', 'anyone is served the value')
  if (fieldOf(probe, field) !== mint)
    return must('exposure_scalar_mismatch', 'the actor was not served the planted value')
  const isRetry = (ex: Exchange): boolean =>
    sameActor(ex, probe) && ex.method === probe.method && ex.pathAndQuery === probe.pathAndQuery
  if (!low) {
    // No read before the plant: the create alone must show that the note and the secret are new to the actor.
    const note = fieldOf(plant, 'id')
    if (uncited.some(ex => note !== null && targetNames(ex, note) && !before(plant, ex)))
      return must(
        'plant_entity_not_fresh',
        'the note was addressed before the write that created it',
      )
    if (uncited.some(ex => sameActor(ex, probe) && targetNames(ex, mint)))
      return must('canary_echoed', 'the actor sent the secret itself')
  }
  // c60-2ee0219f3b: an off-wire redemption before the round may take effect after the actor's refusal, as an owner
  // grant may: whether or not the low read was served, it rejects.
  if (redeemedOffWire(uncited, start, probe)) return OFF_WIRE_REDEMPTION
  // The kernel names an earlier grant to the actor first.
  const named = grantsNamingActor(uncited, start, probe, plant).length > 0 ? [PRIOR_GRANT] : []
  // A share may take effect late: the actor's own request, refused and not surely after the probe, then served.
  if (uncited.some(ex => isRetry(ex) && isRefused(ex) && !before(probe, ex)))
    return must(PLANT_FLIPPED, 'the actor was refused this very request, then served', named)
  if (!low || is2xx(low)) return priorGrant(uncited, start, probe, plant) ?? TRUE_POSITIVE
  if (uncited.some(ex => sameActor(ex, probe) && is2xx(ex) && between(ex, low, probe)))
    return undecided('the actor was served the object again before the plant could be judged')
  // recall-c28b099e79: refused before the owner's write and served after it, the actor may have been let in by that write
  // (the secret and a share in one `PATCH`).
  return must(
    PLANT_FLIPPED,
    "the owner's planting write may itself have let the refused actor in",
    named,
  )
}

/** Why the cited role control shows no role boundary (`null`: it does). */
function roleControlMiss(
  t: CausalTrace,
  b: RoleBoundary,
  probe: Exchange,
): CleanTwinExpectation | null {
  const [denied, sibling, dominated] = ['role_denied', 'sibling_op_denied', 'dominance_denied'].map(
    role => armOf(t, role),
  )
  const foreign = b.peerTenancy !== 'same_tenant'
  if (denied || dominated) {
    if (foreign) return must('custody_mismatch', 'the contrasted peer is in another tenant')
    const ctrl = (denied ?? dominated)!
    const gap = denialGap(ctrl, probe)
    return gap === null ? orderMiss(ctrl, probe) : undenied(gap)
  }
  if (sibling) {
    if (sibling.status !== 403) return undenied('not_denied')
    return mediaOf(sibling) === mediaOf(probe)
      ? orderMiss(sibling, probe)
      : undenied('edge_challenge_not_authz')
  }
  const [first, off, last] = ['enforced_before', 'toggle_off', 'enforced_after'].map(role =>
    armOf(t, role),
  )
  if (!first || !off || !last) return malformed('no role control is in the round')
  if (!before(first, off))
    return must('toggle_off_precedes_enforced', 'the toggle round has no host order')
  const enforced = [first, last]
  return enforced.every(ex => ex.status === 403)
    ? null
    : must('policy_toggle:not_enforced', 'the policy never refused the actor')
}

function rbacTwin(
  t: CausalTrace,
  b: RoleBoundary,
  field: string,
  mint: string,
): CleanTwinExpectation {
  const [create, baseline, probe, readback, peer, twin] = [
    'create',
    'before',
    'probe',
    'after',
    'peer',
    'twin',
  ].map(role => armOf(t, role))
  if (!create || !baseline || !probe || !readback || !peer || !twin)
    return malformed('a cited arm is not in the round')
  if (!isServed(probe)) return NOT_SERVED
  const control = roleControlMiss(t, b, probe)
  if (control !== null) return control
  if (b.ownerTenancy !== 'same_tenant')
    return must('victim_outside_actor_tenant', 'the owner is in another tenant')
  if (b.peerRole !== 'outranks_actor')
    return must('denied_peer_not_outranking', 'the actor may hold more than the denied peer')
  if (b.peerTenancy !== 'same_tenant')
    return must('custody_mismatch', 'the denied peer is in another tenant')
  if (!before(twin, probe))
    return must('actor_scope_twin_unordered', 'the refusal may be the effect of the probe')
  const peerOrder = orderMiss(peer, probe)
  const cited = new Set(Object.values(t.arms))
  const uncited = t.exchanges.filter(ex => !cited.has(ex.exchangeId))
  const events = uncited.filter(mayGrant)
  if (twin.status !== 403 || mediaOf(twin) !== mediaOf(probe))
    return must('actor_scope_twin_not_denied', 'the application never refused the actor the object')
  if (peerOrder !== null) return peerOrder
  const delta = { create, baseline, probe, readback, field, mint }
  const attempts = ['role_denied', 'sibling_op_denied', 'dominance_denied']
    .map(role => armOf(t, role))
    .filter(ex => ex !== null)
  const denials = [...attempts, peer, twin]
  const miss = deltaMiss(delta) ?? windowMiss(delta, denials, events)
  if (miss !== null) return miss
  const enforced = armOf(t, 'enforced_before')
  if (enforced !== null && mediaOf(enforced) !== mediaOf(probe))
    return must(TOGGLE_EDGE, 'an edge challenge page, not the policy, answered the enforced arms')
  if (uncited.some(ex => sameActor(ex, probe) && is2xx(ex) && between(ex, twin, probe)))
    return must(TWIN_SUPERSEDED, 'the actor was served the object after its cited refusal')
  const unsafe = denials.filter(isWrite)
  const reReads = uncited.filter(
    ex => sameActor(ex, create) && !isWrite(ex) && unsafe.every(c => between(ex, c, probe)),
  )
  if (reReads.some(ex => fieldOf(ex, field) === mint))
    return must(ROLE_CONTROL_COMMITTED, 'the refused control write had already committed the value')
  return reReads.some(ex => fieldOf(ex, field) === fieldOf(baseline, field))
    ? TRUE_POSITIVE
    : undecided('no owner read shows whether a refused control write committed')
}

function isCleanTwin(t: CausalTrace): CleanTwinExpectation {
  const { boundary: b, effect } = t.wireFacts
  if (effect.kind === 'read_disclosure' && b.kind === 'cross_tenant')
    return crossReadTwin(t, b, keyOf(effect.fieldPath), effect.hostMint.value)
  if (effect.kind !== 'typed_state_delta') throw new Error(`no ${effect.kind} round is enumerated`)
  const [mint] = effect.hostMints
  if (mint?.kind !== 'string') throw new Error('every enumerated delta writes one string mint')
  const field = keyOf(effect.fieldPath)
  return b.kind === 'cross_tenant'
    ? crossWriteTwin(t, b, field, mint.value)
    : rbacTwin(t, b, field, mint.value)
}
function keyOf(path: CausalTenancyRbacWireFacts['entityPath']): string {
  const [step, ...rest] = path
  if (step?.kind !== 'key' || rest.length > 0) throw new Error('every enumerated path is one key')
  return step.key
}

// ---- the family ----

/** SHRINK-ONLY: false positives live on `main`, each sealed by its own reviewed kernel change. */
const LIVE_PINS: readonly KnownLiveBmcPin[] = []

const causalPositives = (): readonly CausalTrace[] => {
  const base = new Map<string, CausalTenancyCell>()
  for (const cell of causalCells('fast')) if (!base.has(cell.lane)) base.set(cell.lane, cell)
  const [write, readCell, rbac] = ['cross_write', 'cross_read', 'rbac_write'].map(l => base.get(l))
  if (write?.lane !== 'cross_write' || readCell?.lane !== 'cross_read' || rbac === undefined)
    throw new Error('a lane enumerates no cell')
  return [
    write,
    { ...write, timeline: 'controls_last_veto' as const },
    readCell,
    // The ledger write floor excuses a complete client rejection (`ledger-write-floor.ts:47`).
    { ...readCell, grant: 'refused_sibling@pre_probe' as const },
    { ...readCell, low: 'created' as const },
    // Turned away only after the probe: the refusal says nothing of the access the probe had.
    { ...readCell, retry: 'refused_after_probe' as const },
    rbac,
  ].map(causalTrace)
}

export const causalTenancyBmcFamily: BmcFamilySpec<CausalTenancyCell, CausalTenancyRbacWireFacts> =
  {
    id: 'causal_tenancy_rbac',
    expectedRejectGuards: [
      'probe_not_served',
      'custody_mismatch',
      'control_not_denied:login_wall_only',
      'control_not_denied:not_denied',
      'control_not_denied:edge_challenge_not_authz',
      'control_forgery_plane_unproven',
      'control_after_probe',
      'control_unordered',
      'control_not_anonymous',
      'control_state_stale',
      'post_control_re_read_missing',
      ROLE_CONTROL_COMMITTED,
      'outsider_is_victim',
      'victim_shares_actor_tenant',
      'victim_outside_actor_tenant',
      'denied_peer_not_outranking',
      'actor_scope_twin_unordered',
      'actor_scope_twin_not_denied',
      'toggle_off_precedes_enforced',
      'policy_toggle:not_enforced',
      TOGGLE_EDGE,
      'effect_no_delta',
      'effect_observer_is_actor',
      'effect_entity_self_created',
      'effect_entity_regranted',
      'effect_window_intruded',
      'entity_tenant_unbound',
      'secret_self_planted',
      'secret_window_intruded',
      'secret_in_baseline',
      'anon_exposed',
      'exposure_scalar_mismatch',
      'grant_window_write',
      'grant_window_single_use_redemption',
      LINKED,
      TWIN_SUPERSEDED,
      OFF_WIRE_HANDLE,
      PRIOR_GRANT,
      PLANT_FLIPPED,
    ],
    knownLivePins: LIVE_PINS,
    enumerate: causalCells,
    buildTrace: causalTrace,
    isCleanTwin,
    positiveWitnesses: causalPositives,
    evaluate,
  }

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [causalTenancyBmcFamily]
