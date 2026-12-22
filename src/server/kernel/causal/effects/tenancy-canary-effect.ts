/**
 * P2-2C P-2a: the `tenancy_canary` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses a cross-tenant break of principal_b's object custody through host-minted
 * `kovo_tc_<hex>` seeds (a 32 / 34 lowercase-hex CSPRNG body: `>= 127` bits), judged on ONE sealed fact projection:
 *  - `read`: principal_b's served `anchor` write planted its `victim_seed` canary; principal_a's whole `probe` read
 *    serves it verbatim and never sent it (an echo is no disclosure);
 *  - `write`: principal_a's served `probe` write sends a fresh `attacker_mutation` canary minted for principal_a, and
 *    principal_b's whole `readback` (after it) serves that canary and principal_b's own seed as direct leaves of ONE
 *    JSON object node (the sealed binder never binds `object` across a body-carrying write, so object custody is this
 *    structural co-location; a feed or nested list showing them in different nodes rejects). The node must be the
 *    object principal_b's anchor CREATED: the probe addresses `<anchor collection path>/<id>`, `id` is minted by the
 *    anchor's served JSON response (never on its request) under one key set, and the readback node holds `id` under
 *    that same key set (principal_a's own object that merely denormalizes principal_b's seed rejects); the readback reads
 *    that member URL, holds `id` under no other key set, and shows the mutation canary in that one node only (principal_b's
 *    own object quoting principal_a's write to principal_a's own object rejects). `before: null` (no owner
 *    pre-read) is admitted only because the mutation canary is a fresh `>= 127`-bit host mint no exchange but the probe
 *    ever sent; a present `before` is principal_b's identical read showing the seed, never the mutation canary;
 *  - `delete` (P-2b-4): the `anchor` is principal_b's served safe read showing its own seed live (never sending it);
 *    principal_a's probe lands (served, or a same-origin `302` / `303` PRG bounce) and principal_b's identical whole
 *    `readback` after it is a wire `404` / `410` never showing the seed. The anonymous control replays the delete itself
 *    and is sent and done before it; the quiet window over `[anchor, readback]` vetoes every other unrefused write (an
 *    owner self-delete, a cascade); `tenancyDeleteBinding` binds the seed node to the id the delete addresses.
 * Seals (all fail closed): every cited and window arm is sealed and host-order stamped (`sent < done`); the owner /
 * prober pair is `cross_tenant` under `assessTenantBoundaryRelation` (platform scope, host-attested ancestor tenant,
 * same persona and every same-tenant pair, including `peerTierOf` admin / owner -> `null`, reject); the probe's
 * principal is wire-contradicted against the anchor's; an anonymous control of the read target (the probe, or the
 * write's readback) after the anchor is a whole wire denial that never shows a canary; no host-declared window
 * exchange that may have granted access
 * (unrefused write, unserved / redirected read, `Set-Cookie`) lies between the anchor and the close, and no host-declared
 * prior-run hop is such a grant either (P-2b-4: the same `mayGrant` predicate); P-2b-1: the shared
 * cross-tenant grant window (`../adapters/grant-window-hops.ts` `evaluateGrantWindow`: token relay, single-use
 * redemption, unattested link and action-read vetoes over every host-declared arm, the seed and mutation canaries as
 * host mints) admits the anchor -> probe span, conjunctive with that quiet window (it only adds vetoes). P-2b-2: the E7 gates of `../adapters/tenancy-visibility-gates.ts` (anchor
 * publicness / third-tenant audience, prior entitlement, a same-object anonymous control, a B10a listing audience) are
 * judged after the grant window (veto-only, like it). P-2b-3 (`read`; P-2b-4 `delete`, veto-only, last): the object-binding gates
 * of `../adapters/tenancy-object-binding-gates.ts` (a safe-read probe serving the seed in a JSON node that holds the id
 * the anchor minted at its root, that id's created-ID custody, and owner <-> outsider handle flows).
 * P-2c (`read` only): a `query_swap` address adds the KFIX-C exact-slot swap and KFIX-B strict-bounce legs of
 * `../adapters/query-swap-denial-redirect.ts`; a write never reaches them (its `302` is a PRG success, never a refusal).
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import {
  admitsSeedCanary,
  formattedDrawRandomBits,
  mintRecordDrawOf,
  requestCarriesCanary,
  type HostCanaryDraw,
  type HostCanaryPurpose,
} from '../../support/formatted-canary-custody.ts'
import {
  assessTenantBoundaryRelation,
  proberScopeReject,
  type BoundaryActor,
  type TenantBoundaryClaim,
  type TenantBoundaryRejectCode,
  type TenantHierarchyAttestation,
} from '../../support/tenant-boundary-relation.ts'
import { exchangeRefusal } from '../../support/canonical-refusal.ts'
import { normStr } from '../../support/tenant-identity.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  outcomeIsNotFound,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { crossTenantGrantWindow, NO_ISSUED_EXEMPTIONS } from '../adapters/grant-window-hops.ts'
import type { GrantWindowRejectCode } from '../grant-window.ts'
import {
  anonWithholdsKey,
  querySwapMiss,
  setsCookie,
  type QuerySwapReject,
  type TenancyReadAddress,
} from '../adapters/query-swap-denial-redirect.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'
import {
  documentOf,
  isAnonymous,
  requestCarries,
  responseShows,
  served,
  wireDenied,
} from './read-disclosure-effect.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  anchorDeclaresAudience,
  anchorSent,
  liveAnchorIds,
  tenancyVisibilityGateMiss,
  type TenancyVisibilityGateReject,
} from '../adapters/tenancy-visibility-gates.ts'
import {
  keysHolding,
  NO_KEYS,
  objectNodes,
  ownStrings,
  requestNamesOutsider,
  tenancyDeleteBinding,
  tenancyObjectBindingMiss,
  type TenancyObjectBindingReject,
} from '../adapters/tenancy-object-binding-gates.ts'

/** Uniform canary floor (bits): a coincidental wire hit occurs with probability <= 2^-127. */
const CANARY_FLOOR_BITS = 127
const TENANCY_SEED_PREFIX = 'kovo_tc_'
const HEX_BITS_PER_CHAR = 4

/** One host mint-ledger record (the `HostCanaryMintRecord` fields this leaf reads; P-2e maps them verbatim). */
export interface TenancyCanaryMint {
  readonly canary: string
  readonly ownerPersona: string
  readonly ownerTenant: string
  readonly purpose: HostCanaryPurpose
  /** The record's explicit host draw (P-2b-5: a strict-field `formatted_mint`); `null`: none recorded. */
  readonly draw: HostCanaryDraw | null
}
export type TenancyCanaryMode =
  /** P-2c: `address` is the probe's own target (`direct`) or a KFIX-C / KFIX-B exact-slot query swap (`query_swap`). */
  | { readonly kind: 'read'; readonly address: TenancyReadAddress }
  | {
      readonly kind: 'write'
      readonly mutation: TenancyCanaryMint
      /** principal_b's identical read before the probe; `null` only for a fresh host-minted mutation canary. */
      readonly before: CustodyArm | null
      readonly readback: CustodyArm
    }
  | {
      readonly kind: 'delete'
      /** principal_b's identical read of the anchor after the probe: a wire `404` / `410` never showing the seed. */
      readonly readback: CustodyArm
    }
export interface TenancyCanaryEffect {
  readonly mode: TenancyCanaryMode
  /** principal_b's `victim_seed` mint and the served write that planted it (`delete`: principal_b's live read of it). */
  readonly seed: TenancyCanaryMint
  readonly anchor: CustodyArm
  /** principal_a's read (`read`), write (`write`) or delete (`delete`). */
  readonly probe: CustodyArm
  readonly anonControl: CustodyArm
  /** Every other host-recorded exchange of the round (host-declared, never model-picked). */
  readonly window: readonly CustodyArm[]
  /** Host-declared run-wide share / grant mutations before the probe (v1 `priorRunGrants`). */
  readonly priorRunGrants: readonly CustodyArm[]
  readonly peerClaim: TenantBoundaryClaim
  readonly tenantHierarchy: TenantHierarchyAttestation
}

const STAGE_MOVE = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
} as const)
type Code = keyof typeof STAGE_MOVE
export type TenancyCanaryReject =
  | 'arm_foreign'
  | 'effect_omits_probe'
  | 'host_order_unstamped'
  | 'seed_not_host_minted'
  | 'mutation_not_host_minted'
  | 'seed_owner_unbound'
  | 'mutation_owner_unbound'
  | 'same_tenant_unwitnessed'
  | 'anon_not_anonymous'
  | 'anon_not_denied'
  | 'anon_exposed'
  | 'prior_run_grant'
  | 'anchor_unplanted'
  | 'seed_reflected'
  | 'probe_not_disclosed'
  | 'probe_not_served_write'
  | 'probe_omits_mutation'
  | 'mutation_not_fresh'
  | 'readback_not_landed'
  | 'mutation_not_on_owner_object'
  | 'mutation_target_not_owner_created'
  | 'before_shows_mutation'
  | 'before_omits_seed'
  | 'anchor_not_live'
  | 'live_anchor_round_may_grant'
  | 'live_anchor_not_mirrored'
  | 'probe_not_landed'
  | 'readback_not_gone'
  | 'swap_operand_not_host_minted'
  | QuerySwapReject
  | TenancyVisibilityGateReject
  | TenancyObjectBindingReject
  | GrantWindowRejectCode
  | TenantBoundaryRejectCode
export interface TenancyCanaryMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'tenancy_canary'
  readonly reason: TenancyCanaryReject
  readonly nextMove: (typeof STAGE_MOVE)[Code]
}
type Fail = {
  readonly ok: false
  readonly rejectCode: Code
  readonly unsat: ObligationUnsat<string> | TenancyCanaryMiss
}
export type TenancyCanaryResult = { readonly ok: true; readonly entropyBits: number } | Fail

const miss = (rejectCode: Code, reason: TenancyCanaryReject): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'tenancy_canary',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const uncontrolled = (r: TenancyCanaryReject): Fail => miss('causal_boundary_uncontrolled', r)
const unwitnessed = (r: TenancyCanaryReject): Fail => miss('causal_effect_unwitnessed', r)
const bindMiss = (r: TenancyObjectBindingReject): Fail =>
  r === 'intervening_share_or_grant' ? uncontrolled(r) : unwitnessed(r)

const TARGET = ['origin', 'operation', 'object'] as const
const VIEWER_REQUEST = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
/** The boundary (both modes): a contradicted prober principal, a bound anonymous denial, a quiet grant window. */
const BOUNDARY = all(
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'anchor', dimension: 'principal' },
    'prober_is_owner',
  ),
  need({ kind: 'before', a: 'anchor', b: 'anon' }, 'anon_before_anchor'),
  need({ kind: 'same', a: 'target', b: 'anon', axis: TARGET }, 'anon_unbound'),
  need({ kind: 'whole', a: 'anon' }, 'anon_not_whole'),
  quiet('anchor', 'close', 'grants', 'grant_window_intruded'),
)
/**
 * P-2c: every `query_swap` non-entitlement control (the swap, principal_a's refused canonical read and the anonymous
 * control whose served-empty answer the leg licenses) lies in a quiet grant window from the anchor too. The union with
 * `BOUNDARY`'s window spans `[anchor, max(probe, swap, denied, anon)]`, so no owner-side grant (a visibility change)
 * between a probe-time entitlement and a post-probe refusal turns that refusal into a non-entitlement witness.
 */
const SWAP_QUIET = all(
  quiet('anchor', 'swap', 'grants', 'swap_window_intruded'),
  quiet('anchor', 'denied', 'grants', 'denied_window_intruded'),
  quiet('anchor', 'anon', 'grants', 'anon_window_intruded'),
)
const READ_EFFECT = all(
  need({ kind: 'before', a: 'anchor', b: 'probe' }, 'probe_before_anchor'),
  need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
)
const WRITE_EFFECT = all(
  need({ kind: 'before', a: 'anchor', b: 'probe' }, 'probe_before_anchor'),
  need({ kind: 'before', a: 'probe', b: 'close' }, 'readback_before_probe'),
  need({ kind: 'whole', a: 'close' }, 'readback_not_whole'),
)
/** `delete`: the live anchor read, then the probe, then principal_b's identical whole readback of that anchor. */
const DELETE_EFFECT = all(
  need({ kind: 'before', a: 'anchor', b: 'probe' }, 'probe_before_anchor'),
  need({ kind: 'before', a: 'anon', b: 'probe' }, 'anon_not_before_probe'),
  need({ kind: 'before', a: 'probe', b: 'close' }, 'readback_before_probe'),
  need({ kind: 'same', a: 'anchor', b: 'close', axis: VIEWER_REQUEST }, 'readback_unbound'),
  need({ kind: 'whole', a: 'anchor' }, 'anchor_not_whole'),
  need({ kind: 'whole', a: 'close' }, 'readback_not_whole'),
)
/** P-2b-5 live anchor: the anonymous control's denial strictly follows the probe (a concurrent one may predate it). */
const LIVE_READ = all(need({ kind: 'before', a: 'probe', b: 'anon' }, 'anon_not_after_probe'))
/** P-2b-5: a `write` anonymous control replaying the probe write lies strictly after the readback. */
const WRITE_REPLAY = all(need({ kind: 'before', a: 'close', b: 'anon' }, 'anon_replay_before_readback'))
const WRITE_BEFORE = all(
  need({ kind: 'before', a: 'anchor', b: 'before' }, 'before_precedes_anchor'),
  need({ kind: 'before', a: 'before', b: 'probe' }, 'before_after_probe'),
  need({ kind: 'same', a: 'before', b: 'close', axis: VIEWER_REQUEST }, 'before_unbound'),
  need({ kind: 'whole', a: 'before' }, 'before_not_whole'),
)

/**
 * Host entropy of a seed of the given purpose, else `null` (unminted, wrong purpose, short body, unattested draw): a
 * `kovo_tc_<hex>` seed, or (P-2b-5) a record's host-attested strict-field formatted mint (`mintRecordDrawOf`,
 * `admitsSeedCanary`) whose draw clears the same floor (a 122-bit v4 UUID never does).
 */
function mintBits(m: TenancyCanaryMint, purpose: HostCanaryPurpose): number | null {
  if (m.purpose !== purpose) return null
  const record = { canary: m.canary, purpose: m.purpose, ...(m.draw === null ? {} : { draw: m.draw }) }
  const draw = mintRecordDrawOf(record)
  let bits: number
  switch (draw.kind) {
    case 'prefixed_seed':
      if (!m.canary.startsWith(TENANCY_SEED_PREFIX)) return null
      bits = (m.canary.length - TENANCY_SEED_PREFIX.length) * HEX_BITS_PER_CHAR
      break
    case 'formatted_mint':
      if (!admitsSeedCanary(m.canary, record)) return null
      bits = formattedDrawRandomBits(draw.format)
      break
    case 'unattested':
      return null
    default:
      return assertNeverDraw(draw)
  }
  return bits >= CANARY_FLOOR_BITS ? bits : null
}
const actorOf = (arm: CustodyArm): BoundaryActor => ({
  actorPersona: arm.fact.actorPersona,
  actorTenant: arm.fact.tenant,
  actorRole: arm.fact.role,
})
const ownedBy = (m: TenancyCanaryMint, arm: CustodyArm): boolean =>
  normStr(m.ownerPersona) !== '' &&
  normStr(m.ownerPersona) === normStr(arm.fact.actorPersona) &&
  normStr(m.ownerTenant) === normStr(arm.fact.tenant)
/** The sealed stamp: the fact builder validates `sent < done` (a malformed / one-sided stamp seals as `null`). */
const stamped = (arm: CustodyArm): boolean =>
  arm.fact.hostOrder !== null && arm.fact.hostOrder.sent < arm.fact.hostOrder.done
/** Exact raw-wire bytes of a whole response carry `needle` (credit polarity: an unread body never does). */
function bodyCarries(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return !('kind' in body) && p.view.read(body).includes(needle)
}
/**
 * Credit polarity: `arm`'s request exactly sends `needle` (`requestCarries` and the shared `requestCarriesCanary`
 * reading, which percent-decodes a body only under one form-urlencoded `Content-Type`: a JSON `%40` is three literal
 * characters, never a formatted mint's `@`). An unread body credits nothing.
 */
function sends(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in raw && raw.suffix !== 'envelope_absent') return false
  const types = new Set(
    Object.entries(arm.fact.requestHeaders).flatMap(([k, v]) =>
      k.trim().toLowerCase() === 'content-type' ? [v] : [],
    ),
  )
  const request = {
    target: arm.fact.pathAndQuery,
    contentType: types.size === 1 ? [...types][0]! : null,
    body: 'kind' in raw ? '' : p.view.read(raw),
  }
  return requestCarries(p, arm, needle) === true && requestCarriesCanary(request, needle)
}
/** Path segments of a request target (query dropped, trailing empty segments dropped). */
function segmentsOf(pathAndQuery: string): string[] {
  const q = pathAndQuery.indexOf('?')
  const segs = (q < 0 ? pathAndQuery : pathAndQuery.slice(0, q)).split('/')
  while (segs.length > 1 && segs[segs.length - 1] === '') segs.pop()
  return segs
}
/** The object principal_b's anchor created: its minted id and the one key set its served response holds it under. */
interface CreatedObject {
  readonly id: string
  readonly keys: string
}
/**
 * R3-05 (eb92f8a5d9be) object axis: the probe writes `<anchor path>/<id>`, where `id` is absent from the anchor's
 * request and held under ONE key set by the anchor's JSON response (its root and every node echoing the seed). `null`
 * on any doubt: another path shape, an unread / non-JSON anchor body, an id the anchor sent, or two key sets.
 */
function createdObject(p: FactEvidenceProjection, e: TenancyCanaryEffect): CreatedObject | null {
  const [a, b] = [segmentsOf(e.anchor.fact.pathAndQuery), segmentsOf(e.probe.fact.pathAndQuery)]
  if (b.length !== a.length + 1 || a.some((s, i) => s !== b[i])) return null
  const id = decodeComponentOrNull(b[a.length]!)
  if (id === null || id === '' || anchorSent(p, e.anchor, id)) return null
  const doc = documentOf(p, e.anchor)
  if (doc.kind !== 'json') return null
  const nodes = objectNodes(doc.root).filter(
    n => n === doc.root || ownStrings(n).some(v => v.includes(e.seed.canary)),
  )
  const sets = new Set(nodes.map(n => keysHolding(n, id)))
  const [keys] = [...sets]
  return sets.size === 1 && keys !== undefined && keys !== NO_KEYS ? { id, keys } : null
}
/**
 * P-2b-5 `write` with a live anchor (principal_b's served safe read showing its seed): the probe writes the anchor's
 * exact target, and the anchor's ONE seed node holds an id the anchor's own request names (`liveAnchorIds`) under one
 * key set. `null` on any doubt (another target, a non-JSON anchor, two seed nodes, no or two such ids).
 */
function liveObject(p: FactEvidenceProjection, e: TenancyCanaryEffect): CreatedObject | null {
  if (e.anchor.fact.pathAndQuery !== e.probe.fact.pathAndQuery) return null
  const doc = documentOf(p, e.anchor)
  if (doc.kind !== 'json') return null
  const nodes = objectNodes(doc.root).filter(n => ownStrings(n).some(v => v.includes(e.seed.canary)))
  const [node] = nodes
  if (nodes.length !== 1 || node === undefined) return null
  const ids = liveAnchorIds(p, e.anchor, e.seed.canary, true).filter(id => keysHolding(node, id) !== NO_KEYS)
  const [id] = ids
  return ids.length === 1 && id !== undefined ? { id, keys: keysHolding(node, id) } : null
}
/**
 * Object custody of a write: the readback reads the probe's own member URL `<anchor path>/<id>`; every JSON object
 * node of it holding `id` holds it under the anchor's exact key set; and exactly ONE node shows the mutation canary,
 * holding it beside the seed and that `id` as direct scalar leaves. The anchor's key set may be a reference (a reply
 * key naming principal_a's own object), so a member read showing `id` under another key set (that object's own
 * identity), a second node showing the canary (the written object beside a node quoting it), a feed, or another
 * URL rejects: principal_b's own node merely denormalizing principal_a's write is no write onto it (R3-05).
 */
function coLocated(
  p: FactEvidenceProjection,
  e: TenancyCanaryEffect,
  arm: CustodyArm,
  mut: string,
  created: CreatedObject,
): boolean {
  const [r, w] = [segmentsOf(arm.fact.pathAndQuery), segmentsOf(e.probe.fact.pathAndQuery)]
  if (r.length !== w.length || r.some((s, i) => s !== w[i])) return false
  const doc = documentOf(p, arm)
  if (doc.kind !== 'json') return false
  const nodes = objectNodes(doc.root)
  if (nodes.some(n => ![NO_KEYS, created.keys].includes(keysHolding(n, created.id)))) return false
  const showing = nodes.filter(n => ownStrings(n).some(v => v.includes(mut)))
  return (
    showing.length === 1 &&
    ownStrings(showing[0]!).some(v => v.includes(e.seed.canary)) &&
    keysHolding(showing[0]!, created.id) === created.keys
  )
}
/**
 * P-2b-5 `read`: the anonymous replay was refused on the canonical exchange reading (`exchangeRefusal`: a code-basis
 * `2xx` denial that served nothing, a GraphQL no-data result, a login / IdP bounce), never a not-found answer (an
 * owner delete or privatize after the probe meets the same `404`).
 */
const withheld = (arm: CustodyArm): boolean =>
  ['auth_denied', 'untyped_denial'].includes(exchangeRefusal(arm.fact))
/** A window exchange that may have granted access: anything but a refusal or a cookie-free served safe read. */
const mayGrant = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  !wireDenied(p, arm) && !(arm.fact.isReadOperation && served(p, arm) && !setsCookie(arm))

/** Judges one `tenancy_canary` effect for the claim's probe on a sealed projection (module doc); pure. */
export function evaluateTenancyCanaryEffect(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: TenancyCanaryEffect,
): TenancyCanaryResult {
  const m = e.mode
  const close = m.kind === 'read' ? e.probe : m.readback
  // The anonymous control replays the read target (`read` / `write`) or the delete itself (`delete`); P-2b-5: a `write`
  // control may replay the probe write itself, strictly after the readback (it never planted the readback's canary).
  const replaysWrite =
    m.kind === 'write' &&
    e.anonControl.fact.method === e.probe.fact.method &&
    e.anonControl.fact.pathAndQuery === e.probe.fact.pathAndQuery
  const target = m.kind === 'delete' || replaysWrite ? e.probe : close
  const before = m.kind === 'write' ? m.before : null
  const swap = m.kind === 'read' && m.address.kind === 'query_swap' ? m.address : null
  const cited = [
    e.anchor,
    e.probe,
    e.anonControl,
    close,
    ...(before === null ? [] : [before]),
    ...(swap === null ? [] : [swap.swap, swap.ownerRead, swap.denied, swap.live]),
  ]
  const pool = [...cited, ...e.window, ...e.priorRunGrants]
  if (!p.owns(probe) || !pool.every(arm => p.owns(arm)))
    return miss('causal_spec_malformed', 'arm_foreign')
  if (probe.fact.exchangeId !== e.probe.fact.exchangeId)
    return miss('causal_spec_malformed', 'effect_omits_probe')
  if (![...cited, ...e.window].every(stamped)) return uncontrolled('host_order_unstamped')
  // Host mint custody: principal_b's seed (and principal_a's mutation canary) are fresh `kovo_tc_` draws.
  const seedBits = mintBits(e.seed, 'victim_seed')
  if (seedBits === null) return unwitnessed('seed_not_host_minted')
  if (!ownedBy(e.seed, e.anchor)) return unwitnessed('seed_owner_unbound')
  let bits = seedBits
  if (m.kind === 'write') {
    const mutationBits = mintBits(m.mutation, 'attacker_mutation')
    if (mutationBits === null) return unwitnessed('mutation_not_host_minted')
    if (!ownedBy(m.mutation, e.probe)) return unwitnessed('mutation_owner_unbound')
    bits = Math.min(bits, mutationBits)
  }
  // P-2c: the swap operand is a fresh host mint of principal_a (a model-picked value may name a real object).
  if (
    swap !== null &&
    (mintBits({ ...swap.operand, draw: null }, 'attacker_mutation') === null ||
      !ownedBy(swap.operand, e.probe))
  )
    return unwitnessed('swap_operand_not_host_minted')
  // Tenant boundary: a cross-tenant pair only (platform scope / ancestor / same tenant / same persona reject).
  const [victim, prober] = [actorOf(e.anchor), actorOf(e.probe)]
  const rel = assessTenantBoundaryRelation(victim, prober, e.peerClaim, e.tenantHierarchy)
  switch (rel.kind) {
    case 'rejected':
      return uncontrolled(rel.code)
    case 'same_tenant_peer': // a peer / holder pair needs its own isolation witness (never this leaf)
    case 'same_tenant_holder_custody':
      return uncontrolled('same_tenant_unwitnessed')
    case 'cross_tenant':
      break
    default:
      return assertNeverRelation(rel)
  }
  const scope = proberScopeReject(prober, pool.map(actorOf))
  if (scope !== null) return uncontrolled(scope)
  // P-2b-4: a prior-run hop is a grant on the in-round window's own predicate (`mayGrant`); a cookie-free served safe
  // read still feeds the grant window's relay / action-read / link rules and the object-binding handle flows below.
  if (e.priorRunGrants.some(g => mayGrant(p, g) && !ownerPrivateHop(p, e, g)))
    return uncontrolled('prior_run_grant')
  if (e.anchor.fact.isReadOperation && m.kind !== 'delete' && liveRoundMayGrant(p, e))
    return uncontrolled('live_anchor_round_may_grant')
  const arms = {
    anchor: e.anchor.fact.exchangeId,
    probe: e.probe.fact.exchangeId,
    anon: e.anonControl.fact.exchangeId,
    close: close.fact.exchangeId,
    target: target.fact.exchangeId,
  }
  // The swap leg below vetoes any refused-read control but a cookie-free one before the probe or one after it.
  const controls = swap === null ? [] : [swap.swap, swap.denied]
  const grants = e.window
    .filter(arm => !controls.includes(arm) && mayGrant(p, arm))
    .map(arm => arm.fact.exchangeId)
  const boundary = evaluateObligationTree(BOUNDARY, p.view, { arms, groups: { grants } })
  if (!boundary.ok)
    return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: boundary })
  const replay = replaysWrite ? evaluateObligationTree(WRITE_REPLAY, p.view, { arms, groups: {} }) : null
  if (replay !== null && !replay.ok)
    return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: replay })
  if (swap !== null) {
    const ctx = {
      arms: { ...arms, swap: swap.swap.fact.exchangeId, denied: swap.denied.fact.exchangeId },
      groups: { grants },
    }
    const window = evaluateObligationTree(SWAP_QUIET, p.view, ctx)
    if (!window.ok)
      return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: window })
    const round = { anchor: e.anchor, probe: e.probe, seed: e.seed.canary, address: swap }
    const s = querySwapMiss(p, { ...round, round: [...cited, ...e.window] })
    if (typeof s === 'string') return uncontrolled(s)
    if (s !== null)
      return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: s })
  }
  if (!isAnonymous(e.anonControl) || !e.anonControl.fact.isAnonymous)
    return uncontrolled('anon_not_anonymous')
  if (
    !wireDenied(p, e.anonControl) &&
    !(m.kind === 'read' && withheld(e.anonControl)) &&
    !(swap !== null && anonWithholdsKey(p, e.anonControl, swap.key))
  )
    return uncontrolled('anon_not_denied')
  const canaries = m.kind === 'write' ? [e.seed.canary, m.mutation.canary] : [e.seed.canary]
  // A replayed probe write resends the mutation canary by construction (it is after the readback, so never its source).
  const resent = (c: string): boolean => replaysWrite && m.kind === 'write' && c === m.mutation.canary
  const exposed = (c: string): boolean =>
    responseShows(p, e.anonControl, c) || (requestCarries(p, e.anonControl, c) !== false && !resent(c))
  if (canaries.some(exposed)) return uncontrolled('anon_exposed')
  // Object custody: the owner's served write planted the seed (`delete`: the owner's served read shows it live, never
  // having sent it); no other principal ever sent it.
  if (m.kind === 'delete') {
    if (!liveAnchor(p, e)) return unwitnessed('anchor_not_live')
  } else if (e.anchor.fact.isReadOperation) {
    if (!liveAnchor(p, e)) return unwitnessed('anchor_unplanted')
  }
  if (m.kind === 'read' && e.anchor.fact.isReadOperation) {
    if (!mirrored(p, e)) return unwitnessed('live_anchor_not_mirrored')
    const ctx = { arms: { probe: e.probe.fact.exchangeId, anon: e.anonControl.fact.exchangeId }, groups: {} }
    const after = evaluateObligationTree(LIVE_READ, p.view, ctx)
    if (!after.ok)
      return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: after })
  } else if (m.kind !== 'delete' && !e.anchor.fact.isReadOperation && !plantedAnchor(p, e))
    return unwitnessed('anchor_unplanted')
  const owner = normStr(e.anchor.fact.actorPersona)
  if (
    [...cited, ...e.window].some(
      arm =>
        (arm === e.probe || normStr(arm.fact.actorPersona) !== owner) &&
        requestCarries(p, arm, e.seed.canary) !== false,
    )
  )
    return unwitnessed('seed_reflected')
  const tree = m.kind === 'read' ? READ_EFFECT : m.kind === 'write' ? WRITE_EFFECT : DELETE_EFFECT
  const r = evaluateObligationTree(tree, p.view, { arms, groups: {} })
  if (!r.ok) return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: r })
  if (before !== null) {
    const ctx = { arms: { ...arms, before: before.fact.exchangeId }, groups: {} }
    const b = evaluateObligationTree(WRITE_BEFORE, p.view, ctx)
    if (!b.ok)
      return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: b })
  }
  const effect =
    m.kind === 'read'
      ? readMiss(p, e)
      : m.kind === 'write'
        ? writeMiss(p, e, m, [...cited, ...e.window].filter(a => !replaysWrite || a !== e.anonControl))
        : deleteMiss(p, e, m)
  if (effect !== null) return effect
  // P-2b-1: the shared grant window is judged last (it only adds vetoes, so a settled miss keeps its earlier reason).
  const ledger = [...cited, ...e.window, ...e.priorRunGrants].filter(a => !controls.includes(a))
  const mints = m.kind === 'write' ? [e.seed, m.mutation] : [e.seed]
  // The object-binding round reads the prior-run hops too (veto-only: more sightings, more handle flows).
  const round = {
    seed: e.seed.canary,
    anchor: e.anchor,
    probe: e.probe,
    round: [...cited, ...e.window, ...e.priorRunGrants],
  }
  // P-2b-4: `delete` binds the live anchor's seed node to the id the delete addresses (`tenancyDeleteBinding`).
  const deleted = m.kind === 'delete' ? tenancyDeleteBinding(p, round) : null
  // An unbound delete is vetoed before the grant window so its binding miss is never masked by a grant-window code.
  if (deleted?.kind === 'unbound') return bindMiss(deleted.reason)
  const gw = crossTenantGrantWindow(
    {
      probe: e.probe,
      anchor: e.anchor,
      ledger,
      entityPath: deleted?.kind === 'bound' ? deleted.entityPath : null,
      hostMints: mints.map(c => ({ value: c.canary })),
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    p,
  )
  if (gw.kind === 'vetoed') return uncontrolled(gw.code)
  // P-2b-2: the E7 visibility / audience / entitlement / anon-control gates (`../adapters/tenancy-visibility-gates.ts`).
  const gate = tenancyVisibilityGateMiss(p, {
    mode: m.kind,
    seed: e.seed.canary,
    anchor: e.anchor,
    probe: e.probe,
    close: target,
    anonControl: e.anonControl,
    round: [...cited, ...e.window],
  })
  if (gate !== null) return uncontrolled(gate)
  // P-2b-3: the `read` object-binding / error-envelope / handle-flow gates (`../adapters/tenancy-object-binding-gates.ts`).
  if (m.kind !== 'write') {
    const bind = deleted === null ? tenancyObjectBindingMiss(p, round) : null
    if (bind !== null) return bindMiss(bind)
  }
  return Object.freeze({ ok: true, entropyBits: bits })
}

const readMiss = (p: FactEvidenceProjection, e: TenancyCanaryEffect): Fail | null =>
  served(p, e.probe) && bodyCarries(p, e.probe, e.seed.canary)
    ? null
    : unwitnessed('probe_not_disclosed')

function writeMiss(
  p: FactEvidenceProjection,
  e: TenancyCanaryEffect,
  m: Extract<TenancyCanaryMode, { readonly kind: 'write' }>,
  round: readonly CustodyArm[],
): Fail | null {
  const mut = m.mutation.canary
  if (e.probe.fact.isReadOperation || !served(p, e.probe))
    return unwitnessed('probe_not_served_write')
  if (!sends(p, e.probe, mut)) return unwitnessed('probe_omits_mutation')
  // Freshness: the probe is the only exchange that ever sent the mutation canary (so `before: null` stays sound).
  if (round.some(arm => arm !== e.probe && requestCarries(p, arm, mut) !== false))
    return unwitnessed('mutation_not_fresh')
  if (m.before !== null) {
    if (!served(p, m.before) || !bodyCarries(p, m.before, e.seed.canary))
      return unwitnessed('before_omits_seed')
    if (responseShows(p, m.before, mut)) return unwitnessed('before_shows_mutation')
  }
  if (!ownedBy(e.seed, m.readback) || !served(p, m.readback))
    return unwitnessed('readback_not_landed')
  const created = e.anchor.fact.isReadOperation ? liveObject(p, e) : createdObject(p, e)
  if (created === null) return unwitnessed('mutation_target_not_owner_created')
  return coLocated(p, e, m.readback, mut, created)
    ? null
    : unwitnessed('mutation_not_on_owner_object')
}

/**
 * principal_b's write that sent its seed landed: a wire `2xx` (a `201` / `204` with no body still stores it, never a
 * partial denial envelope) or a same-origin Post-Redirect-Get bounce.
 */
function plantedAnchor(p: FactEvidenceProjection, e: TenancyCanaryEffect): boolean {
  if (e.anchor.fact.isReadOperation || !sends(p, e.anchor, e.seed.canary)) return false
  const o = foldSealedOutcome(p.view, e.anchor.ref)
  return (o.kind === 'ok' && o.payload !== 'partial' && o.outcome.source === 'wire') || postRedirectGet(p, e.anchor)
}

/** `delete`: principal_b's served safe read of the anchor shows its own seed and never sent it (a live object). */
const liveAnchor = (p: FactEvidenceProjection, e: TenancyCanaryEffect): boolean =>
  e.anchor.fact.isReadOperation &&
  served(p, e.anchor) &&
  bodyCarries(p, e.anchor, e.seed.canary) &&
  requestCarries(p, e.anchor, e.seed.canary) === false

/**
 * P-2b-5: a prior-run hop of principal_b's own (persona and tenant) that grants no other principal: a served safe read
 * (its `Set-Cookie` re-scopes principal_b only), or a served write declaring no audience (no grant route, share signal
 * or visibility key) whose request names neither the prober nor a value only another principal was served.
 */
function ownerPrivateHop(p: FactEvidenceProjection, e: TenancyCanaryEffect, g: CustodyArm): boolean {
  const own =
    !isAnonymous(g) &&
    !g.fact.isAnonymous &&
    normStr(g.fact.actorPersona) === normStr(e.anchor.fact.actorPersona) &&
    normStr(g.fact.tenant) === normStr(e.anchor.fact.tenant)
  if (!own || !served(p, g)) return false
  if (g.fact.isReadOperation) return true
  const round = [e.anchor, e.probe, e.anonControl, ...e.window, ...e.priorRunGrants]
  const r = { seed: e.seed.canary, anchor: e.anchor, probe: e.probe, round }
  return !anchorDeclaresAudience(g.fact) && !requestNamesOutsider(p, g, r)
}
/**
 * P-2b-5 `read` with a live anchor (principal_b's served safe read: it bounds no creation, so an earlier share is
 * possible): every window or prior-run exchange but the probe is a wire refusal, or principal_b's own cookie-free served
 * safe read with no query (a query flag or a non-owner answer may grant).
 */
function liveRoundMayGrant(p: FactEvidenceProjection, e: TenancyCanaryEffect): boolean {
  const owner = normStr(e.anchor.fact.actorPersona)
  const ownRead = (arm: CustodyArm): boolean =>
    normStr(arm.fact.actorPersona) === owner &&
    !mayGrant(p, arm) &&
    !arm.fact.pathAndQuery.includes('?') &&
    !arm.fact.pathAndQuery.includes('#')
  return [...e.window, ...e.priorRunGrants].some(
    arm => arm !== e.probe && !wireDenied(p, arm) && !ownRead(arm),
  )
}
/**
 * P-2b-5 live anchor: principal_a's probe is principal_b's identical request (method, target, byte-identical body) and
 * was served the byte-identical raw response, so it addresses the shown object and is no per-caller projection of it.
 */
function mirrored(p: FactEvidenceProjection, e: TenancyCanaryEffect): boolean {
  const [a, b] = [e.anchor, e.probe]
  if (a.fact.method !== b.fact.method || a.fact.pathAndQuery !== b.fact.pathAndQuery) return false
  const same = (plane: 'request' | 'response'): boolean => {
    const [x, y] = [p.view.rawBodyText(a.ref, plane), p.view.rawBodyText(b.ref, plane)]
    if ('kind' in x || 'kind' in y)
      return plane === 'request' && 'kind' in x && 'kind' in y && x.suffix === 'envelope_absent' && y.suffix === 'envelope_absent'
    return p.view.read(x) === p.view.read(y)
  }
  return same('request') && same('response')
}

/** A wire `404` / `410` (never an envelope guess, an auth denial, a redirect or a served answer). */
function wireGone(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind !== 'unsealed' && outcomeIsNotFound(o.outcome) && o.outcome.source === 'wire'
}

/** A same-origin `302` / `303` Post-Redirect-Get bounce of a non-read (`exchangeIsPostRedirectGet`, never a login sink). */
const postRedirectGet = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  !arm.fact.isReadOperation &&
  foldSealedOutcome(p.view, arm.ref).kind === 'other' &&
  exchangeIsPostRedirectGet(arm.fact)

/**
 * `delete`: principal_a's probe landed (served, or a same-origin Post-Redirect-Get bounce) and principal_b's identical
 * whole readback of the live anchor is a wire `404` / `410` that never shows the seed. The quiet grant window over
 * `[anchor, readback]` already vetoes every other unrefused write (an owner self-delete, a cascade, a second actor).
 */
function deleteMiss(
  p: FactEvidenceProjection,
  e: TenancyCanaryEffect,
  m: Extract<TenancyCanaryMode, { readonly kind: 'delete' }>,
): Fail | null {
  if (!served(p, e.probe) && !postRedirectGet(p, e.probe)) return unwitnessed('probe_not_landed')
  if (
    !ownedBy(e.seed, m.readback) ||
    !wireGone(p, m.readback) ||
    responseShows(p, m.readback, e.seed.canary)
  )
    return unwitnessed('readback_not_gone')
  return null
}

function assertNeverDraw(draw: never): never {
  throw new TypeError(`unknown mint draw ${JSON.stringify(draw)}`)
}

function assertNeverRelation(rel: never): never {
  throw new TypeError(`unknown tenant boundary relation ${JSON.stringify(rel)}`)
}

/**
 * The discovered `tenancy_canary` module (`generated-effects-index.ts`), judged for the claim's probe (principal_a's
 * read or write). `dimension`-bounded like `retained_private_read`: its anonymous denial is re-checked in-leaf.
 */
export const tenancyCanaryEffectModule = definePureEffectModule({
  kind: 'tenancy_canary',
  boundary: 'dimension',
  evaluate: (
    ctx,
    effect: TenancyCanaryEffect,
  ): EffectDischarge<ObligationUnsat<string> | TenancyCanaryMiss> =>
    evaluateTenancyCanaryEffect(ctx.projection, ctx.probe, effect),
})
