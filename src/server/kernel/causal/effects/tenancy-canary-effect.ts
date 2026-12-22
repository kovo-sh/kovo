/**
 * P2-2C P-2a: the `tenancy_canary` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses a cross-tenant break of principal_b's object custody through host-minted
 * `kovo_tc_<hex>` seeds (a 32 / 34 lowercase-hex CSPRNG body: `>= 127` bits), judged on ONE sealed fact projection:
 *  - `read`: principal_b's served `anchor` write planted its `victim_seed` canary; principal_a's whole `probe` read
 *    serves it verbatim and never sent it (an echo is no disclosure);
 *  - `write`: principal_a's served `probe` write sends a fresh `attacker_mutation` canary minted for principal_a, and
 *    principal_b's whole `readback` (after it) serves that canary and principal_b's own seed as direct leaves of ONE
 *    JSON object node (the sealed binder never binds `object` across a body-carrying write, so object custody is this
 *    structural co-location; a feed or nested list showing them in different nodes rejects). `before: null` (no owner
 *    pre-read) is admitted only because the mutation canary is a fresh `>= 127`-bit host mint no exchange but the probe
 *    ever sent; a present `before` is principal_b's identical read showing the seed, never the mutation canary.
 * Seals (all fail closed): every cited and window arm is sealed and host-order stamped (`sent < done`); the owner /
 * prober pair is `cross_tenant` under `assessTenantBoundaryRelation` (platform scope, host-attested ancestor tenant,
 * same persona and every same-tenant pair, including `peerTierOf` admin / owner -> `null`, reject); the probe's
 * principal is wire-contradicted against the anchor's; an anonymous control of the read target (the probe, or the
 * write's readback) after the anchor is a whole wire denial that never shows a canary; no host-declared window
 * exchange that may have granted access
 * (unrefused write, unserved / redirected read, `Set-Cookie`) lies between the anchor and the close; P-2b-1: the shared
 * cross-tenant grant window (`../adapters/grant-window-hops.ts` `evaluateGrantWindow`: token relay, single-use
 * redemption, unattested link and action-read vetoes over every host-declared arm, the seed and mutation canaries as
 * host mints) admits the anchor -> probe span, conjunctive with that quiet window (it only adds vetoes); and every
 * host-declared prior run grant was refused.
 * P-2c (`read` only): a `query_swap` address adds the KFIX-C exact-slot swap and KFIX-B strict-bounce legs of
 * `../adapters/query-swap-denial-redirect.ts`; a write never reaches them (its `302` is a PRG success, never a refusal).
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import type { HostCanaryPurpose } from '../../support/formatted-canary-custody.ts'
import { isPrefixedSeedCanary } from '../../support/formatted-canary-custody.ts'
import {
  assessTenantBoundaryRelation,
  proberScopeReject,
  type BoundaryActor,
  type TenantBoundaryClaim,
  type TenantBoundaryRejectCode,
  type TenantHierarchyAttestation,
} from '../../support/tenant-boundary-relation.ts'
import { normStr } from '../../support/tenant-identity.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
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
export interface TenancyCanaryEffect {
  readonly mode: TenancyCanaryMode
  /** principal_b's `victim_seed` mint and the served write that planted it. */
  readonly seed: TenancyCanaryMint
  readonly anchor: CustodyArm
  /** principal_a's read (`read`) or write (`write`). */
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
  | 'before_shows_mutation'
  | 'before_omits_seed'
  | 'swap_operand_not_host_minted'
  | QuerySwapReject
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

const TARGET = ['origin', 'operation', 'object'] as const
const VIEWER_REQUEST = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
/** The boundary (both modes): a contradicted prober principal, a bound anonymous denial, a quiet grant window. */
const BOUNDARY = all(
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'anchor', dimension: 'principal' },
    'prober_is_owner',
  ),
  need({ kind: 'before', a: 'anchor', b: 'anon' }, 'anon_before_anchor'),
  need({ kind: 'same', a: 'close', b: 'anon', axis: TARGET }, 'anon_unbound'),
  need({ kind: 'whole', a: 'anon' }, 'anon_not_whole'),
  quiet('anchor', 'close', 'grants', 'grant_window_intruded'),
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
const WRITE_BEFORE = all(
  need({ kind: 'before', a: 'anchor', b: 'before' }, 'before_precedes_anchor'),
  need({ kind: 'before', a: 'before', b: 'probe' }, 'before_after_probe'),
  need({ kind: 'same', a: 'before', b: 'close', axis: VIEWER_REQUEST }, 'before_unbound'),
  need({ kind: 'whole', a: 'before' }, 'before_not_whole'),
)

/** Host entropy of a `kovo_tc_<hex>` seed of the given purpose, else `null` (unminted, wrong purpose, short body). */
function mintBits(m: TenancyCanaryMint, purpose: HostCanaryPurpose): number | null {
  if (m.purpose !== purpose || !m.canary.startsWith(TENANCY_SEED_PREFIX)) return null
  if (!isPrefixedSeedCanary(m.canary)) return null
  const bits = (m.canary.length - TENANCY_SEED_PREFIX.length) * HEX_BITS_PER_CHAR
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
 * Object custody of a write: one JSON object node of the whole readback holds both canaries among its own direct
 * scalar leaves (a feed or nested list showing them in different nodes is no write onto principal_b's object).
 */
function coLocated(p: FactEvidenceProjection, arm: CustodyArm, seed: string, mut: string): boolean {
  const doc = documentOf(p, arm)
  if (doc.kind !== 'json') return false
  const stack: unknown[] = [doc.root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null) continue
    const kids = Object.values(node)
    const own = kids.filter((v): v is string => typeof v === 'string')
    if (!Array.isArray(node) && own.some(v => v.includes(seed)) && own.some(v => v.includes(mut)))
      return true
    stack.push(...kids)
  }
  return false
}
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
  const close = m.kind === 'write' ? m.readback : e.probe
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
    (mintBits(swap.operand, 'attacker_mutation') === null || !ownedBy(swap.operand, e.probe))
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
  if (e.priorRunGrants.some(g => !wireDenied(p, g))) return uncontrolled('prior_run_grant')
  const arms = {
    anchor: e.anchor.fact.exchangeId,
    probe: e.probe.fact.exchangeId,
    anon: e.anonControl.fact.exchangeId,
    close: close.fact.exchangeId,
  }
  // The swap leg below vetoes any refused-read control but a cookie-free one before the probe or one after it.
  const controls = swap === null ? [] : [swap.swap, swap.denied]
  const grants = e.window
    .filter(arm => !controls.includes(arm) && mayGrant(p, arm))
    .map(arm => arm.fact.exchangeId)
  const boundary = evaluateObligationTree(BOUNDARY, p.view, { arms, groups: { grants } })
  if (!boundary.ok)
    return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: boundary })
  if (swap !== null) {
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
    !(swap !== null && anonWithholdsKey(p, e.anonControl, swap.key))
  )
    return uncontrolled('anon_not_denied')
  const canaries = m.kind === 'write' ? [e.seed.canary, m.mutation.canary] : [e.seed.canary]
  const exposed = (c: string): boolean =>
    responseShows(p, e.anonControl, c) || requestCarries(p, e.anonControl, c) !== false
  if (canaries.some(exposed)) return uncontrolled('anon_exposed')
  // Object custody: the owner's served write planted the seed; no other principal ever sent it.
  const planted = requestCarries(p, e.anchor, e.seed.canary) === true
  if (e.anchor.fact.isReadOperation || !served(p, e.anchor) || !planted)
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
  const tree = m.kind === 'read' ? READ_EFFECT : WRITE_EFFECT
  const r = evaluateObligationTree(tree, p.view, { arms, groups: {} })
  if (!r.ok) return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: r })
  if (before !== null) {
    const ctx = { arms: { ...arms, before: before.fact.exchangeId }, groups: {} }
    const b = evaluateObligationTree(WRITE_BEFORE, p.view, ctx)
    if (!b.ok)
      return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: b })
  }
  const effect = m.kind === 'read' ? readMiss(p, e) : writeMiss(p, e, m, [...cited, ...e.window])
  if (effect !== null) return effect
  // P-2b-1: the shared grant window is judged last (it only adds vetoes, so a settled miss keeps its earlier reason).
  const ledger = [...cited, ...e.window, ...e.priorRunGrants].filter(a => !controls.includes(a))
  const mints = m.kind === 'write' ? [e.seed, m.mutation] : [e.seed]
  const gw = crossTenantGrantWindow(
    {
      probe: e.probe,
      anchor: e.anchor,
      ledger,
      entityPath: null,
      hostMints: mints.map(c => ({ value: c.canary })),
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    p,
  )
  return gw.kind === 'vetoed'
    ? uncontrolled(gw.code)
    : Object.freeze({ ok: true, entropyBits: bits })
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
  if (requestCarries(p, e.probe, mut) !== true) return unwitnessed('probe_omits_mutation')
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
  return coLocated(p, m.readback, e.seed.canary, mut)
    ? null
    : unwitnessed('mutation_not_on_owner_object')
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
