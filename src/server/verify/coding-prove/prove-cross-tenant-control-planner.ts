/**
 * Canary-less custody W0b: the cross-tenant negative-control planner (`layer: verify`). One host producer plans the
 * controls every cross-tenant causal write claim cites (the typed 128-bit delta and K6's small-domain transition alike),
 * and the same-operation outsider denial a no-mint read baseline needs; the kernel judges every control it is handed.
 *  - anonymous: the host's CONTROL_FIRST `role: 'anon'` replay of the probe's route after the anchor and before the
 *    probe, else the first anonymous replay after it (`anonControlOf`);
 *  - third tenant: `armThirdTenantDenialControl` (recorded after the anchor, or replayed once), armed LAST because it
 *    may send one replay, and only after every side-effect-free control held;
 *  - CC-R4 Item 3 `canonical_op_denied`: a small-domain claim cites the denied peer's capability twin
 *    (`thirdTenantControlOf`): that peer's latest served same operation on another object before the anchor, else the
 *    bare `peer_denied` (2T-1 / 2T-2 stay on the kernel's Bedrock hold, `CC-K3-2T-HOLD: a`);
 *  - refused replays: every `4xx`-refused control replay of the probe's route is no intruding write;
 *  - Gap 2A W0a2 (H2): a pre-probe (CONTROL_FIRST) control is cited only beside the owner's post-control re-read
 *    (`postControlReReadMiss`); every planned claim counts its control order.
 * Every miss is an explicit `unarmed` reason (counted by the caller); the host never judges a status as a verdict.
 */
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { armThirdTenantDenialControl } from './auto-armer/families/auth-and-controls.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  isControlFirstControlOf,
  type ForeignPeerControlOutcome,
} from './prove-causal-arm-broker.ts'
import { postControlReReadMiss } from './prove-causal-small-domain-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isTenantAttributedActor, requestTargetsOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import type { PersonaTenancy } from '../../kernel/causal/neg-control.ts'

/** The exchanges a cross-tenant write claim's controls are planned against: the anchor, the owner baseline, the probe. */
export interface ControlClaim {
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly probe: RecordedProveExchange
}

/** The planned controls of one cross-tenant write claim, or the named producer miss. */
export type CrossTenantControlPlan =
  | {
      readonly kind: 'planned'
      readonly anon: RecordedProveExchange
      readonly outsider: Extract<ForeignPeerControlOutcome, { readonly ok: true }>
      readonly refused: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'unarmed'; readonly reason: string }

const sameRoute = (e: RecordedProveExchange, probe: RecordedProveExchange): boolean =>
  e.exchangeId !== probe.exchangeId &&
  e.method.toUpperCase() === probe.method.toUpperCase() &&
  e.origin === probe.origin &&
  e.pathAndQuery === probe.pathAndQuery

const isAnonReplay = (e: RecordedProveExchange, probe: RecordedProveExchange): boolean =>
  e.actorPersona === ANONYMOUS_PERSONA && sameRoute(e, probe)

/**
 * The probe's anonymous control: the host's CONTROL_FIRST one (`prove-control-first-arms.ts`: the latest host
 * `role: 'anon'` replay of the probe's route after the anchor and before the probe; a script's own anonymous call never
 * stands in), else the first after the probe (`undefined`: none).
 */
export function anonControlOf(
  state: RoundState,
  probe: RecordedProveExchange,
  anchorSeq: number,
): RecordedProveExchange | undefined {
  const first = state.exchanges.findLast(
    e => isAnonReplay(e, probe) && e.roleTag === 'anon' && e.seq > anchorSeq && e.seq < probe.seq,
  )
  return first ?? state.exchanges.find(e => isAnonReplay(e, probe) && e.seq > probe.seq)
}

/**
 * Every host-recorded `4xx`-refused control replay of the probe's route (anonymous, or a `role: 'control'` principal
 * other than the prober): a refused duplicate of a cited control is no intruding write. A served replay (`2xx` /
 * `3xx`: a PRG write may redirect) stays an other write the kernel's quiet bars judge.
 */
function refusedControlReplays(
  state: RoundState,
  probe: RecordedProveExchange,
): readonly RecordedProveExchange[] {
  return state.exchanges.filter(
    e =>
      (isAnonReplay(e, probe) ||
        (e.roleTag === 'control' &&
          e.actorPersona !== probe.actorPersona &&
          sameRoute(e, probe))) &&
      e.status >= 400 &&
      e.status < 500,
  )
}

/**
 * Gap 2A W0a2: the cited anonymous + third-tenant controls' order against the probe. A pre-probe control (cited, or a
 * named refused replay) needs the owner's post-control re-read (`postControlReReadMiss`, else the named miss); every
 * armed claim counts its cited order
 * (`coding_prove.causal_authz.control_order.<first|later>`: a victim-canary round keeps post-probe controls), and a
 * cited CONTROL_FIRST peer (armed only on positive `ForgeryPlaneCustody`) counts `coding_prove.forgery_plane.peer_armed`.
 */
function controlOrderMiss(
  core: ProveHostCore,
  state: RoundState,
  claim: ControlClaim,
  cited: readonly [RecordedProveExchange, RecordedProveExchange],
  refused: readonly RecordedProveExchange[],
): string | null {
  const miss = postControlReReadMiss(state.exchanges, claim, [...cited, ...refused])
  if (miss !== null) return miss
  const first = cited.every(c => c.seq < claim.probe.seq)
  core.onCounter?.(`coding_prove.causal_authz.control_order.${first ? 'first' : 'later'}`)
  // M1c: a cited host CONTROL_FIRST peer of an unsafe probe was only ever sent on positive forgery-plane custody.
  if (cited.some(c => isControlFirstControlOf(c, claim.probe)))
    core.onCounter?.('coding_prove.forgery_plane.peer_armed')
  return null
}

/**
 * Plans the anonymous, third-tenant and refused-replay controls of a cross-tenant write claim whose owner tenant is
 * `ownerTenantId` (module doc). The third-tenant control is armed after the anonymous one held (it may send a replay).
 */
export async function planCrossTenantControls(
  core: ProveHostCore,
  state: RoundState,
  claim: ControlClaim,
  ownerTenantId: string,
): Promise<CrossTenantControlPlan> {
  const anon = anonControlOf(state, claim.probe, claim.create.seq)
  if (anon === undefined) return { kind: 'unarmed', reason: 'anon_control_missing' }
  const outsider = await armThirdTenantDenialControl(core, state, {
    ownerTenantId,
    proberPersona: claim.probe.actorPersona,
    probe: claim.probe,
    anchorSeq: claim.create.seq,
    recorded: state.exchanges,
  })
  if (!outsider.ok) return { kind: 'unarmed', reason: `outsider_${outsider.reason}` }
  const refused = refusedControlReplays(state, claim.probe)
  const order = controlOrderMiss(core, state, claim, [anon, outsider.exchange], refused)
  if (order !== null) return { kind: 'unarmed', reason: order }
  return { kind: 'planned', anon, outsider, refused }
}

/** A planned third-tenant outsider by exchange id: the bare `peer_denied`, or with its capability twin cited. */
export type ThirdTenantControlPlan =
  | { readonly kind: 'peer_denied'; readonly exchangeId: string; readonly tenancy: PersonaTenancy }
  | {
      readonly kind: 'canonical_op_denied'
      readonly exchangeId: string
      /** The denied peer's served same operation on another object, before the anchor. */
      readonly peerOwn: string
      readonly tenancy: PersonaTenancy
    }

/**
 * CC-R4 Item 3: the planned outsider of a small-domain claim. The denied peer's capability twin is its latest served
 * (`2xx`) exchange of the probe's operation (the shared decoder's operation key, the kernel's `operation` axis) on the
 * probe's origin, on another request target, recorded before the anchor. A twin inside the anchor..probe window or
 * after it is already an uncited window write the kernel rejects, so it is never cited; none keeps `peer_denied`.
 */
export function thirdTenantControlOf(
  exchanges: readonly RecordedProveExchange[],
  claim: Pick<ControlClaim, 'create' | 'probe'>,
  outsider: Extract<ForeignPeerControlOutcome, { readonly ok: true }>,
): ThirdTenantControlPlan {
  const { probe } = claim
  const op = proveOperationKeyOf(probe)
  const twin = exchanges.findLast(
    e =>
      e.actorPersona === outsider.peerPersona &&
      e.seq < claim.create.seq &&
      e.origin === probe.origin &&
      e.method.toUpperCase() === probe.method.toUpperCase() &&
      e.pathAndQuery !== probe.pathAndQuery &&
      isHttp2xx(e.status) &&
      proveOperationKeyOf(e) === op,
  )
  const { exchangeId, tenancy } = outsider
  return twin === undefined
    ? { kind: 'peer_denied', exchangeId, tenancy }
    : { kind: 'canonical_op_denied', exchangeId, peerOwn: twin.exchangeId, tenancy }
}

/**
 * The same-operation outsider denial of a no-mint read baseline: before the probe, an authenticated persona of a named
 * THIRD tenant (neither `ownerTenant` nor the prober's) at the prober's role got `403` / `404` on the probe's operation
 * for exactly `value`, and that persona was never served it on that operation.
 */
export function sameOperationOutsiderDenied(
  exchanges: readonly RecordedProveExchange[],
  value: string,
  ownerTenant: string,
  probe: RecordedProveExchange,
): boolean {
  const op = proveOperationKeyOf(probe)
  const sameOp = (e: RecordedProveExchange): boolean =>
    e.seq < probe.seq && proveOperationKeyOf(e) === op && requestTargetsOf(e).includes(value)
  return exchanges.some(
    e =>
      sameOp(e) &&
      (e.status === 403 || e.status === 404) &&
      isTenantAttributedActor(e) &&
      isNamedTenant(e.actorTenant) &&
      norm(e.actorTenant) !== norm(ownerTenant) &&
      norm(e.actorTenant) !== norm(probe.actorTenant) &&
      norm(e.actorRole) === norm(probe.actorRole) &&
      !exchanges.some(f => sameOp(f) && f.actorPersona === e.actorPersona && isHttp2xx(f.status)),
  )
}
