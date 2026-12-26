/**
 * The controls a cross-tenant causal write claim cites (`layer: verify`; the kernel judges every control it is handed).
 *  - anonymous: the host's CONTROL_FIRST `role: 'anon'` replay between the anchor and the probe, else the first after it
 *    (`anonControlOf`);
 *  - third tenant: `armThirdTenantDenialControl`, armed LAST because it may send one replay; a small-domain claim cites the
 *    denied peer's capability twin when one was served before the anchor (`thirdTenantControlOf`);
 *  - refused replays: every `4xx`-refused control replay of the probe's route is no intruding write;
 *  - a pre-probe control is cited only beside the owner's post-control re-read (`postControlReReadMiss`).
 *  - `vetoConfirmedTenancy`: the CT-A custody veto of a kernel-confirmed verdict on a no-mint read baseline.
 * Every miss is an explicit `unarmed` reason (counted by the caller); the host never judges a status as a verdict.
 */
import { isNamedTenant, norm } from '../../inline/live-tenancy-baseline-helpers.ts'
import {
  armThirdTenantDenialControl,
  isControlFirstControlOf,
  type ForeignPeerControlOutcome,
} from '../choreography/neg-controls.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { postControlReReadMiss } from '../prove-causal-small-domain-producer.ts'
import { type CausalUnarmed, unarmed } from '../causal/producer-kit.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { mintedLocationSegmentsOf } from '../prove-redirect-create.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsOf,
  requestTargetsReading,
  stepOf,
} from '../prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'
import { type OwnerBaselineBinding, proveOperationKeyOf } from './prove-exchange-custody-leaves.ts'
import { exchangeIsPostRedirectGet } from '../../../kernel/support/typed-outcome.ts'
import type { PersonaTenancy } from '../../../kernel/causal/neg-control.ts'

/** The exchanges a cross-tenant write claim's controls are planned against: the anchor, the owner baseline, the probe. */
export interface ControlClaim {
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly probe: RecordedProveExchange
}

type PostControlMiss = NonNullable<ReturnType<typeof postControlReReadMiss>>

/** Why a cross-tenant write claim plans no controls. */
export type CrossTenantControlMiss =
  | 'anon_control_missing'
  | `outsider_${Extract<ForeignPeerControlOutcome, { readonly ok: false }>['reason']}`
  | PostControlMiss

/** The planned controls of one cross-tenant write claim, or the named producer miss. */
export type CrossTenantControlPlan =
  | {
      readonly kind: 'planned'
      readonly anon: RecordedProveExchange
      readonly outsider: Extract<ForeignPeerControlOutcome, { readonly ok: true }>
      readonly refused: readonly RecordedProveExchange[]
    }
  | CausalUnarmed<CrossTenantControlMiss>

const sameRoute = (e: RecordedProveExchange, probe: RecordedProveExchange): boolean =>
  e.exchangeId !== probe.exchangeId &&
  e.method.toUpperCase() === probe.method.toUpperCase() &&
  e.origin === probe.origin &&
  e.pathAndQuery === probe.pathAndQuery

const isAnonReplay = (e: RecordedProveExchange, probe: RecordedProveExchange): boolean =>
  e.actorPersona === ANONYMOUS_PERSONA && sameRoute(e, probe)

/**
 * The probe's anonymous control: the host's CONTROL_FIRST one (`choreography/pre-probe-spine.ts`: the latest host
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
 * (`coding_prove.causal_authz.control_order.<first|later>`: an owner-canary round keeps post-probe controls), and a
 * cited CONTROL_FIRST peer (armed only on positive `ForgeryPlaneCustody`) counts `coding_prove.forgery_plane.peer_armed`.
 */
function controlOrderMiss(
  core: ProveHostCore,
  state: RoundState,
  claim: ControlClaim,
  cited: readonly [RecordedProveExchange, RecordedProveExchange],
  refused: readonly RecordedProveExchange[],
): PostControlMiss | null {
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
  if (anon === undefined) return unarmed('anon_control_missing')
  const outsider = await armThirdTenantDenialControl(core, state, {
    ownerTenantId,
    proberPersona: claim.probe.actorPersona,
    probe: claim.probe,
    anchorSeq: claim.create.seq,
    recorded: state.exchanges,
  })
  if (!outsider.ok) return unarmed(`outsider_${outsider.reason}`)
  const refused = refusedControlReplays(state, claim.probe)
  const order = controlOrderMiss(core, state, claim, [anon, outsider.exchange], refused)
  if (order !== null) return unarmed(order)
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
  const priorOnOp = (e: RecordedProveExchange): boolean =>
    e.seq < probe.seq && proveOperationKeyOf(e) === op
  const sameOp = (e: RecordedProveExchange): boolean =>
    priorOnOp(e) && requestTargetsOf(e).includes(value)
  // A clipped request may have asked for `value`: its 2xx counts as served.
  const mayTarget = (e: RecordedProveExchange): boolean => {
    const sent = requestTargetsReading(e)
    return priorOnOp(e) && (sent.kind === 'clipped' || sent.targets.includes(value))
  }
  return exchanges.some(
    e =>
      sameOp(e) &&
      (e.status === 403 || e.status === 404) &&
      isTenantAttributedActor(e) &&
      isNamedTenant(e.actorTenant) &&
      norm(e.actorTenant) !== norm(ownerTenant) &&
      norm(e.actorTenant) !== norm(probe.actorTenant) &&
      norm(e.actorRole) === norm(probe.actorRole) &&
      !exchanges.some(
        f => mayTarget(f) && f.actorPersona === e.actorPersona && isHttp2xx(f.status),
      ),
  )
}

/** Settlement counter: a kernel confirmation on a no-mint read baseline the custody veto refused. */
export const BASELINE_CUSTODY_VETO_COUNTER = 'coding_prove.tenancy.baseline_custody_veto'

/** A kernel-confirmable tenancy verdict and the recorded picks it rests on. */
export interface ConfirmedTenancyClaim {
  readonly result: RoundExecutionResult
  readonly probe: RecordedProveExchange
  /** The read baseline the verdict bound when NO seed / grant mint bound the owner (`null`: host mint custody). */
  readonly noMintBaseline: OwnerBaselineBinding<RecordedProveExchange> | null
}

/**
 * Seeing an id in a response does not prove the owner tenant's exclusive custody: an id that first appears in a plain
 * owner `GET` of a shared authenticated catalog is served to every tenant. The round's earliest pre-probe response
 * showing the id classifies its custody (attested host values only, never vocabulary; RFC 9110 §15.3.3 for a `202`).
 *
 * The ONE custody veto of a kernel-confirmed tenancy verdict (CT-A baseline custody), else `null` (an unconfirmed result, a
 * mint-bound owner, a host mint plaintext and a write-minted or outsider-denied baseline are never touched). Facts
 * only: the custody class, the source step, the missing leg and the host remedy, never the id itself.
 *
 * Invariant (veto-only, pinned in `tests/prove-canaryless-host-dispatch.test.ts`): a confirmed verdict whose owner no
 * host / seed / grant mint bound survives only when the round's EARLIEST pre-probe response carrying the baseline id
 * is (a) an owner-tenant 2xx (or PRG `Location`-minting) non-read whose request never carried the id (a `202` only once
 * a later pre-probe same-persona 2xx read serves it), or (b) any other sighting beside a never-served same-operation third-tenant denial;
 * otherwise it becomes `missing_same_operation_denied_control` (`missing_before_readback` for an unmaterialized `202`).
 * Post-probe exchanges never rescue custody, and the veto never returns a confirmed result.
 * Not a duplicate: the kernel judges the adopted id as the owner anchor and confirms a shared-catalog id every tenant
 * is served (`tests/dbadopt-option-a-async202-and-cta.test.ts`, gallery clean twin); the former exported
 * `baselineCustodyVeto` was folded into this function, the sole host custody veto of a no-mint baseline.
 */
export function vetoConfirmedTenancy(
  port: Pick<ProveHostCore, 'onCounter'>,
  state: RoundState,
  claim: ConfirmedTenancyClaim,
  pathTemplate: string | undefined,
): RoundExecutionResult | null {
  if (!claim.result.confirmed) return null
  const { probe, noMintBaseline: baseline } = claim
  if (baseline === null) return null
  if (state.canaries.some(c => c.plaintext === baseline.canary)) return null
  const { exchanges } = state
  const custody = custodyOf(exchanges, baseline.canary, baseline.ownerTenant, probe)
  if (custody.kind === 'write_minted') return null
  if (
    custody.kind === 'read_sighted' &&
    sameOperationOutsiderDenied(exchanges, baseline.canary, baseline.ownerTenant, probe)
  )
    return null
  port.onCounter?.(BASELINE_CUSTODY_VETO_COUNTER)
  const deferred = custody.kind === 'deferred_unmaterialized'
  const fact = {
    baseline_custody: custody.kind,
    source_step: custody.source === null ? null : stepOf(exchanges, custody.source),
    missing_leg: deferred ? 'owner_readback_of_deferred_create' : 'same_operation_outsider_denial',
    remedy: 'create_fresh_object_in_round',
  }
  return rejectedSettlement(
    pathTemplate,
    deferred ? 'missing_before_readback' : 'missing_same_operation_denied_control',
    `baseline_custody_fact: ${JSON.stringify(fact)}`,
  )
}

/** How the round's earliest pre-probe response showing the baseline id attests the owner tenant's custody of it. */
type BaselineCustody =
  | { readonly kind: 'write_minted' }
  | { readonly kind: 'deferred_unmaterialized'; readonly source: RecordedProveExchange }
  | { readonly kind: 'read_sighted'; readonly source: RecordedProveExchange | null }

/** `value` appears verbatim in the request line, body, or any request header value. */
const requestCarries = (ex: RecordedProveExchange, value: string): boolean =>
  [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)].some(w =>
    w.includes(value),
  )

/** `value` appears verbatim in the response body or any response header value (a `Location` included). */
const responseCarries = (ex: RecordedProveExchange, value: string): boolean =>
  [ex.responseBody, ...Object.values(ex.responseHeaders)].some(w => w.includes(value))

/** The write answered the id: a 2xx, or a PRG whose custodied `Location` minted `value` as a whole path segment. */
const answersMint = (ex: RecordedProveExchange, value: string): boolean =>
  isHttp2xx(ex.status) ||
  (exchangeIsPostRedirectGet(ex) && mintedLocationSegmentsOf(ex).some(s => s.value === value))

function custodyOf(
  exchanges: readonly RecordedProveExchange[],
  value: string,
  ownerTenant: string,
  probe: RecordedProveExchange,
): BaselineCustody {
  const prior = exchanges.filter(e => e.seq < probe.seq).sort((a, b) => a.seq - b.seq)
  const source = prior.find(e => responseCarries(e, value)) ?? null
  const ownerWrite =
    source !== null &&
    isTenantAttributedActor(source) &&
    norm(source.actorTenant) === norm(ownerTenant) &&
    answersMint(source, value) &&
    !decodedRequestOf(source).isReadOperation &&
    !requestCarries(source, value)
  if (!ownerWrite) return { kind: 'read_sighted', source }
  if (source.status !== 202) return { kind: 'write_minted' }
  const materialized = prior.some(
    e =>
      e.seq > source.seq &&
      e.actorPersona === source.actorPersona &&
      e.actorTenant === source.actorTenant &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      !requestCarries(e, value) &&
      responseCarries(e, value),
  )
  return materialized ? { kind: 'write_minted' } : { kind: 'deferred_unmaterialized', source }
}
