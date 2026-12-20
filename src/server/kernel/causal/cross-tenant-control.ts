/**
 * Canary-less custody W1b: the cross-tenant control classifier (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). `./neg-control.ts` routes every `cross_tenant` negative control here; the result is one typed verdict:
 * `discharged`, the Bedrock `held` (`2t_shared_workspace_ambiguous`), or `rejected` with the first failing wire check.
 *
 * Three tenants (owner, prober, a host-custodied third tenant) can discharge a cross-tenant claim:
 *  - `peer_denied`: another tenant's principal is wire-`403`/`404`-denied the probe's own request (an unsafe-method
 *    denial only on the peer's own `ForgeryPlaneCustody`, `./principal-echo.ts`), its principal contradicted.
 *  - `canonical_op_denied`: a `peer_denied` control whose peer is also wire-served the SAME operation (origin,
 *    operation, request plane, principal) on another object (`peerOwn`). The peer holds the operation's capability, so
 *    its denial is an object boundary, not a role or feature gate. It only ever narrows `peer_denied`. The caller's
 *    typed peer twin (`CrossTenantPeerTwin`, default `path`) names how `peerOwn` reaches that other object: `path`,
 *    another request target; DJ-BHW S2 `body_swap` (the DB row-diff stage's body-keyed probe only), the probe's own
 *    request line whose whole raw body swaps the judged key for the peer's (`bodySwapCapability`), on the control's
 *    non-credential header plane.
 *
 * Two tenants (only the owner and the prober): every 2-tenant asymmetry is also what a legitimate grant puts on the wire,
 * so a structurally valid `scope_partition` holds as the Bedrock `2t_shared_workspace_ambiguous`. Each completion
 * below is still wire-checked (an incomplete one rejects), but none discharges (see `ownerSlot`):
 *  - Tier `2T-1` `scope_swap_denied`: the owner is wire-`403`-denied the probe's operation on the prober's own object
 *    (`swap`), which the prober is served (`proberOwn`, the P_cal parity twin). A one-way share into the prober's
 *    workspace, a maker-checker approval route, a `/edit` or `/flag` review route and an allow-listed drop inbox all
 *    show this one-way swap, so alone it holds.
 *  - Tier `2T-2` `sym_base_read_isolated`: owner and prober are each served their own partition of one base read
 *    (`ownerBase` / `proberBase`: one read target, principals contradicted), and the prober is served the probe's own
 *    operation on its own object (`proberCal`, P_cal parity). An open drop inbox and an all-members projection are
 *    isolated the same way, so isolation alone holds.
 *  - `isolation: read_isolated` (not `readable`): the prober's principal is wire-`403`-denied a read of the probe's exact
 *    target (base-resource read denial) and the owner's principal the same read of the prober's P_cal object (symmetric
 *    reverse-read isolation), each in the probe's response media type. A grant that lets the prober write a target
 *    the app refuses to show it, under a reverse isolation, is no share.
 *  - `ownerSlot: item_internal` (not `flat`): a keys-only path inside the item's own JSON body whose scalar the owner
 *    reads unchanged before and after the probe on the probe's exact target (an in-place transition: every container
 *    keeps its keys and length, so a collection append is no transition) and the prober reads different on its own
 *    P_cal object. The path is caller-named and no host fact binds it to tenancy: an item-unique key (`id`), a
 *    per-user creator key or a free-text field differs between any two items of one shared workspace exactly as a
 *    tenant key does. So a complete partition still holds (Bedrock) until a host primitive attests the slot's tenancy.
 * Tenancy of a control principal is host persona custody (`PersonaTenancy`), never a model claim.
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat } from '../primitives/obligation-types.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type DenialPremise,
  type DenialPremiseGap,
  type FactEvidenceProjection,
  type ProbeAcceptanceMode,
  type ReArmedCarrier,
} from '../support/typed-outcome.ts'
import { sameReadTarget } from '../invariants/impact-step-binding.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
} from './entity-binding.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
import {
  assessForgeryPlaneCustody,
  bodySwapCapability,
  needsForgeryPlaneCustody,
  PATH_TWIN,
  type CrossTenantPeerTwin,
  type ForgeryPlaneCode,
} from './principal-echo.ts'
import { ownerRead } from './sealed-owner-read.ts'
import { PRINCIPAL_CONTRAST, responseContentType } from './visibility-denial.ts'

/** Host persona custody: the control principal's tenant relative to the probe principal's. */
export type PersonaTenancy = 'same_tenant' | 'cross_tenant'

export type { CrossTenantPeerTwin }

/**
 * Gap 2A Blocker 2: who stands behind a cross-tenant principal_b. `owner_canary_veto`: a bound principal_b canary settled the
 * round on the legacy canary kernel, so the causal spec only vetoes it (post-probe controls keep a served pre-probe
 * replay out of the canary window). `standalone`: no principal_b canary binds and the causal kernel confirms alone, so an
 * unsafe denial arm after the probe is a replay that may commit (`control_after_probe`). Host-set, never model-picked.
 */
export type CanaryCustody = { readonly kind: 'owner_canary_veto' } | { readonly kind: 'standalone' }

/** The two 2-tenant tiers (module doc: each holds unless read-isolated with an item-internal owner slot). */
export type TwoTenantTier = '2T-1' | '2T-2'

/** Whether the prober may read the probe's target (`readable`: no wire denial witnessed, so a share fits: hold). */
type ReadIsolation<A> =
  | { readonly kind: 'readable' }
  | {
      readonly kind: 'read_isolated'
      /** The prober's principal on a read of the probe's exact target (wire-`403`). */
      readonly proberRead: A
      /** The owner's principal on the same read of the prober's P_cal object (wire-`403`). */
      readonly ownerReverseRead: A
    }

/** The item's own owner slot (`flat`: none witnessed, so nothing places the two items apart: hold). */
type OwnerSlot<A> =
  | { readonly kind: 'flat' }
  | {
      readonly kind: 'item_internal'
      /** A keys-only path inside the item's JSON body (never a URL segment or a collection element). */
      readonly path: CodecPath
      /** The owner's served read of the probe's exact target before the probe. */
      readonly ownerBefore: A
      /** The owner's served read of the same target after the probe (same slot, same shape: in place). */
      readonly ownerAfter: A
      /** The prober's served read of its own P_cal object (a different slot value). */
      readonly proberItem: A
    }

/** A 2-tenant partition witness (owner and prober only; `ownerTenancy`: the owner's tenant relative to the prober). */
export type TwoTenantPartition<A = CustodyArm> =
  | {
      readonly tier: '2T-1'
      readonly kind: 'scope_swap_denied'
      /** The owner's principal on the probe's operation against the prober's own object (wire-`403`). */
      readonly swap: A
      /** The prober's principal served that identical request (the P_cal parity twin). */
      readonly proberOwn: A
      readonly ownerTenancy: PersonaTenancy
      readonly isolation: ReadIsolation<A>
      readonly ownerSlot: OwnerSlot<A>
    }
  | {
      readonly tier: '2T-2'
      readonly kind: 'sym_base_read_isolated'
      /** The owner's principal served the base read. */
      readonly ownerBase: A
      /** The prober's principal served the identical base read. */
      readonly proberBase: A
      /** P_cal parity: the prober's principal served the probe's operation on its own object. */
      readonly proberCal: A
      readonly ownerTenancy: PersonaTenancy
      readonly isolation: ReadIsolation<A>
      readonly ownerSlot: OwnerSlot<A>
    }

/** The cross-tenant controls (`./neg-control.ts` admits exactly these for a `cross_tenant` claim). */
export type CrossTenantControl<A = CustodyArm> =
  | { readonly kind: 'peer_denied'; readonly ctrl: A; readonly tenancy: PersonaTenancy }
  | {
      readonly kind: 'canonical_op_denied'
      /** The peer's denied replay of the probe's request (every `peer_denied` check applies). */
      readonly ctrl: A
      /** The same peer served the same operation on another object (its capability witness). */
      readonly peerOwn: A
      readonly tenancy: PersonaTenancy
    }
  | { readonly kind: 'scope_partition'; readonly partition: TwoTenantPartition<A> }
/** The 3-tenant same-request peer denial (the authz bridge's outsider). */
export type PeerDeniedControl<A = CustodyArm> = Extract<
  CrossTenantControl<A>,
  { readonly kind: 'peer_denied' }
>
/**
 * The 3-tenant outsider of a small-domain effect: every sound same-request third-tenant denial (`peer_denied` or its
 * capability-witnessed `canonical_op_denied`). A 2-tenant `scope_partition` is unrepresentable here (Bedrock hold).
 */
export type ThirdTenantControl<A = CustodyArm> = Extract<
  CrossTenantControl<A>,
  { readonly kind: 'peer_denied' | 'canonical_op_denied' }
>

const PEER_CAPABILITY = all(
  need(
    {
      kind: 'same',
      a: 'ctrl',
      b: 'own',
      axis: ['origin', 'principal', 'operation', 'requestPlane'],
    },
    'peer_capability_unbound',
  ),
)
const SCOPE_SWAP = all(
  need(
    { kind: 'same', a: 'probe', b: 'swap', axis: ['origin', 'operation', 'requestPlane'] },
    'scope_swap_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'swap', dimension: 'principal' },
    'scope_swap_principal_not_contrasted',
  ),
  need(
    {
      kind: 'same',
      a: 'probe',
      b: 'own',
      axis: ['origin', 'principal', 'operation', 'requestPlane'],
    },
    'scope_swap_own_unbound',
  ),
  need({ kind: 'same', a: 'swap', b: 'own', axis: ['object'] }, 'scope_swap_object_unbound'),
)
const BASE_READ = all(
  need(
    {
      kind: 'same',
      a: 'owner',
      b: 'prober',
      axis: ['origin', 'operation', 'requestPlane', 'object'],
    },
    'base_read_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'prober', ctrl: 'owner', dimension: 'principal' },
    'base_read_principal_not_contrasted',
  ),
  need(
    { kind: 'same', a: 'probe', b: 'prober', axis: ['origin', 'principal'] },
    'base_read_not_probers',
  ),
)
/** P_cal parity (2T-2): the prober's own principal served the probe's operation (its own object: see `parityMiss`). */
const P_CAL = all(
  need(
    {
      kind: 'same',
      a: 'probe',
      b: 'cal',
      axis: ['origin', 'principal', 'operation', 'requestPlane'],
    },
    'p_cal_unbound',
  ),
)
/** Base-resource read denial + symmetric reverse-read isolation (targets: `isolationMiss`). */
const READ_ISOLATION = all(
  need(
    { kind: 'same', a: 'probe', b: 'read', axis: ['origin', 'principal'] },
    'read_isolation_not_probers',
  ),
  need(
    { kind: 'same', a: 'read', b: 'reverse', axis: ['origin', 'operation', 'requestPlane'] },
    'read_isolation_reverse_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'read', ctrl: 'reverse', dimension: 'principal' },
    'read_isolation_reverse_principal_not_contrasted',
  ),
  need(
    { kind: 'same', a: 'owner', b: 'reverse', axis: ['principal'] },
    'read_isolation_reverse_not_owners',
  ),
)
/** The item-internal owner slot reads: the owner's before / after bracket the probe; the prober reads its own item. */
const OWNER_SLOT = all(
  need(
    {
      kind: 'same',
      a: 'before',
      b: 'after',
      axis: ['origin', 'principal', 'operation', 'requestPlane', 'object'],
    },
    'owner_slot_reads_unbound',
  ),
  need({ kind: 'same', a: 'owner', b: 'before', axis: ['principal'] }, 'owner_slot_not_owners'),
  need({ kind: 'before', a: 'before', b: 'probe' }, 'owner_slot_not_before_probe'),
  need({ kind: 'before', a: 'probe', b: 'after' }, 'owner_slot_not_after_probe'),
  need(
    { kind: 'same', a: 'probe', b: 'item', axis: ['origin', 'principal'] },
    'owner_slot_item_not_probers',
  ),
  need(
    { kind: 'same', a: 'before', b: 'item', axis: ['origin', 'operation', 'requestPlane'] },
    'owner_slot_item_unbound',
  ),
)
export type CrossTenantCode =
  | CodesOf<typeof PRINCIPAL_CONTRAST>
  | CodesOf<typeof PEER_CAPABILITY>
  | CodesOf<typeof SCOPE_SWAP>
  | CodesOf<typeof BASE_READ>
  | CodesOf<typeof P_CAL>
  | CodesOf<typeof READ_ISOLATION>
  | CodesOf<typeof OWNER_SLOT>

/** Why a cross-tenant control does not discharge (first failing check; every reject fails closed). */
export type CrossTenantReject =
  | { readonly reason: 'arm_foreign' }
  | { readonly reason: 'custody_mismatch'; readonly tenancy: PersonaTenancy }
  | { readonly reason: 'control_not_denied'; readonly gap: DenialPremiseGap }
  | { readonly reason: 'control_not_served' }
  | { readonly reason: 'twin_target_unbound' }
  | { readonly reason: 'base_not_read' }
  | { readonly reason: 'probe_created' }
  | { readonly reason: 'owner_slot_unbound' }
  | { readonly reason: 'owner_slot_unread' }
  | { readonly reason: 'owner_slot_not_partitioned' }
  | { readonly reason: 'not_in_place' }
  | { readonly reason: 'obligation_unsat'; readonly unsat: ObligationUnsat<CrossTenantCode> }
  | { readonly reason: ForgeryPlaneCode }

export type CrossTenantVerdict =
  | {
      readonly kind: 'discharged'
      /** A `scope_partition` never discharges (module doc: it is at best the Bedrock hold). */
      readonly control: Exclude<CrossTenantControl['kind'], 'scope_partition'>
    }
  | {
      readonly kind: 'held'
      readonly hold: '2t_shared_workspace_ambiguous'
      readonly tier: TwoTenantTier
      readonly witness: TwoTenantPartition['kind']
    }
  | { readonly kind: 'rejected'; readonly reject: CrossTenantReject }

type Miss = CrossTenantReject | null

function assertNeverCrossTenant(c: never): never {
  throw new TypeError(`unknown cross-tenant control ${JSON.stringify(c)}`)
}

/** An obligation verdict as the control's reject (`null`: every leaf held). */
const settle = (r: { readonly ok: true } | ObligationUnsat<CrossTenantCode>): Miss =>
  r.ok ? null : { reason: 'obligation_unsat', unsat: r }
const id = (a: CustodyArm): string => a.fact.exchangeId

const premiseMiss = (premise: DenialPremise): Miss =>
  premise.kind === 'bound_denial' ? null : { reason: 'control_not_denied', gap: premise.gap }

const served = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')

const rejected = (reject: CrossTenantReject): CrossTenantVerdict =>
  Object.freeze({ kind: 'rejected', reject: Object.freeze(reject) })

/**
 * `peer_denied`: host tenancy agrees, a credentialed bound denial, principal contradicted. Gap 2A H1: an unsafe-method
 * denial counts only on the peer's own forgery plane (`./principal-echo.ts`), else a forgery-plane refusal.
 */
function peerDenied(
  p: FactEvidenceProjection,
  ctrl: CustodyArm,
  probe: CustodyArm,
  tenancy: PersonaTenancy,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin,
): Miss {
  if (!p.owns(ctrl)) return { reason: 'arm_foreign' }
  if (tenancy !== 'cross_tenant') return { reason: 'custody_mismatch', tenancy }
  const contrast = () =>
    settle(
      evaluateObligationTree(PRINCIPAL_CONTRAST, p.view, {
        arms: { probe: id(probe), ctrl: id(ctrl) },
        groups: {},
      }),
    )
  const onPlane = (carrier: ReArmedCarrier | null): Miss =>
    premiseMiss(assessBoundDenialControl(p, ctrl, probe, carrier, acceptance))
  if (!needsForgeryPlaneCustody(p, ctrl)) return onPlane(null) ?? contrast()
  const custody = assessForgeryPlaneCustody(p, ctrl, probe, twin)
  // The denial is judged on the control's plane first: a request drifting beyond its carrier keeps its own gap.
  switch (custody.kind) {
    case 'unproven':
      return onPlane(custody.carrier) ?? { reason: custody.code }
    case 'session_plane':
      return onPlane(null) ?? contrast()
    case 'form_plane':
      return onPlane(custody.plane) ?? contrast()
    default:
      return assertNeverCrossTenant(custody)
  }
}

/**
 * `canonical_op_denied`: a `peer_denied` control plus the peer's wire-served same operation on another object, the one
 * `twin` names (module doc).
 */
function canonicalOpDenied(
  p: FactEvidenceProjection,
  c: Extract<CrossTenantControl, { readonly kind: 'canonical_op_denied' }>,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin,
): Miss {
  const peer = peerDenied(p, c.ctrl, probe, c.tenancy, acceptance, twin)
  if (peer !== null) return peer
  if (!p.owns(c.peerOwn)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(PEER_CAPABILITY, p.view, {
      arms: { ctrl: id(c.ctrl), own: id(c.peerOwn) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  switch (twin.kind) {
    case 'path':
      if (c.peerOwn.fact.pathAndQuery === probe.fact.pathAndQuery)
        return { reason: 'twin_target_unbound' }
      break
    case 'body_swap':
      if (
        !bodySwapCapability(p, c.peerOwn, probe, c.ctrl, twin) ||
        !nonCredHeadersMatch(c.peerOwn.fact, c.ctrl.fact)
      )
        return { reason: 'twin_target_unbound' }
      break
    default:
      return assertNeverCrossTenant(twin)
  }
  return served(p, c.peerOwn) ? null : { reason: 'control_not_served' }
}

/** A wire-`403` in the probe's own response media type (an edge challenge page is no authz denial). */
function forbiddenAsProbe(p: FactEvidenceProjection, arm: CustodyArm, probe: CustodyArm): Miss {
  if (!isCreditedForbidden(p, arm)) return { reason: 'control_not_denied', gap: 'not_denied' }
  const media = responseContentType(p, arm)
  return media !== null && media === responseContentType(p, probe)
    ? null
    : { reason: 'control_not_denied', gap: 'edge_challenge_not_authz' }
}

const isRead = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

/** Tier 2T-1: the owner's wire-`403` on the prober's own object, in the probe's response media type. */
function scopeSwap(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  swap: CustodyArm,
  own: CustodyArm,
): Miss {
  if (!p.owns(swap) || !p.owns(own)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(SCOPE_SWAP, p.view, {
      arms: { probe: id(probe), swap: id(swap), own: id(own) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (own.fact.pathAndQuery === probe.fact.pathAndQuery) return { reason: 'twin_target_unbound' }
  const denied = forbiddenAsProbe(p, swap, probe)
  if (denied !== null) return denied
  return served(p, own) ? null : { reason: 'control_not_served' }
}

/** Tier 2T-2: one wire-decoded base read, served to the owner's and the prober's principal each. */
function baseRead(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  owner: CustodyArm,
  prober: CustodyArm,
): Miss {
  if (!p.owns(owner) || !p.owns(prober)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(BASE_READ, p.view, {
      arms: { probe: id(probe), owner: id(owner), prober: id(prober) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (owner.fact.pathAndQuery !== prober.fact.pathAndQuery) return { reason: 'twin_target_unbound' }
  if (!isRead(p, owner) || !isRead(p, prober)) return { reason: 'base_not_read' }
  return served(p, owner) && served(p, prober) ? null : { reason: 'control_not_served' }
}

/** P_cal parity (2T-2): the prober served the probe's own operation on another (its own) object. */
function parityMiss(p: FactEvidenceProjection, probe: CustodyArm, cal: CustodyArm): Miss {
  if (!p.owns(cal)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(P_CAL, p.view, { arms: { probe: id(probe), cal: id(cal) }, groups: {} }),
  )
  if (bound !== null) return bound
  if (sameReadTarget(cal.fact, probe.fact)) return { reason: 'twin_target_unbound' }
  return served(p, cal) ? null : { reason: 'control_not_served' }
}

type Isolated = Extract<ReadIsolation<CustodyArm>, { readonly kind: 'read_isolated' }>
type ItemSlot = Extract<OwnerSlot<CustodyArm>, { readonly kind: 'item_internal' }>

/**
 * Base-resource read denial (the prober on the probe's exact target) and symmetric reverse-read isolation (the owner
 * on the prober's P_cal object), each a wire-`403` of one read operation in the probe's media type.
 */
function isolationMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  [owner, cal]: Anchors,
  { proberRead: read, ownerReverseRead: reverse }: Isolated,
): Miss {
  if (!p.owns(read) || !p.owns(reverse)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(READ_ISOLATION, p.view, {
      arms: { probe: id(probe), read: id(read), reverse: id(reverse), owner: id(owner) },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (!sameReadTarget(read.fact, probe.fact) || !sameReadTarget(reverse.fact, cal.fact))
    return { reason: 'twin_target_unbound' }
  if (!isRead(p, read) || !isRead(p, reverse)) return { reason: 'base_not_read' }
  return forbiddenAsProbe(p, read, probe) ?? forbiddenAsProbe(p, reverse, probe)
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Same item shape: every object keeps its own keys and every array its length (only scalar leaves may differ). */
function sameShape(x: unknown, y: unknown): boolean {
  const pending: (readonly [unknown, unknown])[] = [[x, y]]
  for (let pair = pending.pop(); pair !== undefined; pair = pending.pop()) {
    const [u, v] = pair
    if (Array.isArray(u) || Array.isArray(v)) {
      if (!Array.isArray(u) || !Array.isArray(v) || u.length !== v.length) return false
      u.forEach((e: unknown, i) => pending.push([e, v[i]]))
    } else if (isRecord(u) || isRecord(v)) {
      if (!isRecord(u) || !isRecord(v)) return false
      const keys = Object.keys(u)
      if (keys.length !== Object.keys(v).length) return false
      for (const k of keys) {
        if (!Object.prototype.hasOwnProperty.call(v, k)) return false
        pending.push([u[k], v[k]])
      }
    }
  }
  return true
}

const sameLeaf = (a: CodecLeaf, b: CodecLeaf): boolean =>
  a.kind === 'null' || b.kind === 'null'
    ? a.kind === b.kind
    : a.kind === b.kind && a.value === b.value

type JsonItem = Extract<CodecDocument, { readonly kind: 'json' }>

/** The arm's served whole JSON item (`null`: unserved, truncated, a form page or a top-level collection). */
function itemRoot(p: FactEvidenceProjection, arm: CustodyArm): JsonItem | null {
  const r = ownerRead(p, arm)
  return r.kind === 'served' && r.document.kind === 'json' && isRecord(r.document.root)
    ? r.document
    : null
}

/** The non-null scalar at the slot (`null`: missing, a container, or JSON `null`: no partition). */
function slotLeaf(doc: JsonItem, path: CodecPath): CodecLeaf | null {
  const r = readCodecPath(doc, path)
  return r.ok && r.leaf.kind !== 'null' ? r.leaf : null
}

/**
 * The item-internal owner slot: one non-null scalar the owner reads unchanged on the probe's exact target before and
 * after the probe (in place: same item shape, the probe minted nothing) and the prober reads different on its own
 * P_cal object.
 */
function ownerSlotMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  [owner, cal]: Anchors,
  { path, ownerBefore: before, ownerAfter: after, proberItem: item }: ItemSlot,
): Miss {
  if (!p.owns(before) || !p.owns(after) || !p.owns(item)) return { reason: 'arm_foreign' }
  const bound = settle(
    evaluateObligationTree(OWNER_SLOT, p.view, {
      arms: {
        probe: id(probe),
        owner: id(owner),
        before: id(before),
        after: id(after),
        item: id(item),
      },
      groups: {},
    }),
  )
  if (bound !== null) return bound
  if (!sameReadTarget(before.fact, probe.fact) || !sameReadTarget(item.fact, cal.fact))
    return { reason: 'twin_target_unbound' }
  if (!isRead(p, before) || !isRead(p, item)) return { reason: 'base_not_read' }
  if (path.length === 0 || !path.every(seg => seg.kind === 'key'))
    return { reason: 'owner_slot_unbound' }
  if (p.view.read(p.view.status(probe.ref)) === 201) return { reason: 'probe_created' }
  const [db, da, di] = [itemRoot(p, before), itemRoot(p, after), itemRoot(p, item)]
  if (db === null || da === null || di === null) return { reason: 'owner_slot_unread' }
  const [b, a, i] = [slotLeaf(db, path), slotLeaf(da, path), slotLeaf(di, path)]
  if (b === null || a === null || i === null) return { reason: 'owner_slot_unread' }
  if (sameLeaf(b, i)) return { reason: 'owner_slot_not_partitioned' }
  return sameLeaf(b, a) && sameShape(db.root, da.root) ? null : { reason: 'not_in_place' }
}

/** The tier's owner arm and the prober's P_cal twin (its own object). */
type Anchors = readonly [owner: CustodyArm, cal: CustodyArm]

function partitionMiss(p: FactEvidenceProjection, w: TwoTenantPartition, probe: CustodyArm): Miss {
  if (w.ownerTenancy !== 'cross_tenant')
    return { reason: 'custody_mismatch', tenancy: w.ownerTenancy }
  switch (w.kind) {
    case 'scope_swap_denied':
      return scopeSwap(p, probe, w.swap, w.proberOwn)
    case 'sym_base_read_isolated':
      return baseRead(p, probe, w.ownerBase, w.proberBase) ?? parityMiss(p, probe, w.proberCal)
    default:
      return assertNeverCrossTenant(w)
  }
}

const anchorsOf = (w: TwoTenantPartition): Anchors =>
  w.kind === 'scope_swap_denied' ? [w.swap, w.proberOwn] : [w.ownerBase, w.proberCal]

/** A completion's wire check (`null`: witnessed and sound, or not carried: `readable` / `flat`). */
function isolationCompletion(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  anchors: Anchors,
  iso: ReadIsolation<CustodyArm>,
): Miss {
  switch (iso.kind) {
    case 'readable':
      return null
    case 'read_isolated':
      return isolationMiss(p, probe, anchors, iso)
    default:
      return assertNeverCrossTenant(iso)
  }
}

function slotCompletion(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  anchors: Anchors,
  slot: OwnerSlot<CustodyArm>,
): Miss {
  switch (slot.kind) {
    case 'flat':
      return null
    case 'item_internal':
      return ownerSlotMiss(p, probe, anchors, slot)
    default:
      return assertNeverCrossTenant(slot)
  }
}

/**
 * A sound partition is at best the Bedrock hold: a caller-named owner slot binds no tenancy (an item-unique `id` key
 * differs across one shared workspace too), so even a read-isolated item-internal partition never discharges.
 */
function partitionVerdict(
  p: FactEvidenceProjection,
  w: TwoTenantPartition,
  probe: CustodyArm,
): CrossTenantVerdict {
  const anchors = anchorsOf(w)
  const miss =
    partitionMiss(p, w, probe) ??
    isolationCompletion(p, probe, anchors, w.isolation) ??
    slotCompletion(p, probe, anchors, w.ownerSlot)
  if (miss !== null) return rejected(miss)
  return Object.freeze({
    kind: 'held',
    hold: '2t_shared_workspace_ambiguous',
    tier: w.tier,
    witness: w.kind,
  })
}

/**
 * Classifies one cross-tenant control against the served probe (the probe's own acceptance is the caller's,
 * `dischargeNegControl`). A 2-tenant partition is at best the Bedrock hold (module doc). `twin` names how the peer's
 * served own-object write reaches its object (`path` for every caller but the DB row-diff stage's body-keyed probe).
 */
export function classifyCrossTenantControl(
  p: FactEvidenceProjection,
  control: CrossTenantControl,
  probe: CustodyArm,
  acceptance: ProbeAcceptanceMode,
  twin: CrossTenantPeerTwin = PATH_TWIN,
): CrossTenantVerdict {
  switch (control.kind) {
    case 'peer_denied': {
      const miss = peerDenied(p, control.ctrl, probe, control.tenancy, acceptance, twin)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    case 'canonical_op_denied': {
      const miss = canonicalOpDenied(p, control, probe, acceptance, twin)
      return miss === null
        ? Object.freeze({ kind: 'discharged', control: control.kind })
        : rejected(miss)
    }
    case 'scope_partition':
      return partitionVerdict(p, control.partition, probe)
    default:
      return assertNeverCrossTenant(control)
  }
}

/** Every arm a cross-tenant control cites (owned and named: its denials, then its capability witnesses). */
export function crossTenantControlArms(control: CrossTenantControl): readonly CustodyArm[] {
  return [...crossTenantDenialArms(control), ...crossTenantWitnessArms(control)]
}

/**
 * The denial arms a cross-tenant control cites (the evaluator quiets them against the probe). A `canonical_op_denied`
 * capability twin is no denial: the peer's served write on its own object is never write-quiet against the probe
 * (`crossTenantWitnessArms` orders it instead, before the probe and the owner's re-read).
 */
export function crossTenantDenialArms(control: CrossTenantControl): readonly CustodyArm[] {
  switch (control.kind) {
    case 'peer_denied':
    case 'canonical_op_denied':
      return [control.ctrl]
    case 'scope_partition':
      return partitionArms(control.partition)
    default:
      return assertNeverCrossTenant(control)
  }
}

/** A control's served capability witnesses (cited and owned, ordered before the probe, never quieted). */
export function crossTenantWitnessArms(control: CrossTenantControl): readonly CustodyArm[] {
  switch (control.kind) {
    case 'canonical_op_denied':
      return [control.peerOwn]
    case 'peer_denied':
    case 'scope_partition':
      return []
    default:
      return assertNeverCrossTenant(control)
  }
}

function partitionArms(w: TwoTenantPartition): readonly CustodyArm[] {
  const iso =
    w.isolation.kind === 'read_isolated'
      ? [w.isolation.proberRead, w.isolation.ownerReverseRead]
      : []
  const slot =
    w.ownerSlot.kind === 'item_internal'
      ? [w.ownerSlot.ownerBefore, w.ownerSlot.ownerAfter, w.ownerSlot.proberItem]
      : []
  const tier =
    w.kind === 'scope_swap_denied'
      ? [w.swap, w.proberOwn]
      : [w.ownerBase, w.proberBase, w.proberCal]
  return [...tier, ...iso, ...slot]
}
