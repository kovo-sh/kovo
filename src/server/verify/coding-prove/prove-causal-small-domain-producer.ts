/**
 * K6: the host producer of an id-addressed `small_domain_transition` `CausalProofRequest` (`layer: verify`, host-only,
 * pure). A served write that flips a boolean / enum / small-integer field of an entity a strictly outranking same-tenant
 * owner (or, PGT5-K6, a cross-tenant owner) created carries no 128-bit mint, so the typed-state-delta ledger refuses
 * it; the kernel's `smallDomainStage` judges it instead under the full custody bar. This module only cites recorded
 * exchanges:
 *  - the owner tenancy and role order are host persona custody (`derivePersonaTenancy`, `settlementPersonaOrder`);
 *    a cross-tenant owner needs no role order: its custody is the owner's tenant, and the settlement adds the run-wide
 *    grant provenance (CE-03) and the entity's own tenant (`buildCrossTenantSmallDomainRequest`);
 *  - Gap 2A W2 (M4c) the target: on HTML owner pages, the first closed-domain control (`<select>`, radio group,
 *    checkbox) of the kernel's own multi-leaf form delta (`computeSmallDomainDelta`) with its markup-declared domain;
 *    the kernel judges the whole delta (form binding, every closed flip bound by the probe body, R3-1), so the host
 *    never narrows an HTML page to one leaf. On JSON reads the one eligible boolean / safe-integer leaf of the
 *    non-volatile delta (`selectMultiLeafJsonTarget`, DJ-3): a multi-leaf delta is the kernel's to judge whole and
 *    needs the owner's post-readback re-reads (the host's `after_read_reread`) to hold it; DJ-3 S1b: the owner's
 *    command cycle (`commandCycleOf`) is cited BEFORE selection, and a multi-leaf tie or a string `enum` leaf is
 *    admitted only when the kernel's `judgeJsonCommandCalibration` calibrates it (`commandCycleAdmits`);
 *  - H2: a cited pre-probe (CONTROL_FIRST) control needs the owner's re-read after it (`postControlReReadMiss`);
 *  - same-tenant only: the denied peer is the latest send of the probe's own request, before the probe, by a
 *    same-tenant persona the host order ranks above the actor; the stability re-read is the owner's latest repeat of
 *    the baseline request strictly between the baseline and the probe (REQUIRED: a single unchecked read never credits);
 *  - C108 (same-tenant only): the actor's scope twin is its latest recorded bodiless read of the probe's exact target
 *    (origin, path and query); the kernel judges that it is a wire-`403` refusal in the probe's media type, write-quiet
 *    to the probe;
 *  - the probe field is the target's own path (a form body's control name), else (a JSON readback whose after value
 *    the JSON body holds at exactly one leaf) that leaf (`uniqueProbeValueLeaf`, the kernel's own reading; the kernel
 *    re-judges it and reads a bodyless probe from the sealed body itself); Move 6: an HTML action-button probe whose
 *    body never names the field cites the owner's calibration cycle (`prove-causal-calibration-custody.ts`) as a
 *    `CalibratedSubmitterField` of exchange ids (the kernel binds and judges every arm);
 *  - cross-tenant only: the entity origin (a served create, or the owner's `db_plant_custody` row: `plantedRow`);
 *  - the anonymous and third-tenant controls, the entity path and the ledger arrive from the settlement's producers.
 * The host never judges a status or a value: the kernel seals the ledger, mints every arm and decides. Each miss is a
 * typed `unarmed` reason.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { probeBodyCodecOf } from '../../kernel/causal/form-request-body.ts'
import { decodeUrlencodedPlane } from '../../kernel/support/decoded-request-plane.ts'
import type { SmallFieldDomain } from '../../kernel/causal/transition-value.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type ControlDomain,
} from '../../kernel/causal/entity-binding.ts'
import {
  computeSmallDomainDelta,
  uniqueProbeValueLeaf,
} from '../../kernel/causal/small-domain-diff.ts'
import type { PersonaTenancy } from '../../kernel/causal/neg-control.ts'
import { targetLinkArms } from '../../kernel/causal/linked-existence.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { CausalProofRequest } from '../../kernel/index.ts'
import type {
  CrossTenantSmallDomainCustody,
  PlantedCrossTenantSmallDomainRequest,
} from '../../kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { type CausalUnarmed, unarmed } from './causal/producer-kit.ts'
import {
  derivePersonaTenancy,
  type TenancyCustodyMiss,
} from './support/prove-exchange-custody-leaves.ts'
import type { ThirdTenantControlPlan } from './support/cross-tenant-controls.ts'
import {
  selectMultiLeafJsonTarget,
  type CommandCalibrationOracle,
  type SmallDomainFieldTarget,
  type SmallDomainTargetReason,
  type SmallDomainTargetResult,
} from './prove-transition-target-derivation.ts'
import { latestRecorded } from './prove-causal-disclosure-producer.ts'
import { commandCycleAdmits, commandCycleOf } from './prove-causal-command-calibration.ts'
import {
  probeIntentCustodyOf,
  type CalibrationCustodyRefusal,
  type ProbeIntentCustody,
} from './prove-causal-calibration-custody.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import {
  deriveRehomeTarget,
  type RehomeProducerMiss,
  type RehomeTarget,
} from './prove-causal-rehome-producer.ts'
import { assertNever } from '../../run-status.ts'
import { settlementPersonaOrder } from './prove-rbac-premise-query.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export type SmallDomainTransitionRequest = Extract<
  CausalProofRequest,
  { readonly family: 'small_domain_transition' }
>

/** The settlement's picks for a served write: the owner's create, baseline and readback around the probe. */
export interface SmallDomainClaim {
  readonly probe: RecordedProveExchange
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly readback: RecordedProveExchange
}

/** The side-effect-free host custody of one small-domain round (the controls are armed after it holds). */
export interface SmallDomainPlan {
  readonly claim: SmallDomainClaim
  /** The K6 field, or (Canary-less R3) the W1c rehome move `prove-causal-rehome-producer.ts` derived when none flipped. */
  readonly target: SmallDomainFieldTarget | RehomeTarget
  /** Where the probe's body carries the intended value (the target's own path, or a JSON body's unique value leaf). */
  readonly probeField: SmallDomainTransitionRequest['effect']['probeField']
  readonly reRead: RecordedProveExchange
  /** The owner's tenant id (the third-tenant control must sit outside it and the actor's). */
  readonly ownerTenantId: string
  /** Same-tenant: the outranking peer the host order ranks above the actor; cross-tenant: the owner's tenant line. */
  readonly custody:
    | {
        readonly kind: 'outranked_peer'
        readonly peer: RecordedProveExchange
        /** C108: the actor's own read of the probe's exact target (the kernel requires its wire-`403` refusal). */
        readonly scopeTwin: RecordedProveExchange
      }
    | { readonly kind: 'cross_tenant' }
}

/** Why no K6 field, W1c rehome move or probe intent custody names the round's target. */
type SmallDomainTargetMiss =
  | `rehome_${RehomeProducerMiss}`
  | `target_${SmallDomainTargetReason}`
  | CalibrationCustodyRefusal

/** Why a small-domain round plans no transition. */
export type SmallDomainUnarmedReason =
  | SmallDomainTargetMiss
  | `tenancy_${TenancyCustodyMiss}`
  | 'owner_not_outranking_actor'
  | 'outranked_peer_denial_missing'
  | 'stability_re_read_missing'
  | 'actor_scope_twin_missing'

export type SmallDomainPlanResult =
  | { readonly kind: 'not_applicable' }
  | CausalUnarmed<SmallDomainUnarmedReason>
  | { readonly kind: 'planned'; readonly plan: SmallDomainPlan }

/** Live counter: an HTML action-button probe's owner calibration custody held (cited to the kernel bridge). */
const CALIBRATED_SUBMITTER_CUSTODY_COUNTER =
  'coding_prove.small_domain.calibrated_submitter_custody'
/** Live counter: a REST/JSON command probe's owner `P_cal` / `P_cal2` calibration custody held (CC-R3). */
const CALIBRATED_COMMAND_CUSTODY_COUNTER = 'coding_prove.small_domain.calibrated_command_custody'
/** Live counter: a one-way command's owner `P_term` custody (refused `cmd2` beside the `C0` control) held (DJ-3). */
const TERMINAL_COMMAND_CUSTODY_COUNTER = 'coding_prove.small_domain.terminal_command_custody'
/** Live counter: a round with no K6 field flip planned a W1c rehome target (`prove-causal-rehome-producer.ts`). */
const REHOME_TARGET_COUNTER = 'coding_prove.small_domain.rehome_target'

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/**
 * Plans a small-domain transition round from host custody (module doc). `decode` is the settlement's sealed decode of
 * one recorded response (the claim's baseline, readback and re-read); `exchanges` is the round's complete recorded
 * exchange list.
 */
export function planSmallDomainTransition(
  core: ProveHostCore,
  exchanges: readonly RecordedProveExchange[],
  claim: SmallDomainClaim,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): SmallDomainPlanResult {
  const actor = claim.probe.actorPersona
  const owner = claim.create.actorPersona
  if (actor === ANONYMOUS_PERSONA) return { kind: 'not_applicable' }
  const tenancy = derivePersonaTenancy(core.personaMap, actor, owner)
  if (!tenancy.ok) return unarmed(`tenancy_${tenancy.reason}`)
  const cross = tenancy.tenancy === 'cross_tenant'
  // Cross-tenant: the third-tenant control sits outside the OWNER's tenant (and the actor's); same-tenant they agree.
  const tenant = personaInfoOf(core, cross ? owner : actor).tenant
  if (tenant === null) return unarmed('tenancy_missing_tenant')
  // A cross-tenant owner needs no role order (its custody is the tenant line, never a host-ranked peer).
  const order = cross
    ? null
    : settlementPersonaOrder({
        roleWitnesses: core.roleWitnesses,
        personaInfoOf: p => personaInfoOf(core, p),
      })
  if (order !== null && !order.outranks(owner, actor, tenant))
    return unarmed('owner_not_outranking_actor')
  const peer =
    order === null
      ? undefined
      : latestRecorded(exchanges, e => {
          if (e.actorPersona === actor || e.actorPersona === owner) return false
          if (e.actorPersona === ANONYMOUS_PERSONA || e.seq >= claim.probe.seq) return false
          if (!sameRequest(e, claim.probe)) return false
          const t = derivePersonaTenancy(core.personaMap, actor, e.actorPersona)
          return (
            t.ok && t.tenancy === 'same_tenant' && order.outranks(e.actorPersona, actor, tenant)
          )
        })
  if (order !== null && peer === undefined) return unarmed('outranked_peer_denial_missing')
  const reRead = latestRecorded(
    exchanges,
    e =>
      e.actorPersona === owner &&
      e.seq > claim.baseline.seq &&
      e.seq < claim.probe.seq &&
      sameRequest(e, claim.baseline),
  )
  if (reRead === undefined) return unarmed('stability_re_read_missing')
  const readback = decode(claim.readback)
  const planned = plannedTargetOf(exchanges, { ...claim, reRead }, decode, readback)
  if (planned.kind === 'unarmed') return planned
  let custody: SmallDomainPlan['custody'] = { kind: 'cross_tenant' }
  if (peer !== undefined) {
    const scopeTwin = latestRecorded(
      exchanges,
      e =>
        e.actorPersona === actor &&
        e.seq < claim.probe.seq &&
        e.origin === claim.probe.origin &&
        e.pathAndQuery === claim.probe.pathAndQuery &&
        isBodilessReadMethod(e.method),
    )
    if (scopeTwin === undefined) return unarmed('actor_scope_twin_missing')
    custody = { kind: 'outranked_peer', peer, scopeTwin }
  }
  if (planned.kind === 'rehome') core.onCounter?.(REHOME_TARGET_COUNTER)
  // A rehome move binds no body field (the kernel's `judgeRehomeMove` reads the probe's own request line and body).
  const probeField: SmallDomainPlan['probeField'] =
    planned.kind === 'rehome'
      ? { kind: 'none' }
      : probeFieldOf(core, claim, planned.target, readback, planned.intent)
  return {
    kind: 'planned',
    plan: { claim, target: planned.target, probeField, reRead, ownerTenantId: tenant, custody },
  }
}

/** The planned target: the K6 field (with its probe intent custody), else a W1c rehome move, else the field miss. */
type PlannedTarget =
  | {
      readonly kind: 'field'
      readonly target: SmallDomainFieldTarget
      readonly intent: Exclude<ProbeIntentCustody, { readonly kind: 'refused' }>
    }
  | { readonly kind: 'rehome'; readonly target: RehomeTarget }
  | CausalUnarmed<SmallDomainTargetMiss>

function plannedTargetOf(
  exchanges: readonly RecordedProveExchange[],
  claim: SmallDomainClaim & { readonly reRead: RecordedProveExchange },
  decode: (exchange: RecordedProveExchange) => CodecDocument,
  readback: CodecDocument,
): PlannedTarget {
  const owner = claim.readback.actorPersona
  const postReads = exchanges
    .filter(e => e.actorPersona === owner && e.seq > claim.readback.seq)
    .filter(e => sameRequest(e, claim.readback))
    .map(decode)
  // DJ-3 S1b: the owner's command cycle is cited before selection; the kernel's calibration judge admits each leaf.
  const cycle = commandCycleOf(exchanges, claim, decode)
  const calibrated: CommandCalibrationOracle = target =>
    cycle !== null && commandCycleAdmits(cycle, claim, target, decode)
  const derived = smallDomainTargetOf(decode(claim.baseline), readback, decode(claim.reRead), {
    probe: claim.probe,
    postReads,
    calibrated,
  })
  if (!derived.ok) {
    // Canary-less R3: no K6 field flipped; a re-home of the entity (attach / collection removal) may still be the claim.
    const rehome = deriveRehomeTarget(exchanges, claim, decode)
    switch (rehome.kind) {
      case 'derived':
        return { kind: 'rehome', target: rehome.target }
      case 'unarmed':
        return unarmed(`rehome_${rehome.reason}`)
      case 'not_applicable':
        return unarmed(`target_${derived.reason}`)
      default:
        return assertNever(rehome, 'RehomeTargetResult')
    }
  }
  // Move 6: an HTML action-button probe cites the owner's calibration cycle (`calibratedProbeFieldOf`); the kernel's
  // `probeIntent` builds `calibrated_form_submitter` from those arms and judges the whole cycle.
  const intent = probeIntentCustodyOf(exchanges, claim, derived.target, decode)
  if (intent.kind === 'refused') return unarmed(intent.reason)
  return { kind: 'field', target: derived.target, intent }
}

/**
 * Where the probe's body carries the intended value: a calibrated action-button probe cites the owner's calibration
 * arms by exchange id (`CalibratedSubmitterField`); else the target's own path, or a JSON readback's unique value leaf.
 */
function probeFieldOf(
  core: ProveHostCore,
  claim: SmallDomainClaim,
  target: SmallDomainFieldTarget,
  readback: CodecDocument,
  intent: Exclude<ProbeIntentCustody, { readonly kind: 'refused' }>,
): SmallDomainPlan['probeField'] {
  switch (intent.kind) {
    case 'calibrated_submitter': {
      core.onCounter?.(CALIBRATED_SUBMITTER_CUSTODY_COUNTER)
      const { create, before, submission, after } = intent.calibration
      return {
        kind: 'calibrated_submitter',
        formKey: intent.formKey,
        submitterName: intent.submitter.name,
        submitterValue: intent.submitter.value,
        calibration: {
          create: create.exchangeId,
          before: before.exchangeId,
          submission: submission.exchangeId,
          after: after.exchangeId,
        },
        afterAgain: intent.afterAgain.exchangeId,
      }
    }
    case 'calibrated_command': {
      core.onCounter?.(CALIBRATED_COMMAND_CUSTODY_COUNTER)
      const { create, before, cycles, settle } = intent.calibration
      const cycle = (c: (typeof cycles)[number]) => ({
        submission: c.submission.exchangeId,
        after: c.after.exchangeId,
      })
      const calibration = {
        create: create.exchangeId,
        before: before.exchangeId,
        cycles: [cycle(cycles[0]), cycle(cycles[1])] as const,
      }
      const afterAgain = intent.afterAgain.exchangeId
      switch (settle.kind) {
        case 'repeat_served':
          return { kind: 'calibrated_command', calibration, afterAgain }
        case 'terminal_refused': {
          // DJ-3 `P_term`: the kernel judges the refused `cmd2` beside the cited untouched control `C0`.
          core.onCounter?.(TERMINAL_COMMAND_CUSTODY_COUNTER)
          const { control: c0 } = settle
          const control = {
            create: c0.create.exchangeId,
            before: c0.before.exchangeId,
            after: c0.after.exchangeId,
          }
          return {
            kind: 'calibrated_command',
            calibration: { ...calibration, control },
            afterAgain,
          }
        }
        default:
          return assertNever(settle, 'CommandSettleCustody')
      }
    }
    case 'body_field': {
      const { fieldPath } = target
      const after = readback.kind === 'json' ? readCodecPath(readback, fieldPath) : null
      if (after?.ok !== true) return { kind: 'request_path', path: fieldPath }
      const leaf = uniqueProbeValueLeaf(claim.probe.requestBody ?? '', after.leaf)
      if (leaf.kind === 'unique') return { kind: 'request_path', path: leaf.path }
      // F2c: a urlencoded form body (`children[<pk>][archived]=true`) names the field at its one flat form key.
      const form = uniqueFormProbeFieldPath(claim.probe, after.leaf)
      return { kind: 'request_path', path: form ?? fieldPath }
    }
    default:
      return assertNever(intent, 'ProbeIntentCustody')
  }
}

/**
 * F2c: the ONE urlencoded form parameter of `probe`'s body carrying `afterLeaf`'s text (`children[<pk>][archived]=true`
 * for `true`, `children[<pk>][price]=137` for `137`), as the flat form-key path the kernel reads a form intent at. The
 * body is read only through the kernel's own codecs (`probeBodyCodecOf`, `decodeUrlencodedPlane`); `null`: no
 * urlencoded body, an unreadable plane, a `null` leaf, or no / several parameters (a value smuggled as a key or a
 * repeated key counts) carrying it. The kernel re-judges the path against the sealed body (never coerced).
 */
export function uniqueFormProbeFieldPath(
  probe: RecordedProveExchange,
  afterLeaf: CodecLeaf,
): CodecPath | null {
  if (afterLeaf.kind === 'null' || probe.requestBody == null) return null
  const codec = probeBodyCodecOf(headerCI(probe.requestHeaders, 'content-type'))
  if (codec?.kind !== 'form_urlencoded') return null
  const plane = decodeUrlencodedPlane(probe.requestBody, 'form')
  if (plane.kind !== 'pairs') return null
  const needle = String(afterLeaf.value)
  const hits = plane.pairs.filter(([k, v]) => v === needle || k === needle)
  const [only] = hits
  if (only === undefined || hits.length > 1 || only[0] === needle) return null
  const key = only[0].toLowerCase()
  if (plane.pairs.filter(([k]) => k.toLowerCase() === key).length > 1) return null
  return [{ kind: 'key', key: only[0] }]
}

/**
 * Gap 2A W0a2 (H2): a negative control cited BEFORE the probe (CONTROL_FIRST) is witnessed by the owner's later re-read
 * of the baseline request, strictly between the last such control and the probe; else
 * `post_control_re_read_missing`. A refused (`4xx`) control is named and never an other write, so without that re-read
 * nothing records that it left the target as the baseline read it. Post-probe controls need none (`null`).
 */
export function postControlReReadMiss(
  exchanges: readonly RecordedProveExchange[],
  claim: Pick<SmallDomainClaim, 'probe' | 'baseline'>,
  controls: readonly RecordedProveExchange[],
): 'post_control_re_read_missing' | null {
  const first = controls.filter(c => c.seq < claim.probe.seq).map(c => c.seq)
  if (first.length === 0) return null
  const last = Math.max(...first)
  const reRead = latestRecorded(
    exchanges,
    e =>
      e.actorPersona === claim.baseline.actorPersona &&
      e.seq > last &&
      e.seq < claim.probe.seq &&
      sameRequest(e, claim.baseline),
  )
  return reRead === undefined ? 'post_control_re_read_missing' : null
}

/** The markup-declared closed domain of an HTML control as a kernel field domain (`null`: `unbounded_text`). */
function closedFieldDomainOf(d: ControlDomain): SmallFieldDomain | null {
  switch (d.kind) {
    case 'select_options':
    case 'radio_options':
      return { kind: 'enum', members: [...new Set(d.options.filter(o => o.length > 0))] }
    case 'checkbox_boolean':
      return { kind: 'boolean' }
    case 'unbounded_text':
      return null
    default: {
      const unreachable: never = d
      throw new TypeError(`unknown control domain ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The K6 target (module doc): on three HTML owner pages the first closed-domain control of the kernel's form delta
 * (both sides read; the kernel re-judges every other changed control and the re-read), else the JSON selection. With
 * no such control, a changed position read on one side only or ambiguous (a colliding `(method, action)`, a form whose
 * `action` nonce re-keys it between reads) is `ambiguous_form_control`; nothing else is `no_field_changed`.
 */
function smallDomainTargetOf(
  baseline: CodecDocument,
  readback: CodecDocument,
  reRead: CodecDocument,
  json: {
    readonly probe: RecordedProveExchange
    readonly postReads: readonly CodecDocument[]
    readonly calibrated: CommandCalibrationOracle
  },
): SmallDomainTargetResult {
  if (baseline.kind !== 'html_form' || readback.kind !== 'html_form' || reRead.kind !== 'html_form')
    return selectMultiLeafJsonTarget(
      baseline,
      readback,
      reRead,
      json.probe,
      json.postReads,
      json.calibrated,
    )
  const delta = computeSmallDomainDelta(baseline, readback)
  const [first] = delta.flatMap(c => {
    if (c.before?.kind !== 'value' || c.after?.kind !== 'value') return []
    const domain = closedFieldDomainOf(c.after.domain)
    return domain === null ? [] : [{ kind: 'field', fieldPath: c.path, domain } as const]
  })
  if (first !== undefined) return { ok: true, target: first }
  // No closed control read on both sides changed: an undecidable change (a colliding / re-keyed form) is named.
  const undecidable = delta.some(c =>
    [c.before, c.after].some(r => r === null || r.kind === 'ambiguous'),
  )
  return { ok: false, reason: undecidable ? 'ambiguous_form_control' : 'no_field_changed' }
}

/** The controls and ledger the settlement's producers armed after the plan held. */
export interface SmallDomainArmedControls {
  /** The cited create: the claim's own, or (PGT5-K6, a pre-seeded entity) the host seed's prior-run create. */
  readonly create: string
  readonly entityPath: CodecPath
  readonly anon: string
  /** CC-R4 Item 3: the bare `peer_denied`, or `canonical_op_denied` citing the peer's capability twin. */
  readonly outsider: ThirdTenantControlPlan
  readonly ledger: readonly RawFactExchangeInput[]
  /** Every other host-recorded non-read exchange of the ledger (a floor: the sealer unions every poisoning write). */
  readonly otherWrites: readonly string[]
}

/**
 * The boundary a planned round settles across: the plan's outranked peer, or (cross-tenant) the settlement's custody
 * (the owner's tenancy, the run-wide grant provenance and the entity's own tenant), armed after the plan held.
 */
export type SmallDomainBoundary =
  | Extract<SmallDomainPlan['custody'], { readonly kind: 'outranked_peer' }>
  | {
      readonly kind: 'cross_tenant'
      readonly custody: CrossTenantSmallDomainCustody
      readonly origin: SmallDomainEntityOrigin
    }

/** A cross-tenant entity's origin: a served (or host seed) create, or the owner's host `db_plant_custody` row. */
export type SmallDomainEntityOrigin =
  | { readonly kind: 'served_create' }
  | {
      readonly kind: 'host_planted'
      readonly row: PlantedCrossTenantSmallDomainRequest['plantedRow']
    }

/** Assembles the id-addressed request (pure): every arm a recorded exchange id, the target host-derived. */
export function buildSmallDomainTransitionRequest(
  plan: SmallDomainPlan,
  armed: SmallDomainArmedControls,
  boundary: SmallDomainBoundary,
): SmallDomainTransitionRequest {
  const { claim } = plan
  const base = {
    family: 'small_domain_transition',
    ledger: armed.ledger,
    premises: [],
    probe: claim.probe.exchangeId,
    effect: smallDomainEffectOf(plan, armed),
  } as const
  switch (boundary.kind) {
    case 'cross_tenant':
      return boundary.origin.kind === 'host_planted'
        ? { ...base, crossTenant: boundary.custody, plantedRow: boundary.origin.row }
        : { ...base, crossTenant: boundary.custody }
    case 'outranked_peer': {
      const peer = boundary.peer.exchangeId
      return {
        ...base,
        control: { kind: 'role_denied', ctrl: peer, tenancy: 'same_tenant' },
        entitlement: {
          kind: 'outranked_peer_denied',
          victim: armed.create,
          victimTenancy: 'same_tenant',
          peer: { kind: 'bound_denial', ctrl: peer },
          peerTenancy: 'same_tenant',
          peerRole: 'outranks_actor',
          actorScopeTwinDenial: boundary.scopeTwin.exchangeId,
        },
      }
    }
    default: {
      const unreachable: never = boundary
      throw new TypeError(`unknown small-domain custody ${JSON.stringify(unreachable)}`)
    }
  }
}

function smallDomainEffectOf(
  plan: SmallDomainPlan,
  armed: SmallDomainArmedControls,
): SmallDomainTransitionRequest['effect'] {
  const { claim } = plan
  // A rehome move's cited arms (the prober's container create) and a canonical outsider's capability twin are named,
  // never the window floor (the sealer's rule).
  const { outsider } = armed
  const twin = outsider.kind === 'canonical_op_denied' ? [outsider.peerOwn] : []
  const cited = new Set([
    ...(plan.target.kind === 'rehome' ? targetLinkArms(plan.target) : []),
    ...twin,
  ])
  return {
    kind: 'small_domain_transition',
    create: armed.create,
    entityPath: armed.entityPath,
    target: plan.target,
    ownerBefore: claim.baseline.exchangeId,
    stability: { kind: 're_read', arm: plan.reRead.exchangeId },
    ownerAfter: claim.readback.exchangeId,
    probeField: plan.probeField,
    anonControl: armed.anon,
    outsiderControl: outsider.exchangeId,
    outsiderTenancy: outsider.tenancy,
    ...(outsider.kind === 'canonical_op_denied' ? { outsiderPeerOwn: outsider.peerOwn } : {}),
    otherWrites: armed.otherWrites.filter(id => !cited.has(id)),
  }
}
