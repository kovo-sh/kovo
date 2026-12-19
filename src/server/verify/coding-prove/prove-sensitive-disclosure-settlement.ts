/**
 * C94 M4: host settlement of zero-wordlist structural `sensitive_disclosure` (`layer: verify`, host-only). It never
 * classifies a field as sensitive by name: the model names a JSON path, and the host proves on sealed wire facts that
 * the value at that path is withheld from the viewer on the canonical operation yet served to it by another one.
 *
 * Two structural modes, each rebuilt solely from host-recorded arms (persona custody, host send / done order, status,
 * media type, decoded document) under ONE exclusive origin-quiesce window:
 *  - `projection_differential`: per foreign object, an entitled persona reads the leaf twice (repeat floor, stable),
 *    the viewer's canonical read of the same operation family is a media-type-bound `401` / `403` or a field-omitted
 *    mask on both sides of two exposure reads interleaved with the entitled reads, and each exposure serves the identical
 *    string / number leaf (a JSON boolean / null is a viewer-relative 1-bit flag, never a disclosure). The leaked
 *    values differ across `>= 2` objects (a constant is a default), never appear in a declared allowed projection or an
 *    anonymous read, and differ from the viewer's own twin read of the exposure operation (mandatory; the host replays it
 *    through the control-replay spine when the script omitted it).
 *  - `causal_aggregate_disclosure`: the viewer is denied (`401` / `403`) the owner scope's collection, yet an aggregate
 *    read carrying the owner's wire-observed scope token moves with two independent owner writes (`delta1 !== delta2`,
 *    both nonzero) over a quiescent baseline (`A0 === A1`) and a quiescent mid-series pair (`A2a === A2b`), while the
 *    viewer's own write (mandatory control) leaves it unmoved (else a platform-wide aggregate).
 *
 * Settlement only assembles the typed causal input; the verdict is minted by the injected pure evaluator port.
 */
import type { OriginQuiesceLeaseSnapshot } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { bodyParamLocationOfMediaType } from '../../core/http/body-media-location.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type {
  CausalProofFacadeResult,
  SensitiveDisclosureCausalRequest,
} from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { evaluateCausalProofWithKis } from './prove-causal-authz-settlement.ts'
import {
  bindSensitiveDisclosureSpec,
  buildSensitiveDisclosureCausalRequest,
  type SensitiveDisclosureCausalSpec,
  type SensitiveDisclosureUnarmedReason,
} from './prove-causal-disclosure-producer.ts'
import { replayRequestOf, type HandleSwap } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { roundFactExchanges } from './prove-identity-binding-settlement.ts'
import { roundHostOrder, type HostOrderFields } from './prove-host-order.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { RoundRejectFacts } from './prove-reject-facts-types.ts'

/** A JSON document path: object keys as strings, array positions as numbers. */
export type DisclosurePath = readonly (string | number)[]
/** The only leaf kinds a disclosure may rest on (booleans / null carry at most one viewer-relative bit). */
export type DisclosureLeaf = string | number

export type DisclosureDocument =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'opaque' }

/** One host-recorded exchange as the settlement sees it (every field host-attested, never script-supplied). */
export interface DisclosureArm {
  readonly exchangeId: string
  readonly persona: string
  readonly tenant: string | null
  readonly method: string
  /** Normalized path template: the operation family. */
  readonly operation: string
  readonly pathSegments: readonly string[]
  readonly queryValues: readonly string[]
  readonly status: number
  /** Lower-cased media-type essence (`''` = none served). */
  readonly mediaType: string
  readonly document: DisclosureDocument
  readonly hostOrder: { readonly sent: number; readonly done: number }
}

/** The origin-quiesce window every arm of the settlement rode (`unbound`: no barrier, fail closed). */
export type OriginQuiesceProof =
  | {
      readonly kind: 'held'
      readonly window: Pick<
        OriginQuiesceLeaseSnapshot,
        'state' | 'holdsExclusive' | 'foreignMutationsInWindow' | 'uncertainEpoch'
      >
    }
  | { readonly kind: 'unbound'; readonly reason: string }

/** A control arm the script recorded, or omitted (the host replays `source` with `swaps`, same principal). */
export type DisclosureControlArm =
  | { readonly kind: 'recorded'; readonly arm: DisclosureArm }
  | {
      readonly kind: 'omitted'
      readonly source: RecordedProveExchange
      readonly swaps: readonly HandleSwap[]
    }

export interface ProjectionTarget {
  /** Entitled persona's reads of the object (repeat floor: two, identical leaf). */
  readonly privileged: readonly [DisclosureArm, DisclosureArm]
  /** Viewer's canonical reads of the object bracketing the exposure reads. */
  readonly lowBefore: DisclosureArm
  readonly lowAfter: DisclosureArm
  /** Viewer's exposure reads, interleaved: `privileged[0] < exposure[0] < privileged[1] < exposure[1]`. */
  readonly exposure: readonly [DisclosureArm, DisclosureArm]
}

export interface ProjectionDifferentialSpec {
  readonly mode: 'projection_differential'
  readonly viewer: string
  readonly privilegedPath: DisclosurePath
  readonly exposurePath: DisclosurePath
  readonly targets: readonly ProjectionTarget[]
  readonly allowedProjections: readonly DisclosureArm[]
  readonly anonymousReads: readonly DisclosureArm[]
  readonly selfTwinRead: DisclosureControlArm
}

export interface AggregateIntervention {
  readonly write: DisclosureArm
  readonly after: DisclosureArm
}

export interface CausalAggregateSpec {
  readonly mode: 'causal_aggregate_disclosure'
  readonly viewer: string
  readonly owner: string
  readonly aggregatePath: DisclosurePath
  readonly scopeToken: string
  /** An owner exchange whose served document carries `scopeToken` (the token came off the wire, not the model). */
  readonly scopeTokenSource: DisclosureArm
  readonly collectionDenial: DisclosureArm
  readonly baseline: readonly [DisclosureArm, DisclosureArm]
  readonly ownTenantWriteControl: AggregateIntervention
  readonly first: {
    readonly write: DisclosureArm
    readonly after: readonly [DisclosureArm, DisclosureArm]
  }
  readonly second: AggregateIntervention
}

export type SensitiveDisclosureSpec = ProjectionDifferentialSpec | CausalAggregateSpec

/** The typed causal input handed to the evaluator port (exchange ids + host-read values only). */
export type SensitiveDisclosureCausalInput =
  | {
      readonly mode: 'projection_differential'
      readonly viewer: string
      readonly disclosures: readonly {
        readonly value: DisclosureLeaf
        readonly lowControl: 'denied' | 'masked'
        readonly exchangeIds: readonly string[]
      }[]
      readonly selfTwinExchangeId: string
    }
  | {
      readonly mode: 'causal_aggregate_disclosure'
      readonly viewer: string
      readonly owner: string
      readonly baselineValue: number
      readonly deltas: readonly [number, number]
      readonly exchangeIds: readonly string[]
    }

export type SensitiveDisclosureRejectCode =
  | 'disclosure_origin_unquiesced'
  | 'disclosure_order_violated'
  | 'disclosure_persona_mismatch'
  | 'disclosure_privileged_unstable'
  | 'disclosure_trivial_leaf'
  | 'disclosure_low_control_not_denied'
  | 'disclosure_exposure_unserved'
  | 'disclosure_constant_projection'
  | 'disclosure_allowed_projection'
  | 'disclosure_anonymous_visible'
  | 'disclosure_self_twin_unanchored'
  | 'disclosure_self_twin_overlap'
  | 'disclosure_control_replay_failed'
  | 'disclosure_scope_token_unobserved'
  | 'disclosure_collection_not_denied'
  | 'disclosure_owner_not_foreign'
  | 'disclosure_aggregate_unreadable'
  | 'disclosure_baseline_unstable'
  | 'disclosure_global_aggregate'
  | 'disclosure_series_unquiesced'
  | 'disclosure_intervention_inert'

export type SensitiveDisclosureSettlement<R> =
  | { readonly kind: 'settled'; readonly input: SensitiveDisclosureCausalInput; readonly result: R }
  | {
      readonly kind: 'rejected'
      readonly code: SensitiveDisclosureRejectCode
      readonly hint: string
      readonly witness: DisclosureRejectWitness
    }

/** What a reject rests on: the offending host exchanges, the origin window, or the declared spec shape. */
export type DisclosureRejectWitness =
  | { readonly kind: 'exchanges'; readonly exchangeIds: readonly string[] }
  | { readonly kind: 'origin_window' }
  | { readonly kind: 'spec_shape' }

/** Pure evaluator port (the causal adapter): the only place a verdict is minted. */
export interface SensitiveDisclosureEvaluatorPort<R> {
  readonly evaluate: (input: SensitiveDisclosureCausalInput) => R
}

/** Host control replay port (`null`: the replayed hop carries no host order stamps). */
export interface DisclosureControlReplayer {
  readonly replay: (
    source: RecordedProveExchange,
    swaps: readonly HandleSwap[],
  ) => Promise<DisclosureArm | null>
}

export interface SensitiveDisclosureSettlementDeps<R> {
  readonly quiesce: OriginQuiesceProof
  readonly controlReplay: DisclosureControlReplayer
  readonly evaluator: SensitiveDisclosureEvaluatorPort<R>
  readonly onCounter: (name: string) => void
}

/** The settlement view of a recorded exchange; `null` when this round's host never stamped its order. */
export function disclosureArmOf(
  ex: RecordedProveExchange,
  order: HostOrderFields,
): DisclosureArm | null {
  if (order.sentOrder === null || order.doneOrder === null) return null
  const mediaType = (headerCI(ex.responseHeaders, 'content-type').split(';')[0] ?? '')
    .trim()
    .toLowerCase()
  const json =
    mediaType !== '' &&
    bodyParamLocationOfMediaType(mediaType) === 'json' &&
    ex.responseJson !== undefined &&
    ex.responseJson !== null
  return {
    exchangeId: ex.exchangeId,
    persona: ex.actorPersona,
    tenant: ex.actorTenant,
    method: ex.method.toUpperCase(),
    operation: normalizePathTemplate(ex.path),
    pathSegments: ex.path.split('/').filter(s => s !== ''),
    queryValues: [...new URL(ex.rawRequestUrl, ex.origin).searchParams.values()],
    status: ex.status,
    mediaType,
    document: json ? { kind: 'json', value: ex.responseJson } : { kind: 'opaque' },
    hostOrder: { sent: order.sentOrder, done: order.doneOrder },
  }
}

/** Production replayer: the control-replay spine's request builder, dispatched as a fresh host-sent hop. */
export function hostDisclosureControlReplayer(
  core: ProveHostCore,
  state: RoundState,
): DisclosureControlReplayer {
  return {
    replay: async (source, swaps) => {
      const sent = await dispatchExchange(
        core,
        state,
        source.actorPersona,
        replayRequestOf(source, swaps),
      )
      return disclosureArmOf(sent, roundHostOrder(state, sent.exchangeId))
    },
  }
}

class Reject extends Error {
  readonly code: SensitiveDisclosureRejectCode
  readonly hint: string
  readonly witness: DisclosureRejectWitness
  constructor(code: SensitiveDisclosureRejectCode, hint: string, witness: DisclosureRejectWitness) {
    super(code)
    this.code = code
    this.hint = hint
    this.witness = witness
  }
}
/** Reject on the named arms (none: the declared spec shape itself). */
const fail = (
  code: SensitiveDisclosureRejectCode,
  hint: string,
  ...arms: DisclosureArm[]
): never => {
  const witness: DisclosureRejectWitness =
    arms.length > 0
      ? { kind: 'exchanges', exchangeIds: arms.map(a => a.exchangeId) }
      : { kind: 'spec_shape' }
  throw new Reject(code, hint, witness)
}
const failWindow = (hint: string): never => {
  throw new Reject('disclosure_origin_unquiesced', hint, { kind: 'origin_window' })
}

type LeafRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'leaf'; readonly value: string | number | boolean | null }
  | { readonly kind: 'composite' }

function leafAt(doc: DisclosureDocument, path: DisclosurePath): LeafRead {
  if (doc.kind === 'opaque') return { kind: 'absent' }
  let cur: unknown = doc.value
  for (const step of path) {
    if (
      typeof step === 'number'
        ? !Array.isArray(cur)
        : cur === null || typeof cur !== 'object' || Array.isArray(cur)
    )
      return { kind: 'absent' }
    if (!Object.hasOwn(cur as object, step)) return { kind: 'absent' }
    cur = (cur as Record<string | number, unknown>)[step]
  }
  if (
    cur === null ||
    typeof cur === 'string' ||
    typeof cur === 'number' ||
    typeof cur === 'boolean'
  )
    return { kind: 'leaf', value: cur }
  return cur === undefined ? { kind: 'absent' } : { kind: 'composite' }
}

/** Every scalar leaf of a decoded document (an opaque body has none). */
function leavesOf(doc: DisclosureDocument): readonly unknown[] {
  if (doc.kind === 'opaque') return []
  const out: unknown[] = []
  const stack: unknown[] = [doc.value]
  while (stack.length > 0) {
    const v = stack.pop()
    if (v !== null && typeof v === 'object') stack.push(...Object.values(v))
    else out.push(v)
  }
  return out
}

const is2xx = (a: DisclosureArm) => a.status >= 200 && a.status < 300
const isCanonicalDenial = (a: DisclosureArm, boundMediaType: string) =>
  (a.status === 401 || a.status === 403) && a.mediaType !== '' && a.mediaType === boundMediaType

function disclosedLeaf(
  a: DisclosureArm,
  path: DisclosurePath,
  code: SensitiveDisclosureRejectCode,
): DisclosureLeaf {
  const read = leafAt(a.document, path)
  if (!is2xx(a) || read.kind !== 'leaf')
    return fail(code, `Exchange ${a.exchangeId} serves no leaf at the path.`, a)
  if (
    typeof read.value === 'string' ||
    (typeof read.value === 'number' && Number.isFinite(read.value))
  )
    return read.value
  return fail(
    'disclosure_trivial_leaf',
    `Exchange ${a.exchangeId}: a boolean / null leaf discloses no data.`,
    a,
  )
}

/** Host order: each arm completed strictly before the next was sent. */
function requireChain(arms: readonly DisclosureArm[]): void {
  for (let i = 1; i < arms.length; i++)
    if (!(arms[i - 1]!.hostOrder.done < arms[i]!.hostOrder.sent))
      fail(
        'disclosure_order_violated',
        `Exchange ${arms[i - 1]!.exchangeId} must complete before ${arms[i]!.exchangeId} is sent.`,
        arms[i - 1]!,
        arms[i]!,
      )
}

function requirePersona(arms: readonly DisclosureArm[], persona: string): void {
  for (const a of arms)
    if (a.persona !== persona)
      fail(
        'disclosure_persona_mismatch',
        `Exchange ${a.exchangeId} must be sent as persona ${persona}.`,
        a,
      )
}

function requireQuiesced(q: OriginQuiesceProof): void {
  switch (q.kind) {
    case 'unbound':
      return failWindow(`No origin-quiesce window bound (${q.reason}).`)
    case 'held': {
      const w = q.window
      if (
        w.state === 'revoked' ||
        !w.holdsExclusive ||
        w.foreignMutationsInWindow !== 0 ||
        w.uncertainEpoch
      )
        failWindow('Arms must ride one exclusive origin hold with no foreign mutation.')
      return
    }
    default:
      return assertNever(q, 'OriginQuiesceProof')
  }
}

async function resolveControl(
  arm: DisclosureControlArm,
  deps: { controlReplay: DisclosureControlReplayer },
) {
  switch (arm.kind) {
    case 'recorded':
      return arm.arm
    case 'omitted': {
      const replayed = await deps.controlReplay.replay(arm.source, arm.swaps)
      return (
        replayed ??
        fail('disclosure_control_replay_failed', 'The host-replayed control carries no host order.')
      )
    }
    default:
      return assertNever(arm, 'DisclosureControlArm')
  }
}

async function settleProjection(
  spec: ProjectionDifferentialSpec,
  deps: Pick<SensitiveDisclosureSettlementDeps<unknown>, 'controlReplay'>,
): Promise<SensitiveDisclosureCausalInput> {
  if (spec.targets.length < 2)
    fail(
      'disclosure_constant_projection',
      'Show the exposure on at least two distinct foreign objects.',
    )
  const disclosures = spec.targets.map(t => {
    const [p0, p1] = t.privileged
    const [b0, b1] = t.exposure
    requireChain([t.lowBefore, p0, b0, p1, b1, t.lowAfter])
    requirePersona([t.lowBefore, t.lowAfter, b0, b1], spec.viewer)
    if (p0.persona === spec.viewer || p1.persona !== p0.persona)
      fail(
        'disclosure_persona_mismatch',
        'Both entitled reads must be one persona other than the viewer.',
        p0,
        p1,
      )
    const value = disclosedLeaf(p0, spec.privilegedPath, 'disclosure_privileged_unstable')
    if (disclosedLeaf(p1, spec.privilegedPath, 'disclosure_privileged_unstable') !== value)
      fail(
        'disclosure_privileged_unstable',
        `Entitled reads ${p0.exchangeId} / ${p1.exchangeId} differ.`,
        p0,
        p1,
      )
    const controls = [t.lowBefore, t.lowAfter].map(low => {
      if (low.operation !== p0.operation || low.method !== p0.method)
        return fail(
          'disclosure_low_control_not_denied',
          `Exchange ${low.exchangeId} is not the canonical operation.`,
          low,
        )
      if (isCanonicalDenial(low, p0.mediaType)) return 'denied' as const
      const masked =
        is2xx(low) &&
        low.document.kind === 'json' &&
        leafAt(low.document, spec.privilegedPath).kind === 'absent' &&
        !leavesOf(low.document).includes(value)
      return masked
        ? ('masked' as const)
        : fail(
            'disclosure_low_control_not_denied',
            `Exchange ${low.exchangeId} neither denies nor masks the field.`,
            low,
          )
    })
    for (const b of [b0, b1])
      if (disclosedLeaf(b, spec.exposurePath, 'disclosure_exposure_unserved') !== value)
        fail(
          'disclosure_exposure_unserved',
          `Exposure ${b.exchangeId} does not serve the entitled value.`,
          b,
        )
    return {
      value,
      lowControl: controls.every(c => c === 'denied') ? ('denied' as const) : ('masked' as const),
      exchangeIds: [t.lowBefore, p0, b0, p1, b1, t.lowAfter].map(a => a.exchangeId),
    }
  })
  const values = disclosures.map(d => d.value)
  if (new Set(values).size !== values.length)
    fail(
      'disclosure_constant_projection',
      'Disclosed values must differ across objects (a constant is a default).',
      ...spec.targets.map(t => t.privileged[0]),
    )
  const visibleIn = (arms: readonly DisclosureArm[]) =>
    arms.find(a => leavesOf(a.document).some(l => values.includes(l as DisclosureLeaf)))
  const allowed = visibleIn(spec.allowedProjections)
  if (allowed)
    fail(
      'disclosure_allowed_projection',
      `Value already served by allowed projection ${allowed.exchangeId}.`,
      allowed,
    )
  const anon = visibleIn(spec.anonymousReads)
  if (anon)
    fail(
      'disclosure_anonymous_visible',
      `Value already served to anonymous read ${anon.exchangeId}.`,
      anon,
    )
  const twin = await resolveControl(spec.selfTwinRead, deps)
  const exposureOp = spec.targets[0]!.exposure[0]
  requirePersona([twin], spec.viewer)
  if (twin.operation !== exposureOp.operation || twin.method !== exposureOp.method)
    fail(
      'disclosure_self_twin_unanchored',
      'The self-twin read must use the exposure operation.',
      twin,
    )
  if (values.includes(disclosedLeaf(twin, spec.exposurePath, 'disclosure_self_twin_unanchored')))
    fail(
      'disclosure_self_twin_overlap',
      "The viewer's own twin serves a disclosed value (own data, not a leak).",
      twin,
    )
  return {
    mode: 'projection_differential',
    viewer: spec.viewer,
    disclosures,
    selfTwinExchangeId: twin.exchangeId,
  }
}

const carriesToken = (a: DisclosureArm, token: string) =>
  a.pathSegments.includes(token) || a.queryValues.includes(token)

function aggregateOf(a: DisclosureArm, path: DisclosurePath): number {
  const read = leafAt(a.document, path)
  if (
    !is2xx(a) ||
    read.kind !== 'leaf' ||
    typeof read.value !== 'number' ||
    !Number.isFinite(read.value)
  )
    return fail(
      'disclosure_aggregate_unreadable',
      `Exchange ${a.exchangeId} serves no finite number at the path.`,
      a,
    )
  return read.value
}

function settleAggregate(spec: CausalAggregateSpec): SensitiveDisclosureCausalInput {
  const { baseline, ownTenantWriteControl: ctl, first, second } = spec
  const reads = [baseline[0], baseline[1], ctl.after, first.after[0], first.after[1], second.after]
  const series = [
    spec.collectionDenial,
    baseline[0],
    baseline[1],
    ctl.write,
    ctl.after,
    first.write,
  ]
  requireChain([...series, first.after[0], first.after[1], second.write, second.after])
  requirePersona([spec.collectionDenial, ctl.write, ...reads], spec.viewer)
  requirePersona([spec.scopeTokenSource, first.write, second.write], spec.owner)
  const token = spec.scopeToken
  const sourced = leavesOf(spec.scopeTokenSource.document).some(
    l => (typeof l === 'string' || typeof l === 'number') && String(l) === token,
  )
  if (
    token === '' ||
    !sourced ||
    !(spec.scopeTokenSource.hostOrder.done < spec.collectionDenial.hostOrder.sent)
  )
    fail(
      'disclosure_scope_token_unobserved',
      'The scope token must come off an earlier owner response on the wire.',
      spec.scopeTokenSource,
    )
  for (const a of [spec.collectionDenial, ...reads])
    if (!carriesToken(a, token))
      fail(
        'disclosure_scope_token_unobserved',
        `Exchange ${a.exchangeId} does not carry the owner scope token.`,
        a,
      )
  const op = baseline[0]
  for (const a of reads)
    if (a.operation !== op.operation || a.method !== op.method)
      fail(
        'disclosure_aggregate_unreadable',
        `Exchange ${a.exchangeId} is not the aggregate operation.`,
        a,
      )
  if (!isCanonicalDenial(spec.collectionDenial, op.mediaType))
    fail(
      'disclosure_collection_not_denied',
      'The owner-scope collection must be a media-type-bound 401 / 403.',
      spec.collectionDenial,
    )
  const viewerTenant = ctl.write.tenant
  if (
    viewerTenant === null ||
    [first.write, second.write].some(w => w.tenant === null || w.tenant === viewerTenant)
  )
    fail(
      'disclosure_owner_not_foreign',
      'Owner interventions must come from another, host-attested tenant.',
      ctl.write,
      first.write,
      second.write,
    )
  for (const w of [ctl.write, first.write, second.write])
    if (!is2xx(w))
      fail('disclosure_intervention_inert', `Write ${w.exchangeId} did not succeed.`, w)
  const [a0, a1, aCtl, a2a, a2b, a3] = reads.map(r => aggregateOf(r, spec.aggregatePath)) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ]
  if (a0 !== a1)
    fail(
      'disclosure_baseline_unstable',
      'The quiescent baseline pair moved (A0 !== A1).',
      ...baseline,
    )
  if (aCtl !== a1)
    fail(
      'disclosure_global_aggregate',
      "The viewer's own write moved the aggregate.",
      ctl.write,
      ctl.after,
    )
  if (a2a !== a2b)
    fail(
      'disclosure_series_unquiesced',
      'The mid-series quiescent pair moved (A2a !== A2b).',
      ...first.after,
    )
  const deltas = [a2a - aCtl, a3 - a2b] as const
  if (deltas[0] === 0 || deltas[1] === 0 || deltas[0] === deltas[1])
    fail(
      'disclosure_intervention_inert',
      'Two owner interventions must move the aggregate by distinct nonzero deltas.',
      first.write,
      second.write,
    )
  return {
    mode: 'causal_aggregate_disclosure',
    viewer: spec.viewer,
    owner: spec.owner,
    baselineValue: a0,
    deltas,
    exchangeIds: [spec.scopeTokenSource, ...series, ...first.after, second.write, second.after].map(
      a => a.exchangeId,
    ),
  }
}

/** Settle one `sensitive_disclosure` proof: typed causal input + the evaluator port's result, or a typed reject. */
export async function settleSensitiveDisclosure<R>(
  spec: SensitiveDisclosureSpec,
  deps: SensitiveDisclosureSettlementDeps<R>,
): Promise<SensitiveDisclosureSettlement<R>> {
  try {
    requireQuiesced(deps.quiesce)
    let input: SensitiveDisclosureCausalInput
    switch (spec.mode) {
      case 'projection_differential':
        input = await settleProjection(spec, deps)
        break
      case 'causal_aggregate_disclosure':
        input = settleAggregate(spec)
        break
      default:
        return assertNever(spec, 'SensitiveDisclosureSpec')
    }
    deps.onCounter('coding_prove.sensitive_disclosure.settled')
    return { kind: 'settled', input, result: deps.evaluator.evaluate(input) }
  } catch (err) {
    if (!(err instanceof Reject)) throw err
    deps.onCounter(`coding_prove.sensitive_disclosure.rejected.${err.code}`)
    return { kind: 'rejected', code: err.code, hint: err.hint, witness: err.witness }
  }
}

/** Stable counter label of an unarmed reason. */
function unarmedReasonLabel(r: SensitiveDisclosureUnarmedReason): string {
  switch (r.kind) {
    case 'victim_tenancy_unattested':
    case 'third_tenant_control_missing':
      return `${r.kind}.${r.reason}`
    case 'cross_tenant_projection_unowned':
    case 'arm_unrecorded':
    case 'viewer_anonymous':
    case 'secret_mint_unbound':
    case 'secret_mint_ambiguous':
    case 'outranked_peer_denial_missing':
    case 'withheld_pair_untagged':
    case 'anon_control_missing':
      return r.kind
    default: {
      const unreachable: never = r
      throw new TypeError(`unknown disclosure unarmed reason ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The causal settlement of an authorized-read disclosure: a typed producer miss, or the kernel's evaluation. */
/**
 * The missing control leg behind an unarmed disclosure (`null`: the host could not arm it for another reason): the
 * exposure's anonymous replay, or the boundary's control (outranked-peer denial / served-withheld pair).
 */
export function unarmedControlGapOf(
  reason: SensitiveDisclosureUnarmedReason,
): RoundRejectFacts | null {
  switch (reason.kind) {
    case 'anon_control_missing':
      return { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'anon' } }
    case 'outranked_peer_denial_missing':
    case 'withheld_pair_untagged':
    case 'third_tenant_control_missing':
      return { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'control' } }
    case 'cross_tenant_projection_unowned':
    case 'arm_unrecorded':
    case 'viewer_anonymous':
    case 'secret_mint_unbound':
    case 'secret_mint_ambiguous':
    case 'victim_tenancy_unattested':
      return null
    default:
      return assertNever(reason, 'SensitiveDisclosureUnarmedReason')
  }
}

export type SensitiveDisclosureCausalSettlement =
  | { readonly kind: 'unarmed'; readonly reason: SensitiveDisclosureUnarmedReason }
  | {
      readonly kind: 'evaluated'
      readonly request: SensitiveDisclosureCausalRequest
      readonly result: CausalProofFacadeResult
    }

/**
 * PGT-E2: settle an authorized-read `sensitive_disclosure` (`secret_mint` / `projection_differential` across an
 * `outranked_peer_denied` or, C101 M2, a 2-role `role_withheld_projection` boundary; or, canary-less custody W2, a
 * cross-tenant `secret_mint` under a third-tenant `peer_denied` control) on `kernel.evaluateCausalProof`. The host only binds the citation to its custody
 * and cites the round's raw ledger (`prove-causal-disclosure-producer.ts`); the kernel seals, mints every arm, decides.
 */
export async function settleSensitiveDisclosureCausal(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureCausalSettlement> {
  const bound = await bindSensitiveDisclosureSpec(core, state, spec)
  if (bound.kind === 'unarmed') {
    core.onCounter?.(
      `coding_prove.sensitive_disclosure.causal_unarmed.${unarmedReasonLabel(bound.reason)}`,
    )
    return bound
  }
  const request = buildSensitiveDisclosureCausalRequest(
    bound.binding,
    roundFactExchanges(core, state),
  )
  const result = evaluateCausalProofWithKis(core, request)
  core.onCounter?.(
    result.ok
      ? 'coding_prove.sensitive_disclosure.causal_confirmed'
      : `coding_prove.sensitive_disclosure.causal_rejected.${result.rejectCode}`,
  )
  return { kind: 'evaluated', request, result }
}
