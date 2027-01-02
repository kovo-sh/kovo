/**
 * The ONE traversal of every recorded exchange arm of a Kernel-Input Snapshot, and the one total view of which kernel
 * input it carries. The sanitizer, its credential collector, the arm-identity stamper and the Tier 2 fact view all walk
 * a capsule through {@link mapKisArms}: a family whose arms are not mapped here is a `tsc` error, never a plane one of
 * them silently skips. Also the leaf JSON guards the capsule parse gates share. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  QueryDiffExchange,
  QueryDiffRound,
} from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  SqlCanaryDraw,
  SqlCanaryRound,
} from '../../kernel/causal/adapters/sql-canary-adapter.ts'
import type { StoredStep } from '../../kernel/causal/effects/observational-quotient-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { EnrollmentArm } from '../../kernel/oracles/cross-account-enrollment.ts'
import type { SealedHostBindingLedger } from '../../kernel/support/binding-ledger-types.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import type { KisConservationTwin } from './kis-conservation-capsule.ts'
import type { KisScenarioCapsule, KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import { type ArmSender, recordedSenderOf } from './kis-arm-sender.ts'
import { isRecordedCall } from './kis-recorded-call-capsules.ts'
import type { KisHostGapSnapshotV1 } from './kis-host-gap-capsule.ts'
import type {
  KernelInputSnapshotV1,
  KisCausalSnapshotV3,
  KisFact,
  KisHeaderContractInput,
  KisHeaderContractSnapshotV1,
  KisWireExchange,
} from './kernel-input-snapshot.ts'

export const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
export const isStr = (v: unknown): v is string => typeof v === 'string'
export const isStrList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr)

// ---- payload view ----

/** Which kernel input a capsule carries, with the capsule narrowed to that family (`exchange_facts`: its `facts` ARE it). */
export type KisPayload =
  | { readonly kind: 'host_gap'; readonly capsule: KisHostGapSnapshotV1 }
  | { readonly kind: 'causal'; readonly capsule: KisCausalSnapshotV3 }
  | { readonly kind: 'header_contract'; readonly capsule: KisHeaderContractSnapshotV1 }
  | { readonly kind: 'scenario'; readonly capsule: KisScenarioSnapshotV1 }
  | { readonly kind: 'exchange_facts' }

/** The pure, total discriminator of the persisted envelope (whose on-disk shape it never changes). */
export function kisPayloadOf(s: KernelInputSnapshotV1): KisPayload {
  if (s.custody !== undefined) return { kind: 'host_gap', capsule: s }
  if (s.causal !== undefined) return { kind: 'causal', capsule: s }
  if (s.headerContract !== undefined) return { kind: 'header_contract', capsule: s }
  if (s.scenario !== undefined) return { kind: 'scenario', capsule: s }
  return { kind: 'exchange_facts' }
}

// ---- arm walker ----

/** `round`: an arm of the judged round; `run_wide`: a prior exchange of the run sealed beside it (a possible grant). */
export type KisRawPlane = 'round' | 'run_wide'

/** One recorded exchange of a capsule, by the shape it is recorded in. */
export type KisArm =
  | { readonly kind: 'fact'; readonly arm: KisFact }
  | { readonly kind: 'raw'; readonly plane: KisRawPlane; readonly arm: RawFactExchangeInput }
  | { readonly kind: 'enrollment'; readonly arm: EnrollmentArm }
  | { readonly kind: 'wire'; readonly arm: KisWireExchange }
  | { readonly kind: 'query_diff'; readonly sender: ArmSender; readonly arm: QueryDiffExchange }

/** One rewrite per recorded shape. */
export interface KisArmMap {
  readonly fact: (f: KisFact) => KisFact
  readonly raw: <E extends RawFactExchangeInput>(e: E, plane: KisRawPlane) => E
  readonly enrollment: (e: EnrollmentArm) => EnrollmentArm
  readonly wire: (e: KisWireExchange) => KisWireExchange
  readonly queryDiff: (e: QueryDiffExchange, sender: ArmSender) => QueryDiffExchange
}

/** The capsule fields that hold arms. */
export interface KisArmHolder {
  readonly facts?: readonly KisFact[]
  readonly causal?: KisCausalProofInput
  readonly headerContract?: KisHeaderContractInput
  readonly scenario?: KisScenarioCapsule
}

function mapCausalArms(c: KisCausalProofInput, m: KisArmMap): KisCausalProofInput {
  const prior = <R extends { readonly priorRunExchanges: readonly RawFactExchangeInput[] }>(
    r: R,
  ): R => ({ ...r, priorRunExchanges: r.priorRunExchanges.map(e => m.raw(e, 'run_wide')) })
  const mapped = { ...c, ledger: c.ledger.map(e => m.raw(e, 'round')) }
  if ('runWide' in mapped && mapped.runWide !== undefined)
    return { ...mapped, runWide: prior(mapped.runWide) }
  if ('crossTenant' in mapped && mapped.crossTenant !== undefined) {
    const { crossTenant } = mapped
    return { ...mapped, crossTenant: { ...crossTenant, runWide: prior(crossTenant.runWide) } }
  }
  return mapped
}

function mapHeaderContractArms(h: KisHeaderContractInput, m: KisArmMap): KisHeaderContractInput {
  return h.mode === 'cors_credentialed_read'
    ? { ...h, victimRead: m.wire(h.victimRead), anonControl: m.wire(h.anonControl) }
    : {
        ...h,
        variantProbe: m.wire(h.variantProbe),
        benignControl: m.wire(h.benignControl),
        transcript: h.transcript.map(m.wire),
      }
}

function mapScenarioArms(c: KisScenarioCapsule, m: KisArmMap): KisScenarioCapsule {
  if (c.family === 'cross_account_enrollment')
    return {
      ...c,
      input: {
        ...c.input,
        transcript: c.input.transcript.map(m.enrollment),
      },
    }
  if (c.family === 'same_tenant_refused_then_done') {
    const transcript = c.input.transcript.map(e => m.raw(e, 'round'))
    return { ...c, input: { ...c.input, transcript } }
  }
  if (c.family === 'self_role_grant') {
    const transcript = c.input.transcript.map(e => m.raw(e, 'round'))
    return { ...c, input: { ...c.input, transcript } }
  }
  if (c.family === 'query_differential')
    return {
      ...c,
      input: mapQueryDiffExchanges(c.input, e =>
        m.queryDiff(e, recordedSenderOf(c.senders, e.exchangeId)),
      ),
    }
  if (c.family === 'field_scope_rls') {
    const exchanges = c.input.exchanges.map(e => m.raw(e, 'round'))
    return { ...c, input: { ...c.input, exchanges } }
  }
  if (isRecordedCall(c))
    return { ...c, input: { ...c.input, arms: c.input.arms.map(e => m.raw(e, 'round')) } }
  if (c.family !== 'economic_conservation') return assertNever(c, 'KisScenarioCapsule')
  const twin = <T extends KisConservationTwin>(t: T): T => ({
    ...t,
    before: m.wire(t.before),
    mutations: t.mutations.map(m.wire),
    after: m.wire(t.after),
    ...(t.afterConfirm === undefined ? {} : { afterConfirm: m.wire(t.afterConfirm) }),
    ...(t.binding?.kind === 'own_object'
      ? { binding: { ...t.binding, setup: m.wire(t.binding.setup) } }
      : {}),
  })
  const { serialTwin, concurrentBurst, transcript } = c.input
  return {
    ...c,
    input: {
      ...c.input,
      serialTwin: twin(serialTwin),
      concurrentBurst: twin(concurrentBurst),
      ...(transcript === undefined ? {} : { transcript: transcript.map(m.wire) }),
    },
  }
}

/** A canary round's control, then what it sent to break out (one read, or four writes), then a lower tier's own send. */
function mapSqlCanaryExchanges(
  round: SqlCanaryRound<QueryDiffExchange>,
  f: (e: QueryDiffExchange) => QueryDiffExchange,
): SqlCanaryRound<QueryDiffExchange> {
  const control = f(round.control)
  const draw = (d: SqlCanaryDraw<QueryDiffExchange>) => ({ ...d, exchange: f(d.exchange) })
  const lowerOf = ({ actor }: typeof round): typeof actor =>
    actor.actor === 'privileged' && actor.lower.kind === 'observed'
      ? { ...actor, lower: { ...actor.lower, exchange: f(actor.lower.exchange) } }
      : actor
  switch (round.mode) {
    case 'sql_canary_read':
      return { ...round, control, probe: f(round.probe), actor: lowerOf(round) }
    case 'sql_canary_write': {
      const [d1, d2, d3, d4] = round.draws
      const draws = [draw(d1), draw(d2), draw(d3), draw(d4)] as const
      return { ...round, control, draws, actor: lowerOf(round) }
    }
    default:
      return assertNever(round, 'SqlCanaryRound')
  }
}

/** The exchanges a canary round sent to break out: its one read, or its four writes. */
export function sqlCanaryAttacksOf(
  round: SqlCanaryRound<QueryDiffExchange>,
): readonly QueryDiffExchange[] {
  switch (round.mode) {
    case 'sql_canary_read':
      return [round.probe]
    case 'sql_canary_write':
      return round.draws.map(d => d.exchange)
    default:
      return assertNever(round, 'SqlCanaryRound')
  }
}

/** `round` with every recorded exchange mapped through `f`, in window order. */
export function mapQueryDiffExchanges(
  round: QueryDiffRound,
  f: (e: QueryDiffExchange) => QueryDiffExchange,
): QueryDiffRound {
  if ('arms' in round) {
    const { arms } = round
    return {
      ...round,
      arms: {
        base_1: f(arms.base_1),
        base_2: f(arms.base_2),
        true_1: f(arms.true_1),
        false_1: f(arms.false_1),
        true_2: f(arms.true_2),
        false_2: f(arms.false_2),
      },
    }
  }
  if ('kind' in round)
    return round.kind === 'sql_canary'
      ? mapSqlCanaryExchanges(round, f)
      : { ...round, probe: f(round.probe), others: round.others.map(f) }
  if (round.order === 'randomized_pairs') {
    const [b1, b2] = round.baselines
    const injected = round.injected.map(s => ({ ...s, arm: f(s.arm) }))
    return { ...round, baselines: [f(b1), f(b2)], injected }
  }
  const step = <S extends StoredStep<QueryDiffExchange>>(s: S): S => ({
    ...s,
    store: f(s.store),
    trigger: f(s.trigger),
  })
  const [b1, b2] = round.baselines
  return { ...round, baselines: [step(b1), step(b2)], injected: round.injected.map(step) }
}

/** `s` with every recorded arm rewritten by `m`; every field that is not an arm is verbatim. */
export function mapKisArms<S extends KisArmHolder>(s: S, m: KisArmMap): S {
  return {
    ...s,
    ...(s.facts === undefined ? {} : { facts: s.facts.map(m.fact) }),
    ...(s.causal === undefined ? {} : { causal: mapCausalArms(s.causal, m) }),
    ...(s.headerContract === undefined
      ? {}
      : { headerContract: mapHeaderContractArms(s.headerContract, m) }),
    ...(s.scenario === undefined ? {} : { scenario: mapScenarioArms(s.scenario, m) }),
  }
}

/** Every recorded arm in kernel input order (the judged round before the run-wide exchanges sealed beside it). */
export function kisArmsOf(s: KisArmHolder): readonly KisArm[] {
  const out: KisArm[] = []
  mapKisArms(s, {
    fact: arm => (out.push({ kind: 'fact', arm }), arm),
    raw: (arm, plane) => (out.push({ kind: 'raw', plane, arm }), arm),
    enrollment: arm => (out.push({ kind: 'enrollment', arm }), arm),
    wire: arm => (out.push({ kind: 'wire', arm }), arm),
    queryDiff: (arm, sender) => (out.push({ kind: 'query_diff', sender, arm }), arm),
  })
  return out
}

/** The exchange id an arm is recorded under: a wire arm's is the one its host witness signed. */
export const kisArmIdOf = (a: KisArm): string =>
  a.kind === 'wire' ? a.arm.hostWitness.signedExchangeId : a.arm.exchangeId

/** A derived fact whose capsule records no sender (an older query-differential arm): neither authenticated nor anonymous. */
export const isActorlessKisFact = (f: Pick<KisFact, 'anonServeEligibility'>): boolean =>
  f.anonServeEligibility === 'actorless_capsule'

// ---- recorded query plane ----

/** The recorded query fields of a fact, or of any projection that copied them. */
type QueryPlane = { readonly [K in 'query' | 'queryPairs']?: KisFact[K] | undefined }

/** The fact's recorded query as ordered wire pairs, every copy of a repeated name kept. */
export const kisQueryPairsOf = (f: QueryPlane): readonly (readonly [string, string])[] =>
  f.queryPairs ?? Object.entries(f.query ?? {})

/**
 * The fact's path with a repeated-name query on the line (a single-value `query` record cannot carry it): the recorded
 * line when the path is one, else the pairs spelled back onto it.
 */
export const kisLosslessPathOf = (f: Pick<KisFact, 'path'> & QueryPlane): string =>
  f.queryPairs === undefined || f.path.includes('?')
    ? f.path
    : `${f.path}?${new URLSearchParams(f.queryPairs.map(([k, v]) => [k, v]))}`

// ---- sealed host binding ledger parse gate (OB-W1C) ----

const isOrder = (v: unknown): boolean => typeof v === 'number' && Number.isSafeInteger(v)
const isSpan = (v: unknown): boolean =>
  isRec(v) && isStr(v.exchangeId) && isOrder(v.sentOrder) && isOrder(v.doneOrder)
const isStrOrNull = (v: unknown): boolean => v === null || isStr(v)
const isHeaderLine = (v: unknown): boolean => isRec(v) && isStr(v.name) && isStr(v.value)
const isEntry = (v: unknown): boolean =>
  isRec(v) && isRec(v.observation) && isStr(v.observation.kind) && isSpan(v.anchor)
const isRefusal = (v: unknown): boolean =>
  isRec(v) && isRec(v.claim) && isStr(v.code) && isStr(v.detail)
const isPrincipal = (v: unknown): boolean =>
  isRec(v) &&
  isSpan(v.span) &&
  isStrOrNull(v.principal) &&
  isStrOrNull(v.roleTier) &&
  Array.isArray(v.wireHeaders) &&
  v.wireHeaders.every(isHeaderLine) &&
  isStrOrNull(v.credentialFingerprint)

/**
 * Whether a persisted `bindingLedger` is structurally a sealed host binding ledger (entries anchored on host order
 * spans, typed refusals, principal custody rows). Any other value refuses the capsule whole, never a partial re-seal.
 */
export const isKisBindingLedger = (v: unknown): v is SealedHostBindingLedger =>
  isRec(v) &&
  Array.isArray(v.entries) &&
  v.entries.every(isEntry) &&
  Array.isArray(v.refusals) &&
  v.refusals.every(isRefusal) &&
  Array.isArray(v.principals) &&
  v.principals.every(isPrincipal)
