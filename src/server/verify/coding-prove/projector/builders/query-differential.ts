/**
 * `query_differential` custody builder (`layer: verify`, synchronous, zero sends): the differential windows the host
 * already recorded or replayed (`preparations/query-differential.ts`) -> the untouched `observational_quotient` kernel
 * adapter, through `judgeKernelWithKis` (the family's KIS codec captures every window judged). The first window (its
 * six-arm screen, or the host-randomized schedule a clean screen earned) decides the round unless the kernel rejects it and confirms one of its fallbacks (an untried boolean style's window, or
 * the host-randomized two-step `store -> trigger` schedule of a stored filter). The script's own return value is never
 * consulted.
 *
 * Council 2 M2 (Seam Edge `E3`): a round whose host sent a 1-request statement probe (`prove-statement-probe.ts`) is
 * judged FIRST as a `sql_containment` round over the DB servers' own statement journals (`sealContainmentRound`); a
 * confirmed containment settles the round on that one request, a rejected one rides the hint ahead of the six-arm
 * windows' own verdict.
 */
import { canonicalMethod, isStateChangingMethod } from '../../../../core/http/method-semantics.ts'
import type { OrderEpochId } from '../../../../core/ports/kernel-host-ports.ts'
import type {
  FirstOrderQueryDiffRound,
  QueryDiffExchange,
  QueryDiffRound,
  QueryDiffVulnClass,
  RandomizedQueryDiffRound,
  SqlContainmentRound,
  StoredQueryDiffRound,
} from '../../../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
  RandomizedSchedule,
  RoundCanaries,
  StoredSchedule,
  StoredStep,
} from '../../../../kernel/causal/effects/observational-quotient-effect.ts'
import { settleQueryDifferentialRound } from '../../../../kernel/index.ts'
import { foldOutcome } from '../../../../protocol/wire-outcome.ts'
import { queryDifferentialOutcomeOf } from '../../../inline/non-authz-dispatch.ts'
import { type ArmSenders, armSenderOf } from '../../../replay/kis-arm-sender.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffExchangesOf,
} from '../../../replay/kis-query-differential-capsule.ts'
import { sqlCanaryAttacksOf } from '../../../replay/kis-capsule-arms.ts'
import type { ProveArtifactQueryEvidence } from '../../prove-artifact.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { toOutcomeOracleExchange } from '../../prove-exchange-views.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import { roundHostOrder } from '../../prove-host-order.ts'
import { settledKernelClass } from '../../prove-oracle-routing.ts'
import {
  pairCanaryWords,
  type HostSixArmReplay,
  type HostSixArmWindow,
} from '../../prove-query-diff-replays.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { inferPathTemplate, type RoundState } from '../../prove-round-state.ts'
import { mutatedInputOf, TRUE_ARM_ERROR } from '../../prove-mutated-input-refusal.ts'
import { type FalseArmResponseFacts, withRejectFacts } from '../../prove-reject-facts-types.ts'
import { rejectedSettlement, relayCustodyOutcome } from '../../prove-terminal-evidence.ts'
import { kernelClassUnresolved } from '../../support/kernel-class-unresolved.ts'
import type { JudgeBuffer } from '../judge-buffer.ts'
import { judgeKernelWithKis, type JudgePort } from '../kernel-kis-judge.ts'
import {
  containmentJournalOf,
  probeInsideBracket,
  type StatementProbeRecord,
} from '../../prove-statement-probe.ts'

type Refusal = Extract<HostSixArmReplay, { readonly kind: 'refused' }>

/** One window's kernel verdict and the exchanges it cites. */
export interface JudgedQueryDiffRound {
  readonly exchangeIds: readonly string[]
  /** The cited exchanges that carried a mutated operand (never a baseline or a trigger read). */
  readonly mutatedIds: readonly string[]
  /** The cited exchanges of the false arms, in window order (a stored round: each store, then its trigger). */
  readonly falseIds: readonly string[]
  readonly verdict: ReturnType<typeof settleQueryDifferentialRound>
}

/** Fallback label of the host-randomized two-step stored schedule. */
export const STORE_THEN_TRIGGER = 'store_then_trigger'

/** One window sent after the kernel rejected the first, named in the hint as `<label> -> <code>`. */
export type QueryDiffFallback = { readonly label: string } & (
  | Refusal
  | { readonly kind: 'judged'; readonly judged: JudgedQueryDiffRound }
)

/** What the host holds of the round once every replay is recorded and every window judged on `buffer`. */
export type QueryDiffEvidence =
  /** The call names no kernel class: nothing was sent. */
  | { readonly kind: 'class_unresolved' }
  /** The recorded arms never resolved to a base / true / false triple. */
  | {
      readonly kind: 'gap'
      readonly path: string | undefined
      readonly reasonCode: string
      readonly hint: string
      readonly failedStage: string
    }
  | (Refusal & { readonly path: string; readonly trueEx: RecordedRoundExchange })
  | {
      readonly kind: 'windows'
      readonly path: string
      readonly vulnClass: SettledQueryDiffClass
      readonly buffer: Pick<JudgeBuffer, 'commit'>
      readonly first: JudgedQueryDiffRound
      readonly fallbacks: readonly QueryDiffFallback[]
      /** Why the round's statement probe proved nothing (`null`: no journal attached, or no `booleanPair` arms). */
      readonly containmentCode: string | null
    }
  /** The statement probe's containment round confirmed: no six-arm window was sent. */
  | {
      readonly kind: 'contained'
      readonly path: string
      readonly vulnClass: SettledQueryDiffClass
      readonly buffer: Pick<JudgeBuffer, 'commit'>
      readonly judged: JudgedQueryDiffRound
    }

/** The kernel classes a boolean window can prove: the kernel never confirms `sqli_error` from a boolean quotient. */
type SettledQueryDiffClass = Exclude<QueryDiffVulnClass, 'sqli_error'>

/**
 * The kernel class domain of the query-differential settlement (exhaustive over {@link SettledQueryDiffClass}). The
 * `sqli_error` alias / mode carries the same boolean arms, so it settles as the route's first registry mode.
 */
const QUERY_DIFF_CLASSES = {
  sqli_boolean: true,
  nosqli: true,
} as const satisfies Record<SettledQueryDiffClass, true>

/** The kernel class the call names (`null`: none of this settlement's). */
export const queryDiffClassOf = (
  input: Parameters<typeof inferPathTemplate>[0],
): SettledQueryDiffClass | null => settledKernelClass(input.oracle, input.mode, QUERY_DIFF_CLASSES)

/**
 * Entropy of one host `booleanPair` draw (`buildBooleanPairChallengeBase`: operands `lead x tail` / `lead y tail` over
 * lead 1-9, x 0-9, y != x, a two-digit tail = 81,000 equiprobable draws).
 */
const BOOLEAN_PAIR_DRAW_BITS = Math.log2(9 * 10 * 9 * 100)
const MODEL_SUPPLIED: QuotientCanary = Object.freeze({ kind: 'model_supplied' })

/** The words whose position differs between a minted true / false operand (`a a b b` / `a b b a` -> `a b`). */
function mintedCanary(trueText: string, falseText: string, entropyBits: number): QuotientCanary {
  const words = pairCanaryWords(trueText, falseText)
  return words.length > 0
    ? { kind: 'host_minted', value: words.join(' '), entropyBits }
    : MODEL_SUPPLIED
}

/**
 * QA-C60-D6BF58B14D: a round's canary is the host record whose minted handles its true / false arms carry (the latest
 * such mint: replays mint fresh records); arms carrying no host record are `model_supplied`, which the kernel rejects.
 */
function roundCanaryOf(
  state: RoundState,
  t: RecordedRoundExchange,
  f: RecordedRoundExchange,
): QuotientCanary {
  const carries = (e: RecordedRoundExchange, ...hs: string[]) =>
    hs.some(h => e.usedHandles.includes(h))
  const bp = state.booleanPairs.findLast(r => carries(t, r.trueHandle) && carries(f, r.falseHandle))
  if (bp) return mintedCanary(bp.pair.trueSuffix, bp.pair.falseSuffix, BOOLEAN_PAIR_DRAW_BITS)
  const ops = state.booleanOperands.findLast(
    r => carries(t, r.aHandle, r.bEqualHandle) && carries(f, r.aHandle, r.bUnequalHandle),
  )
  return ops ? mintedCanary(ops.bEqualValue, ops.bUnequalValue, ops.entropyBits) : MODEL_SUPPLIED
}

/** The host-minted canaries of the four ABBA arms' two rounds (`round_1` = `true_1 / false_1`). */
const roundCanariesOf = (
  state: RoundState,
  arms: readonly RecordedRoundExchange[],
): RoundCanaries => ({
  round_1: roundCanaryOf(state, arms[0]!, arms[1]!),
  round_2: roundCanaryOf(state, arms[2]!, arms[3]!),
})

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]

const REFUSED_HINT =
  'the settled arms carry no host-minted operand record, so the host replays no fresh six-arm window: ' +
  're-send the arms with booleanPair / booleanOperands handles'

/**
 * Seals one exchange for the kernel: its raw wire planes and its host order stamp on the round counter
 * (`prove-host-order.ts`, one round epoch; never dispatched by this round = `unstamped`).
 */
const roundEpochOf = (core: ProveHostCore, state: RoundState): OrderEpochId =>
  `round-host-order:${core.runId}:${state.round}` as OrderEpochId

function exchangeSealer(
  core: ProveHostCore,
  state: RoundState,
): (ex: RecordedRoundExchange) => QueryDiffExchange {
  const epoch = roundEpochOf(core, state)
  return ex => {
    const { sentOrder, doneOrder } = roundHostOrder(state, ex.exchangeId)
    const { seq: _seq, ...wire } = toOutcomeOracleExchange(ex)
    return {
      ...wire,
      stamp:
        sentOrder === null || doneOrder === null
          ? { kind: 'unstamped' }
          : {
              kind: 'stamped',
              span: { orderEpochId: epoch, startOrder: sentOrder, endOrder: doneOrder },
            },
    }
  }
}

/**
 * Seals one six-arm window: each arm (`exchangeSealer`) and the arms' host-minted round canaries (`roundCanaryOf`).
 * The kernel decodes, resolves the slot and judges every rule itself.
 */
export function sealSixArmRound(
  core: ProveHostCore,
  state: RoundState,
  vulnClass: QueryDiffVulnClass,
  w: HostSixArmWindow,
): FirstOrderQueryDiffRound {
  const seal = exchangeSealer(core, state)
  return {
    vulnClass,
    arms: Object.fromEntries(
      ARM_NAMES.map(n => [n, seal(w[n])]),
    ) as FirstOrderQueryDiffRound['arms'],
    roundCanaries: roundCanariesOf(state, [w.true_1, w.false_1, w.true_2, w.false_2]),
  }
}

/** Seals one first-order host-randomized schedule: every arm, and pair `k`'s canary from the mint its two arms carry. */
export function sealRandomizedRound(
  core: ProveHostCore,
  state: RoundState,
  vulnClass: QueryDiffVulnClass,
  s: RandomizedSchedule<RecordedRoundExchange>,
): RandomizedQueryDiffRound {
  const seal = exchangeSealer(core, state)
  return {
    vulnClass,
    order: 'randomized_pairs',
    scheduleCustody: s.scheduleCustody,
    baselines: [seal(s.baselines[0]), seal(s.baselines[1])],
    injected: s.injected.map(x => ({ polarity: x.polarity, arm: seal(x.arm) })),
    pairCanaries: pairCanariesOf(state, s.injected, x => x.arm),
  }
}

/** Each adjacent pair's canary, its true arm first to `roundCanaryOf` (one-polarity pairs carry no host canary). */
const pairCanariesOf = <S extends { readonly polarity: 'true' | 'false' }>(
  state: RoundState,
  injected: readonly S[],
  armOf: (s: S) => RecordedRoundExchange,
): QuotientCanary[] =>
  Array.from({ length: Math.floor(injected.length / 2) }, (_, k) => {
    const [a, b] = [injected[2 * k]!, injected[2 * k + 1]!]
    if (a.polarity === b.polarity) return MODEL_SUPPLIED
    const [t, f] = a.polarity === 'true' ? [a, b] : [b, a]
    return roundCanaryOf(state, armOf(t), armOf(f))
  })

/**
 * Seals one host-randomized stored schedule: every store and trigger (`exchangeSealer`), the host's
 * `scheduleCustody`, and pair `k`'s canary from the mint record its adjacent stores `injected[2k]` /
 * `injected[2k + 1]` carry (the true one first to `roundCanaryOf`).
 */
export function sealStoredRound(
  core: ProveHostCore,
  state: RoundState,
  vulnClass: QueryDiffVulnClass,
  s: StoredSchedule<RecordedRoundExchange>,
): StoredQueryDiffRound {
  const seal = exchangeSealer(core, state)
  const step = (x: StoredStep<RecordedRoundExchange>): StoredStep<QueryDiffExchange> => ({
    store: seal(x.store),
    trigger: seal(x.trigger),
  })
  return {
    vulnClass,
    order: 'store_then_trigger',
    scheduleCustody: s.scheduleCustody,
    triggerBinding: s.triggerBinding,
    baselines: [step(s.baselines[0]), step(s.baselines[1])],
    injected: s.injected.map(x => ({ polarity: x.polarity, ...step(x) })),
    pairCanaries: pairCanariesOf(state, s.injected, x => x.store),
  }
}

/**
 * Seals one statement probe as the kernel's `sql_containment` round: the probe with its span widened to the host's
 * journal bracket (which contains the probe's own send / completion: `probeInsideBracket`), every OTHER exchange this
 * round's host stamped (the kernel refuses any overlapping the canary mint through the bracket's close) and the
 * journal on the round epoch. `unsealable`: the probe's own stamps lie outside the bracket (never sealed as a span).
 */
export function sealContainmentRound(
  core: ProveHostCore,
  state: RoundState,
  record: StatementProbeRecord,
):
  | { readonly kind: 'sealed'; readonly round: SqlContainmentRound }
  | { readonly kind: 'unsealable'; readonly reason: string } {
  if (!probeInsideBracket(state, record))
    return { kind: 'unsealable', reason: 'probe_outside_bracket' }
  const seal = exchangeSealer(core, state)
  const epoch = roundEpochOf(core, state)
  const { openOrder, closeOrder } = record.bracket
  const probe: QueryDiffExchange = {
    ...seal(record.probe),
    stamp: {
      kind: 'stamped',
      span: { orderEpochId: epoch, startOrder: openOrder, endOrder: closeOrder },
    },
  }
  const others = state.exchanges
    .filter(e => e.exchangeId !== record.probe.exchangeId)
    .map(seal)
    .filter(e => e.stamp.kind === 'stamped')
  return {
    kind: 'sealed',
    round: {
      kind: 'sql_containment',
      vulnClass: 'sqli_boolean',
      probe,
      others,
      canary: record.canary,
      journal: containmentJournalOf(record, epoch),
    },
  }
}

/** The receipt's evidence kind: a retest without a statement journal re-settles `wire_windows` only. */
const queryEvidence = (kind: ProveArtifactQueryEvidence) => ({ queryEvidence: kind })

/** Every exchange a round cites, in window order (a stored round: each store, then its trigger; a containment: the probe; a canary: all). */
function citedIdsOf(round: QueryDiffRound): readonly string[] {
  if ('arms' in round) return ARM_NAMES.map(n => round.arms[n].exchangeId)
  if ('kind' in round)
    return round.kind === 'sql_canary'
      ? queryDiffExchangesOf(round).map(e => e.exchangeId)
      : [round.probe.exchangeId]
  if (round.order === 'randomized_pairs')
    return [...round.baselines, ...round.injected.map(x => x.arm)].map(e => e.exchangeId)
  return [...round.baselines, ...round.injected].flatMap(x => [
    x.store.exchangeId,
    x.trigger.exchangeId,
  ])
}

function mutatedIdsOf(round: QueryDiffRound): readonly string[] {
  if ('arms' in round)
    return ARM_NAMES.filter(n => n !== 'base_1' && n !== 'base_2').map(
      n => round.arms[n].exchangeId,
    )
  if ('kind' in round)
    return (round.kind === 'sql_canary' ? sqlCanaryAttacksOf(round) : [round.probe]).map(
      e => e.exchangeId,
    )
  return round.order === 'randomized_pairs'
    ? round.injected.map(x => x.arm.exchangeId)
    : round.injected.map(x => x.store.exchangeId)
}

function falseIdsOf(round: QueryDiffRound): readonly string[] {
  if ('arms' in round) return [round.arms.false_1.exchangeId, round.arms.false_2.exchangeId]
  if ('kind' in round) return []
  return round.order === 'randomized_pairs'
    ? round.injected.flatMap(x => (x.polarity === 'false' ? [x.arm.exchangeId] : []))
    : round.injected.flatMap(x =>
        x.polarity === 'false' ? [x.store.exchangeId, x.trigger.exchangeId] : [],
      )
}

/** The kernel's code for a window whose baselines and true arms were served and a false arm was not. */
const FALSE_ARM_ERROR = 'false_arm_error'

/** The kernel's code for a window whose repeated baselines drift as much as its true and false arms differ. */
const BASELINE_VOLATILE = 'ambiguous_baseline_volatile'

/**
 * The recorded answers of the false arms the kernel read as no predicate result: every one whose folded outcome (the
 * kernel's own fold over the same exchange view, a `200` error envelope included) is not `ok`. `null`: none recorded.
 */
function falseArmResponseOf(
  { falseIds }: JudgedQueryDiffRound,
  { exchanges }: RoundState,
): FalseArmResponseFacts | null {
  const ids = new Set(falseIds)
  const arms = exchanges.flatMap((e, i) => {
    if (!ids.has(e.exchangeId)) return []
    const { kind: outcome } = foldOutcome(toOutcomeOracleExchange(e))
    if (outcome === 'ok') return []
    const { exchangeId, status, responseBody: body } = e
    return [{ step: i + 1, exchangeId, status, outcome, body }]
  })
  return arms.length === 0 ? null : { kind: 'false_arm_response', arms }
}

/** Next step of a round whose false arms the target answered with an error, off those recorded answers. */
function falseArmHint({ arms }: FalseArmResponseFacts): string {
  const answers = [...new Set(arms.map(a => `HTTP ${a.status} (${a.outcome})`))].join(', ')
  return (
    `The false arm answered ${answers}. Both the true arm and the false arm must answer HTTP 2xx with no error envelope: ` +
    'an error on the false arm is no false result, since an input check refusing the operand answers the same way. ' +
    'Re-sending the same arms rejects again. Keep the minted handles, and put them in a list, search or filter value ' +
    'that answers 200 with an empty or reduced result when nothing matches, or mint a booleanPair style whose false arm ' +
    'stays valid syntax in that slot.'
  )
}

/** Next step of a round judged on volatile answers, off its recorded baseline (`''`: a read, which has no readback). */
function volatileBaselineHint(baseline: RecordedRoundExchange | undefined): string {
  if (baseline === undefined || !isStateChangingMethod(baseline.method)) return ''
  return (
    `The judged arms are ${canonicalMethod(baseline.method)} answers, and two identical baselines already differ (e.g. a ` +
    'fresh id or timestamp per create). If this request saves a value that a later GET runs, judge only the GET ' +
    'readbacks: save the base, then the true arm in kovo.setup(), read the results in kovo.control(), save the false arm ' +
    'with one plain request, then read the same results in kovo.probe(). Each readback directly follows its save; when ' +
    'each save creates a new record, read the results of the id that save returned.'
  )
}

/** Who sent each arm of `round`, off the host's own exchange records (an arm with no record stays unlisted). */
function sendersOf(state: RoundState, round: QueryDiffRound): ArmSenders {
  const ids = new Set(queryDiffExchangesOf(round).map(e => e.exchangeId))
  return Object.fromEntries(
    state.exchanges.flatMap(e => (ids.has(e.exchangeId) ? [[e.exchangeId, armSenderOf(e)]] : [])),
  )
}

/** One sealed window on the untouched kernel, captured with its arms' senders through the family's KIS codec. */
export function judgeQueryDiffRound(
  port: JudgePort,
  state: RoundState,
  round: QueryDiffRound,
): JudgedQueryDiffRound {
  const { verdict } = judgeKernelWithKis(port, {
    family: 'query_differential',
    evaluate: () => settleQueryDifferentialRound(round),
    veto: () => null,
    capture: judged => ({
      kind: 'codec',
      seal: snapshots =>
        snapshots.onProjectorSettled(
          captureQueryDifferentialSnapshot(round, judged.verdict, sendersOf(state, round)),
        ),
    }),
  })
  return {
    exchangeIds: citedIdsOf(round),
    mutatedIds: mutatedIdsOf(round),
    falseIds: falseIdsOf(round),
    verdict,
  }
}

/** The judged window's probe, as its capsule claims it: its last false arm's operand send, else its last mutated one. */
const probeIdOf = ({ mutatedIds, falseIds }: JudgedQueryDiffRound): string =>
  mutatedIds.findLast(id => falseIds.includes(id)) ?? mutatedIds.at(-1)!

export const settle: ProjectorSettle<QueryDiffEvidence> = ({
  core,
  state,
  input,
  prepared: replay,
}) => {
  if (replay.kind === 'class_unresolved')
    return kernelClassUnresolved(input, inferPathTemplate(input, state), QUERY_DIFF_CLASSES)
  if (replay.kind === 'gap')
    return rejectedSettlement(replay.path, replay.reasonCode, replay.hint, replay.failedStage)
  if (replay.kind === 'refused') {
    adjudicateRoundProbe(state, replay.trueEx, state.exchanges)
    return rejectedSettlement(replay.path, replay.reason, REFUSED_HINT)
  }

  replay.buffer.commit()
  const { path, vulnClass } = replay
  const relayed = (
    judged: JudgedQueryDiffRound,
    evidence: ProveArtifactQueryEvidence,
    note: string,
  ) => {
    const { exchangeIds, verdict } = judged
    const out = queryDifferentialOutcomeOf(verdict)
    const { entropyBits } = verdict
    const receipt = {
      ...{ vulnClass, witnessId: out.witnessId, exchangeIds, entropyBits },
      decidingExchangeId: probeIdOf(judged),
      ...queryEvidence(evidence),
    }
    return relayCustodyOutcome(out, path, receipt, `${out.reason}${note}`)
  }
  // E3: a confirmed containment round is the whole proof (one request); a reject rides the hint.
  const containmentCode =
    replay.kind === 'contained'
      ? queryDifferentialOutcomeOf(replay.judged.verdict).reasonCode
      : replay.containmentCode
  if (containmentCode !== null)
    core.onCounter?.(`coding_prove.query_diff.containment.${containmentCode}`)
  if (replay.kind === 'contained') {
    adjudicateRoundProbe(state, { exchangeId: probeIdOf(replay.judged) }, state.exchanges)
    return relayed(replay.judged, 'statement_journal', '')
  }
  let settled = replay.first
  const notes = containmentCode === null ? [] : [`sql_containment -> ${containmentCode}`]
  for (const f of replay.fallbacks) {
    if (f.kind === 'refused') {
      notes.push(`${f.label} -> ${f.reason}`)
      continue
    }
    const out = queryDifferentialOutcomeOf(f.judged.verdict)
    notes.push(`${f.label} -> ${out.reasonCode}`)
    if (out.confirmed) settled = f.judged
  }
  adjudicateRoundProbe(state, { exchangeId: probeIdOf(settled) }, state.exchanges)
  const { reasonCode } = queryDifferentialOutcomeOf(settled.verdict)
  core.onCounter?.(`coding_prove.query_differential.observational_quotient.${reasonCode}`)
  const replayNote =
    notes.length > 0 ? `; host replayed untried boolean styles: ${notes.join(', ')}` : ''
  const falseArms = reasonCode === FALSE_ARM_ERROR ? falseArmResponseOf(settled, state) : null
  // Stores already replayed with their readbacks (`store_then_trigger`) are never told to add them.
  const volatile =
    reasonCode === BASELINE_VOLATILE && !replay.fallbacks.some(f => f.label === STORE_THEN_TRIGGER)
  const nextStep =
    falseArms !== null
      ? falseArmHint(falseArms)
      : volatile
        ? volatileBaselineHint(state.exchanges.find(e => e.exchangeId === settled.exchangeIds[0]))
        : ''
  const note = nextStep === '' ? replayNote : `${replayNote}. ${nextStep}`
  const relay = relayed(settled, 'wire_windows', note)
  if (reasonCode === FALSE_ARM_ERROR) return withRejectFacts(relay, falseArms)
  if (relay.confirmed || reasonCode !== TRUE_ARM_ERROR) return relay
  // A retest reads this: the kernel's code says the true arms failed, only the recorded answers say how.
  const windows = [
    replay.first,
    ...replay.fallbacks.flatMap(f => (f.kind === 'judged' ? [f.judged] : [])),
  ].map(({ verdict, ...ids }) => ({
    ...ids,
    reasonCode: queryDifferentialOutcomeOf(verdict).reasonCode,
  }))
  return { ...relay, mutatedInput: mutatedInputOf(windows, state.exchanges) }
}
