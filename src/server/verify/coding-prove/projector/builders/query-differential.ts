/**
 * `query_differential` custody builder (`layer: verify`, synchronous, zero sends): the differential windows the host
 * already recorded or replayed (`preparations/query-differential.ts`) -> the untouched `observational_quotient` kernel
 * adapter, through `judgeKernelWithKis` (the family's KIS codec captures every window judged). The first six-arm window
 * decides the round unless the kernel rejects it and confirms one of its fallbacks (an untried boolean style's window, or
 * the host-randomized two-step `store -> trigger` schedule of a stored filter). The script's own return value is never
 * consulted.
 *
 * Council 2 M2 (Seam Edge `E3`): a round whose host sent a 1-request statement probe (`prove-statement-probe.ts`) is
 * judged FIRST as a `sql_containment` round over the DB servers' own statement journals (`sealContainmentRound`); a
 * confirmed containment settles the round on that one request, a rejected one rides the hint ahead of the six-arm
 * windows' own verdict.
 */
import type { OrderEpochId } from '../../../../core/ports/kernel-host-ports.ts'
import type {
  FirstOrderQueryDiffRound,
  QueryDiffExchange,
  QueryDiffRound,
  QueryDiffVulnClass,
  SqlContainmentRound,
  StoredQueryDiffRound,
} from '../../../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
  RoundCanaries,
  StoredSchedule,
  StoredStep,
} from '../../../../kernel/causal/effects/observational-quotient-effect.ts'
import { settleQueryDifferentialRound } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import { queryDifferentialOutcomeOf } from '../../../inline/non-authz-dispatch.ts'
import { captureQueryDifferentialSnapshot } from '../../../replay/kis-query-differential-capsule.ts'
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
import { inferPathTemplate, type RoundState } from '../../prove-round-state.ts'
import { rejectedSettlement, relayCustodyOutcome } from '../../prove-terminal-evidence.ts'
import { kernelClassUnresolved } from '../../support/kernel-class-unresolved.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'
import {
  containmentJournalOf,
  probeInsideBracket,
  type StatementProbeOutcome,
  type StatementProbeRecord,
} from '../../prove-statement-probe.ts'

type Refusal = Extract<HostSixArmReplay, { readonly kind: 'refused' }>

/** One window sent after the kernel rejected the first, named in the hint as `<label> -> <code>`. */
export type QueryDiffFallback = { readonly label: string } & (
  | Refusal
  | { readonly kind: 'six_arm'; readonly window: HostSixArmWindow }
  | { readonly kind: 'stored'; readonly schedule: StoredSchedule<RecordedRoundExchange> }
)

/** What the host holds of the round once every replay is recorded. */
export type QueryDiffReplay =
  /** The recorded arms never resolved to a base / true / false triple. */
  | {
      readonly kind: 'gap'
      readonly path: string | undefined
      readonly reasonCode: string
      readonly hint: string
      readonly failedStage: string
    }
  | (Refusal & { readonly path: string })
  | {
      readonly kind: 'windows'
      readonly path: string
      readonly first: HostSixArmWindow
      readonly fallbacks: readonly QueryDiffFallback[]
      /** The round's statement probe (`not_probed`: no journal attached, or the arms carry no `booleanPair`). */
      readonly containment: StatementProbeOutcome
    }
  /** The statement probe's containment round confirmed: no six-arm window was sent. */
  | { readonly kind: 'contained'; readonly path: string; readonly record: StatementProbeRecord }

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

/**
 * Seals one host-randomized stored schedule: every store and trigger (`exchangeSealer`), the host's
 * `scheduleCustody`, and pair `k`'s canary from the mint record its adjacent stores `injected[2k]` /
 * `injected[2k + 1]` carry (the true one first to `roundCanaryOf`).
 */
function sealStoredRound(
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
  const pairs = Array.from(
    { length: Math.floor(s.injected.length / 2) },
    (_, k) => [s.injected[2 * k]!, s.injected[2 * k + 1]!] as const,
  )
  return {
    vulnClass,
    order: 'store_then_trigger',
    scheduleCustody: s.scheduleCustody,
    baselines: [step(s.baselines[0]), step(s.baselines[1])],
    injected: s.injected.map(x => ({ polarity: x.polarity, ...step(x) })),
    pairCanaries: pairs.map(([a, b]) => {
      if (a.polarity === b.polarity) return MODEL_SUPPLIED
      const [t, f] = a.polarity === 'true' ? [a, b] : [b, a]
      return roundCanaryOf(state, t.store, f.store)
    }),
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

const probedRecordOf = (o: StatementProbeOutcome): StatementProbeRecord | null =>
  o.kind === 'probed' ? o.record : null

/** The receipt's evidence kind: a retest without a statement journal re-settles `wire_windows` only. */
const queryEvidence = (kind: ProveArtifactQueryEvidence) => ({ queryEvidence: kind })

const CONTAINED_DRIFT_HINT =
  'the statement probe sent no six-arm window and its sealed containment round did not confirm: re-run the round'

/** Every exchange a round cites, in window order (a stored round: each store, then its trigger; a containment: the probe). */
const citedIdsOf = (round: QueryDiffRound): readonly string[] =>
  'arms' in round
    ? ARM_NAMES.map(n => round.arms[n].exchangeId)
    : 'kind' in round
      ? [round.probe.exchangeId]
      : [...round.baselines, ...round.injected].flatMap(x => [
          x.store.exchangeId,
          x.trigger.exchangeId,
        ])

export const settle: ProjectorSettle = ({ core, state, input, prepared }) => {
  const vulnClass = queryDiffClassOf(input)
  if (vulnClass === null)
    return kernelClassUnresolved(input, inferPathTemplate(input, state), QUERY_DIFF_CLASSES)
  if (prepared.kind !== 'query_differential')
    throw new Error(`query_differential settled without its host windows (${prepared.kind})`)
  const { replay } = prepared
  if (replay.kind === 'gap')
    return rejectedSettlement(replay.path, replay.reasonCode, replay.hint, replay.failedStage)
  if (replay.kind === 'refused') return rejectedSettlement(replay.path, replay.reason, REFUSED_HINT)

  const judge = (round: QueryDiffRound) => {
    const { verdict } = judgeKernelWithKis(core, {
      family: 'query_differential',
      evaluate: () => settleQueryDifferentialRound(round),
      veto: () => null,
      capture: judged => ({
        kind: 'codec',
        seal: port =>
          port.onProjectorSettled(captureQueryDifferentialSnapshot(round, judged.verdict)),
      }),
    })
    return { exchangeIds: citedIdsOf(round), out: queryDifferentialOutcomeOf(verdict) }
  }
  const judgeFallback = (f: Exclude<QueryDiffFallback, Refusal>) => {
    switch (f.kind) {
      case 'six_arm':
        return judge(sealSixArmRound(core, state, vulnClass, f.window))
      case 'stored':
        return judge(sealStoredRound(core, state, vulnClass, f.schedule))
      default:
        return assertNever(f, 'query_differential fallback')
    }
  }
  // E3: the statement probe's containment round is judged first; one request confirms, a reject rides the hint.
  const probed = replay.kind === 'contained' ? replay.record : probedRecordOf(replay.containment)
  const contained = probed === null ? null : sealContainmentRound(core, state, probed)
  const containedJudged = contained?.kind === 'sealed' ? judge(contained.round) : null
  const containedCode =
    contained?.kind === 'unsealable' ? contained.reason : (containedJudged?.out.reasonCode ?? null)
  if (containedCode !== null)
    core.onCounter?.(`coding_prove.query_diff.containment.${containedCode}`)
  if (containedJudged?.out.confirmed === true) {
    const { exchangeIds, out } = containedJudged
    const evidence = queryEvidence('statement_journal')
    const receipt = { vulnClass, witnessId: out.witnessId, exchangeIds, ...evidence }
    return relayCustodyOutcome(out, replay.path, receipt, out.reason)
  }
  // The preparation's pure reading confirmed, yet the builder's own sealing did not: never a confirmation.
  if (replay.kind === 'contained')
    return rejectedSettlement(
      replay.path,
      containedCode ?? 'containment_unsealed',
      CONTAINED_DRIFT_HINT,
    )
  let settled = judge(sealSixArmRound(core, state, vulnClass, replay.first))
  const notes: string[] = []
  if (containedCode !== null) notes.push(`sql_containment -> ${containedCode}`)
  for (const f of replay.fallbacks) {
    if (settled.out.confirmed) break
    if (f.kind === 'refused') {
      notes.push(`${f.label} -> ${f.reason}`)
      continue
    }
    const judged = judgeFallback(f)
    notes.push(`${f.label} -> ${judged.out.reasonCode}`)
    if (judged.out.confirmed) settled = judged
  }
  const { exchangeIds, out } = settled
  core.onCounter?.(`coding_prove.query_differential.observational_quotient.${out.reasonCode}`)
  const replayNote =
    notes.length > 0 ? `; host replayed untried boolean styles: ${notes.join(', ')}` : ''
  const evidence = queryEvidence('wire_windows')
  const receipt = { vulnClass, witnessId: out.witnessId, exchangeIds, ...evidence }
  return relayCustodyOutcome(out, replay.path, receipt, `${out.reason}${replayNote}`)
}
