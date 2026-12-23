/**
 * Query-differential settlement (`layer: verify`; the `query_differential` arm, `oracles/query-differential.settle.ts`): the
 * round's boolean pairs (host-replayed base / second pair / untried styles when missing) sealed as one six-arm
 * `observational_quotient` window (`sixArmWindow`) and judged by the untouched kernel adapter
 * (`settleQueryDifferentialRound`) through the non-authz custody dispatcher. A first-order round the kernel rejects
 * whose recorded true / false stores were each followed by one identical handle-free read (`recordedTrigger`) is
 * re-judged as a two-step `store -> trigger` round: the host mints K fresh pairs, draws a uniformly random balanced
 * polarity schedule only after every pre-window exchange committed, and sends two baselines plus the K pairs in that
 * order, with the trigger read right after every store (`storedRandomizedWindow`). The script's own return value is
 * never consulted.
 */
import { randomInt } from 'node:crypto'
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type {
  FirstOrderQueryDiffRound,
  QueryDiffExchange,
  QueryDiffVulnClass,
  StoredQueryDiffRound,
} from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  STORED_SCHEDULE_PAIR_FLOOR,
  type QuotientArmName,
  type QuotientCanary,
  type RoundCanaries,
  type StoredInjectedStep,
  type StoredPolarity,
  type StoredSchedule,
  type StoredStep,
} from '../../kernel/causal/effects/observational-quotient-effect.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import { kernelClassUnresolved } from './prove-compute-expr-settlement.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { rejectedSettlement, relayCustodyOutcome } from './prove-terminal-evidence.ts'
import { settledKernelClass } from './prove-oracle-routing.ts'
import { resolveQueryDifferentialArms } from './prove-query-diff-arms.ts'
import { replayBooleanPairBaseline, replayExchange } from './prove-control-replay.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  mintDisjointFreshPairs,
  pairCanaryWords,
  replayFreshSecondPair,
  replayHostSixArmWindow,
  untriedBooleanStyleReplays,
  type HostSixArmReplay,
  type HostSixArmWindow,
  type QueryDiffReplayContext,
} from './prove-query-diff-replays.ts'
import { isHttp2xx } from './prove-request-targets.ts'

/** The kernel class domain of the query-differential settlement (exhaustive over the kernel type). */
const QUERY_DIFF_CLASSES = {
  sqli_boolean: true,
  sqli_error: true,
  nosqli: true,
} as const satisfies Record<QueryDiffVulnClass, true>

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

export async function settleQueryDifferential(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = settledKernelClass(input.oracle, input.mode, QUERY_DIFF_CLASSES)
  if (vulnClass === null) return kernelClassUnresolved(input, pathTemplate, QUERY_DIFF_CLASSES)

  const scripted = resolveQueryDifferentialArms(
    state.booleanPairs,
    state.booleanOperands,
    state.exchanges,
    core.targetOrigin,
    core.onCounter,
  )
  // A sent pair without its host-minted base: the host re-runs base -> true -> false (`prove-control-replay.ts`).
  const resolved =
    'controlReplay' in scripted ? await replayBooleanPairBaseline(core, state, scripted) : scripted
  if (!resolved.ok) {
    const path = resolved.path ? normalizePathTemplate(resolved.path) : pathTemplate
    return rejectedSettlement(path, resolved.reasonCode, resolved.hint, resolved.failedStage)
  }
  const { baselineEx, trueEx, falseEx } = resolved
  const replay = (src: RecordedRoundExchange, swaps: readonly (readonly [string, string])[]) =>
    replayExchange(core, state, src, swaps)
  const replayCtx = { core, state, input, usedPlaintexts, trueEx, falseEx, replay }
  const pair2 =
    resolved.pair2TrueEx && resolved.pair2FalseEx
      ? { trueEx: resolved.pair2TrueEx, falseEx: resolved.pair2FalseEx }
      : await replayFreshSecondPair(replayCtx, resolved.freshOperandReplay)

  const settleArms = async (abba: readonly RecordedRoundExchange[]): Promise<Settled> => {
    const window = await sixArmWindow(replayCtx, baselineEx, abba)
    if (window.kind === 'refused') return window
    const round = sealSixArmRound(core, state, vulnClass, window.window)
    const out = dispatchNonAuthzCustody({ family: 'query_differential', input: round })
    return { kind: 'settled', exchangeIds: ARM_NAMES.map(n => window.window[n].exchangeId), out }
  }
  const path = normalizePathTemplate(trueEx.path)
  let settled = await settleArms([trueEx, falseEx, pair2.trueEx, pair2.falseEx])
  if (settled.kind === 'refused') return rejectedSettlement(path, settled.reason, REFUSED_HINT)
  const replays: string[] = []
  if (settled.out.reasonCode === 'true_arm_error' && isHttp2xx(baselineEx.status)) {
    for await (const replay of untriedBooleanStyleReplays(replayCtx)) {
      const styled = await settleArms(replay.arms)
      const code = styled.kind === 'refused' ? styled.reason : styled.out.reasonCode
      replays.push(`${replay.style} -> ${code}`)
      if (styled.kind === 'refused' || !styled.out.confirmed) continue
      settled = styled
      break
    }
  }
  const trigger = settled.out.confirmed ? null : recordedTrigger(state, trueEx, falseEx)
  if (trigger !== null) {
    const stored = await storedRandomizedWindow(replayCtx, baselineEx, trigger)
    if (stored.kind === 'refused') replays.push(`store_then_trigger -> ${stored.reason}`)
    else {
      const round = sealStoredRound(core, state, vulnClass, stored.schedule)
      const out = dispatchNonAuthzCustody({ family: 'query_differential', input: round })
      replays.push(`store_then_trigger -> ${out.reasonCode}`)
      const steps = [...stored.schedule.baselines, ...stored.schedule.injected]
      const exchangeIds = steps.flatMap(x => [x.store.exchangeId, x.trigger.exchangeId])
      if (out.confirmed) settled = { kind: 'settled', exchangeIds, out }
    }
  }
  const { exchangeIds, out } = settled
  core.onCounter?.(`coding_prove.query_differential.observational_quotient.${out.reasonCode}`)
  const replayNote =
    replays.length > 0 ? `; host replayed untried boolean styles: ${replays.join(', ')}` : ''
  const receipt = { vulnClass, witnessId: out.witnessId, exchangeIds }
  return relayCustodyOutcome(out, path, receipt, `${out.reason}${replayNote}`)
}

const ARM_NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]

/** One settled window, or the host's refusal to replay one (the arms carry no host mint record). */
type Settled =
  | {
      readonly kind: 'settled'
      /** Every exchange the settled round cites, in window order (a stored round: each store, then its trigger). */
      readonly exchangeIds: readonly string[]
      readonly out: NonAuthzCustodyOutcome
    }
  | Extract<HostSixArmReplay, { readonly kind: 'refused' }>

const REFUSED_HINT =
  'the settled arms carry no host-minted operand record, so the host replays no fresh six-arm window: ' +
  're-send the arms with booleanPair / booleanOperands handles'

/**
 * P2-2D-4a2: the six-arm `observational_quotient` window (`kernel/causal/adapters/observational-quotient-adapter.ts`)
 * of a `query_differential` round:
 *  - recorded window: when the round recorded a repeat of its baseline before every ABBA arm (same method, request
 *    target and body), `base_1 / base_2` are the two recorded baselines and `true_1 / false_1 / true_2 / false_2` the
 *    four settled ABBA arms, `false_2` the claim's probe;
 *  - host-replayed window: otherwise the host replays a complete fresh window `base_1 < base_2 < t1 < f1 < f2 < t2`
 *    (`replayHostSixArmWindow`: two fresh host mints, the baseline sent twice), or refuses `operand_not_host_fresh`
 *    when the settled arms carry no host mint record. A replay transport failure throws, like `replayExchange`.
 */
async function sixArmWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  abba: readonly RecordedRoundExchange[],
): Promise<HostSixArmReplay> {
  const recorded = recordedWindow(ctx.state, baselineEx, abba)
  if (recorded !== null) return { kind: 'replayed', window: recorded }
  return replayHostSixArmWindow(ctx, baselineEx, abba[0]!, abba[1]!)
}

/**
 * The model's recorded trigger read of a two-step stored round, or `null`: the exchanges recorded right after the
 * settled true and false stores are one identical request (method, target, body) carrying no host-minted handle and
 * differing from the store request. The host replays that read verbatim; the kernel judges every rule itself.
 */
function recordedTrigger(
  state: RoundState,
  trueEx: RecordedRoundExchange,
  falseEx: RecordedRoundExchange,
): RecordedRoundExchange | null {
  const next = (e: RecordedRoundExchange) =>
    state.exchanges.filter(x => x.seq > e.seq).sort((a, b) => a.seq - b.seq)[0]
  const key = (e: RecordedRoundExchange) =>
    JSON.stringify([e.method.toUpperCase(), e.pathAndQuery, e.requestBody ?? null])
  const [afterTrue, afterFalse] = [next(trueEx), next(falseEx)]
  if (afterTrue === undefined || afterFalse === undefined) return null
  const handleFree = afterTrue.usedHandles.length === 0 && afterFalse.usedHandles.length === 0
  return handleFree && key(afterTrue) === key(afterFalse) && key(afterTrue) !== key(trueEx)
    ? afterFalse
    : null
}

/**
 * One uniform draw from `S_K` (`STORED_SCHEDULE_PAIR_FLOOR`): the tail `(T, F, T)` or `(F, T, F)` with probability 1/2
 * each (both classes hold `C(2K - 3, K - 2)` sequences), the remaining `K` / `K` polarities shuffled uniformly
 * (Fisher-Yates over `crypto.randomInt`), redrawn on the two global alternations (probability `2^-32.08`).
 */
function drawStoredSchedule(k: number): readonly StoredPolarity[] {
  for (;;) {
    const tail: StoredPolarity[] =
      randomInt(2) === 0 ? ['true', 'false', 'true'] : ['false', 'true', 'false']
    const count = (p: StoredPolarity) => k - tail.filter(x => x === p).length
    const lead: StoredPolarity[] = [
      ...Array.from({ length: count('true') }, () => 'true' as const),
      ...Array.from({ length: count('false') }, () => 'false' as const),
    ]
    for (let j = lead.length - 1; j > 0; j -= 1) {
      const r = randomInt(j + 1)
      ;[lead[j], lead[r]] = [lead[r]!, lead[j]!]
    }
    const schedule = [...lead, ...tail]
    if (schedule.some((x, j) => j > 0 && x === schedule[j - 1])) return schedule
  }
}

/**
 * A2 / A5#4 (R3-05 P0 9fe8c1d82c): the host-randomized two-step window. The host mints K = 19 fresh pairs with
 * pairwise-disjoint canary words (`mintDisjointFreshPairs`), then, only after every pre-window exchange committed,
 * draws the polarity schedule (`drawStoredSchedule`) and sends `base_1`, `base_2` (the baseline verbatim) and the 2K
 * injected stores in schedule order (pair `k` = the `k`-th true and the `k`-th false), the recorded trigger read
 * re-sent verbatim right after every store: `2 + 2K` store -> trigger steps, 80 exchanges, one strict chain on the
 * round counter. A clean twin reading a store late can never know the schedule it must match. Refuses
 * `operand_not_host_fresh` when the settled arms carry no host mint record; transport failures throw.
 */
async function storedRandomizedWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  trigger: RecordedRoundExchange,
): Promise<
  | { readonly kind: 'replayed'; readonly schedule: StoredSchedule<RecordedRoundExchange> }
  | Extract<HostSixArmReplay, { readonly kind: 'refused' }>
> {
  const pairs = mintDisjointFreshPairs(ctx, ctx.trueEx, ctx.falseEx, STORED_SCHEDULE_PAIR_FLOOR)
  if (pairs === null) return { kind: 'refused', reason: 'operand_not_host_fresh' }
  ctx.core.onCounter?.('coding_prove.query_diff.stored_randomized_replay')
  const polarities = drawStoredSchedule(STORED_SCHEDULE_PAIR_FLOOR)
  const step = async (
    src: RecordedRoundExchange,
    swaps: Parameters<QueryDiffReplayContext['replay']>[1],
  ): Promise<StoredStep<RecordedRoundExchange>> => {
    const store = await ctx.replay(src, swaps)
    return { store, trigger: await ctx.replay(trigger, []) }
  }
  const base_1 = await step(baselineEx, [])
  const base_2 = await step(baselineEx, [])
  const next: Record<StoredPolarity, number> = { true: 0, false: 0 }
  const injected: StoredInjectedStep<RecordedRoundExchange>[] = []
  for (const polarity of polarities) {
    const pair = pairs[next[polarity]++]!
    const sent =
      polarity === 'true' ? await step(ctx.trueEx, pair.t) : await step(ctx.falseEx, pair.f)
    injected.push({ polarity, ...sent })
  }
  return {
    kind: 'replayed',
    schedule: { scheduleCustody: 'host_randomized', baselines: [base_1, base_2], injected },
  }
}

/**
 * Seals one exchange for the kernel: its raw wire planes and its host order stamp on the round counter
 * (`prove-host-order.ts`, one round epoch; never dispatched by this round = `unstamped`).
 */
function exchangeSealer(
  core: ProveHostCore,
  state: RoundState,
): (ex: RecordedRoundExchange) => QueryDiffExchange {
  const epoch = `round-host-order:${core.runId}:${state.round}` as OrderEpochId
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
function sealSixArmRound(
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
 * `scheduleCustody`, and pair `k`'s canary from the mint record its `k`-th true and false stores carry.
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
  const stores = (p: StoredPolarity) => s.injected.filter(x => x.polarity === p).map(x => x.store)
  const [trues, falses] = [stores('true'), stores('false')]
  return {
    vulnClass,
    order: 'store_then_trigger',
    scheduleCustody: s.scheduleCustody,
    baselines: [step(s.baselines[0]), step(s.baselines[1])],
    injected: s.injected.map(x => ({ polarity: x.polarity, ...step(x) })),
    pairCanaries: trues.map((t, k) => {
      const f = falses[k]
      return f === undefined ? MODEL_SUPPLIED : roundCanaryOf(state, t, f)
    }),
  }
}

/** The recorded six-arm window (`sixArmWindow`), or `null` when no baseline repeat precedes every ABBA arm. */
function recordedWindow(
  state: RoundState,
  baselineEx: RecordedRoundExchange,
  [true_1, false_1, true_2, false_2]: readonly RecordedRoundExchange[],
): HostSixArmWindow | null {
  if (!true_1 || !false_1 || !true_2 || !false_2) return null
  const first = Math.min(...[true_1, false_1, true_2, false_2].map(e => e.seq))
  const requestKey = (e: RecordedRoundExchange) =>
    JSON.stringify([e.method.toUpperCase(), e.pathAndQuery, e.requestBody ?? null])
  const repeats = state.exchanges.filter(
    e => e.seq < first && requestKey(e) === requestKey(baselineEx),
  )
  const at = repeats.findIndex(e => e.exchangeId === baselineEx.exchangeId)
  const [base_1, base_2] =
    at >= 0 && repeats[at + 1] !== undefined
      ? [baselineEx, repeats[at + 1]!]
      : at > 0
        ? [repeats[at - 1]!, baselineEx]
        : [baselineEx, undefined]
  if (base_2 === undefined) return null
  return { base_1, base_2, true_1, false_1, false_2, true_2 }
}
