/**
 * Host preparation of `query_differential` (`layer: verify`): completes the round's boolean pairs (host-replayed base /
 * second pair when missing) into one six-arm window (`sixArmWindow`). A window the kernel would reject `true_arm_error`
 * over a 2xx baseline is followed by the untried boolean styles' windows; a rejected round whose recorded true / false
 * stores were each followed by one identical handle-free read (`recordedTrigger`) by a two-step `store -> trigger`
 * schedule: the host mints K fresh pairs, draws each pair's orientation (true first or false first) by CSPRNG only after
 * every pre-window exchange committed, and sends two baselines plus the K pairs ADJACENTLY in pair order, with the
 * trigger read right after every store (`storedRandomizedWindow`). Every window is judged by the builder.
 *
 * Council 2 M2: an `sqli_boolean` round whose run attached a DB statement journal first sends ONE statement probe
 * (`prove-statement-probe.ts`: the false arm re-sent with a host breakout canary in its `booleanPair` slot). When the
 * pure kernel's reading of that sealed containment round confirms, no six-arm window is sent (`contained`); otherwise
 * the six-arm windows run unchanged and the probe's reject rides the hint. No journal: the six-arm path alone.
 */
import { randomInt } from 'node:crypto'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import type { QueryDiffVulnClass } from '../../../kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  STORED_SCHEDULE_PAIR_FLOOR,
  type StoredInjectedStep,
  type StoredPolarity,
  type StoredSchedule,
  type StoredStep,
} from '../../../kernel/causal/effects/observational-quotient-effect.ts'
import { settleQueryDifferentialRound } from '../../../kernel/index.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  queryDiffClassOf,
  sealContainmentRound,
  sealSixArmRound,
  type QueryDiffFallback,
  type QueryDiffReplay,
} from '../projector/builders/query-differential.ts'
import { replayBooleanPairBaseline, replayExchange } from '../prove-control-replay.ts'
import { resolveQueryDifferentialArms } from '../prove-query-diff-arms.ts'
import {
  mintDisjointFreshPairs,
  replayFreshSecondPair,
  replayHostSixArmWindow,
  untriedBooleanStyleReplays,
  type HostSixArmReplay,
  type HostSixArmWindow,
  type QueryDiffReplayContext,
} from '../prove-query-diff-replays.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import { inferPathTemplate, type RoundState } from '../prove-round-state.ts'
import { sendStatementProbe } from '../prove-statement-probe.ts'

/** A call naming no kernel class sends nothing: its builder names the gap. */
export const prepare: ArmPrepare = async ctx => {
  const vulnClass = queryDiffClassOf(ctx.input)
  return vulnClass === null
    ? { kind: 'transcript' }
    : { kind: 'query_differential', replay: await replayWindows(ctx, vulnClass) }
}

async function replayWindows(
  { core, state, input, usedPlaintexts }: RouteSettlementContext,
  vulnClass: QueryDiffVulnClass,
): Promise<QueryDiffReplay> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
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
    const { reasonCode, hint, failedStage } = resolved
    const gapPath = resolved.path ? normalizePathTemplate(resolved.path) : pathTemplate
    return { kind: 'gap', path: gapPath, reasonCode, hint, failedStage }
  }
  const { baselineEx, trueEx, falseEx } = resolved
  const replay = (src: RecordedRoundExchange, swaps: readonly (readonly [string, string])[]) =>
    replayExchange(core, state, src, swaps)
  const replayCtx = { core, state, input, usedPlaintexts, trueEx, falseEx, replay }
  const path = normalizePathTemplate(trueEx.path)
  const containment =
    vulnClass === 'sqli_boolean'
      ? await sendStatementProbe(core, state, falseEx, trueEx, replay)
      : ({ kind: 'not_probed', reason: `vuln_class_${vulnClass}` } as const)
  if (containment.kind === 'probed') {
    const sealed = sealContainmentRound(core, state, containment.record)
    if (sealed.kind === 'sealed' && settleQueryDifferentialRound(sealed.round).confirmed)
      return { kind: 'contained', path, record: containment.record }
  }
  const pair2 =
    resolved.pair2TrueEx && resolved.pair2FalseEx
      ? { trueEx: resolved.pair2TrueEx, falseEx: resolved.pair2FalseEx }
      : await replayFreshSecondPair(replayCtx, resolved.freshOperandReplay)

  const abba = [trueEx, falseEx, pair2.trueEx, pair2.falseEx]
  const first = await sixArmWindow(replayCtx, baselineEx, abba)
  if (first.kind === 'refused') return { ...first, path }
  // Plans the next window only: the pure kernel's reading of the sealed one. The builder's own evaluation is the verdict.
  const expected = (window: HostSixArmWindow) =>
    settleQueryDifferentialRound(sealSixArmRound(core, state, vulnClass, window))
  const fallbacks: QueryDiffFallback[] = []
  const planned = expected(first.window)
  let confirmed: boolean = planned.confirmed
  if (planned.reasonCode === 'true_arm_error' && isHttp2xx(baselineEx.status)) {
    for await (const { style: label, arms } of untriedBooleanStyleReplays(replayCtx)) {
      const styled = await sixArmWindow(replayCtx, baselineEx, arms)
      if (styled.kind === 'refused') {
        fallbacks.push({ label, ...styled })
        continue
      }
      fallbacks.push({ label, kind: 'six_arm', window: styled.window })
      confirmed = expected(styled.window).confirmed
      if (confirmed) break
    }
  }
  const trigger = confirmed ? null : recordedTrigger(state, trueEx, falseEx)
  if (trigger !== null)
    fallbacks.push({
      label: 'store_then_trigger',
      ...(await storedRandomizedWindow(replayCtx, baselineEx, trigger)),
    })
  return { kind: 'windows', path, first: first.window, fallbacks, containment }
}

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
 * One draw from `O_K` (`STORED_SCHEDULE_PAIR_FLOOR`, Space 2): `k` i.i.d. orientation bits over `crypto.randomInt`
 * (`o_j`: pair `j` sends its true store first, `TF`, else `FT`), redrawn while either orientation holds fewer than
 * `floor(k / 4)` pairs or `o` globally alternates (99.918% acceptance at `k = 34`), expanded to the flat injected
 * polarities: pair `j` at steps `(2j, 2j + 1)`.
 */
export function drawStoredSchedule(
  k: number = STORED_SCHEDULE_PAIR_FLOOR,
): readonly StoredPolarity[] {
  for (;;) {
    const o = Array.from({ length: k }, () => randomInt(2) === 0)
    const tf = o.filter(Boolean).length
    if (Math.min(tf, k - tf) < Math.floor(k / 4)) continue
    if (!o.some((x, j) => j > 0 && x === o[j - 1])) continue
    return o.flatMap((x): StoredPolarity[] => (x ? ['true', 'false'] : ['false', 'true']))
  }
}

/**
 * A2 / A5#4 (R3-05 P0s 9fe8c1d82c, 8284a04b73): the host-randomized two-step window. The host mints K = 34 fresh
 * pairs with pairwise-disjoint canary words (`mintDisjointFreshPairs`), then, only after every pre-window exchange
 * committed, draws the orientation vector (`drawStoredSchedule`) and sends `base_1`, `base_2` (the baseline verbatim)
 * and pair `j`'s two stores at steps `(2j, 2j + 1)` in orientation `o_j`, the recorded trigger read re-sent verbatim
 * right after every store: `2 + 2K` store -> trigger steps, 140 exchanges, one strict chain on the round counter. The
 * pairing is fixed and public, so a clean twin that learns it from the operands' shared words still never learns the
 * orientations it must match. Refuses `operand_not_host_fresh` when the settled arms carry no host mint record;
 * transport failures throw.
 */
async function storedRandomizedWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  trigger: RecordedRoundExchange,
): Promise<
  | { readonly kind: 'stored'; readonly schedule: StoredSchedule<RecordedRoundExchange> }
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
  const injected: StoredInjectedStep<RecordedRoundExchange>[] = []
  for (const [i, polarity] of polarities.entries()) {
    const pair = pairs[Math.floor(i / 2)]!
    const sent =
      polarity === 'true' ? await step(ctx.trueEx, pair.t) : await step(ctx.falseEx, pair.f)
    injected.push({ polarity, ...sent })
  }
  return {
    kind: 'stored',
    schedule: { scheduleCustody: 'host_randomized', baselines: [base_1, base_2], injected },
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
