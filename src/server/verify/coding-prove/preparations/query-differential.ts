/**
 * Host preparation of `query_differential` (`layer: verify`): completes the round's boolean pairs (host-replayed base /
 * second pair when missing) into one six-arm screen (`sixArmWindow`). A screen with no defect but its missing schedule
 * entropy earns the first-order proof window (`randomizedWindow`: 16 fresh pairs, each orientation a CSPRNG bit drawn
 * after every pre-window exchange), so a target that fails the screen costs six requests, never 34. A round sends at most
 * one proof window: a second draw would double the kernel's false-confirmation bound. A screen the kernel would reject `true_arm_error`
 * over a 2xx baseline is followed by the untried boolean styles' windows; a rejected round whose recorded true / false
 * stores were each followed by one handle-free read, identical but for the id its store created (`recordedTrigger`), by a
 * two-step `store -> trigger` schedule: the host mints K fresh pairs, draws each pair's orientation (true first or false first) by CSPRNG only after
 * every pre-window exchange committed, and sends two baselines plus the K pairs ADJACENTLY in pair order, with the
 * trigger read right after every store (`storedRandomizedWindow`). Every window is judged once, as it
 * lands (`projector/judge-buffer.ts`); the builder commits and relays.
 *
 * Council 2 M2: an `sqli_boolean` round whose run attached a DB statement journal first sends its statement probes
 * (`prove-statement-probe.ts`: the false arm re-sent with a host breakout canary in its minted slot), one per canary style
 * and strictly one after another. When the pure kernel's reading of a sealed containment round confirms, no further probe
 * and no six-arm window is sent (`contained`); otherwise the six-arm windows run unchanged and the first probe's reject (the
 * arms' own framing) rides the hint. No journal: the six-arm path alone.
 */
import { randomInt } from 'node:crypto'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { queryDifferentialOutcomeOf } from '../../inline/non-authz-dispatch.ts'
import {
  FIRST_ORDER_PAIR_FLOOR,
  STORED_SCHEDULE_PAIR_FLOOR,
  type RandomizedSchedule,
  type StoredInjectedStep,
  type StoredPolarity,
  type StoredSchedule,
  type StoredStep,
} from '../../../kernel/causal/effects/observational-quotient-effect.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  judgeQueryDiffRound,
  queryDiffClassOf,
  sealContainmentRound,
  sealRandomizedRound,
  sealSixArmRound,
  sealStoredRound,
  STORE_THEN_TRIGGER,
  type JudgedQueryDiffRound,
  type QueryDiffEvidence,
  type QueryDiffFallback,
} from '../projector/builders/query-differential.ts'
import { openJudgeBuffer } from '../projector/judge-buffer.ts'
import { replayBooleanPairBaseline, replayExchange } from '../prove-control-replay.ts'
import { actorRequestKeyOf, resolveQueryDifferentialArms } from '../prove-query-diff-arms.ts'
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
import { planStatementProbe, sendStatementProbe } from '../prove-statement-probe.ts'
import { recordedTrigger, triggerAfter, type RecordedTrigger } from '../prove-stored-trigger.ts'

/** A call naming no kernel class sends nothing: its builder names the gap. */
export const prepare: ArmPrepare<QueryDiffEvidence> = async ctx => {
  const vulnClass = queryDiffClassOf(ctx.input)
  return {
    kind: 'ready',
    evidence:
      vulnClass === null ? { kind: 'class_unresolved' } : await replayWindows(ctx, vulnClass),
  }
}

/** One window's verdict: its screen's, or that of the round's one proof window, after which no window is sent. */
type SettledWindow = Readonly<{ kind: 'screened' | 'proof_sent'; judged: JudgedQueryDiffRound }>

async function replayWindows(
  { core, state, input, usedPlaintexts }: RouteSettlementContext,
  vulnClass: NonNullable<ReturnType<typeof queryDiffClassOf>>,
): Promise<QueryDiffEvidence> {
  const pathTemplate = inferPathTemplate(input, state)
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
    replayExchange(core, state, withDateOf(src, baselineEx), swaps)
  const replayCtx = { core, state, input, usedPlaintexts, trueEx, falseEx, replay }
  const path = normalizePathTemplate(trueEx.path)
  // Every window is judged here, once: its verdict plans the next send, and the builder commits its effects.
  const buffer = openJudgeBuffer(core)
  let containmentCode: string | null = null
  const plan =
    vulnClass === 'sqli_boolean'
      ? planStatementProbe(core, state, { baselineEx, trueEx, falseEx }, replay)
      : ({ kind: 'not_probed', reason: `vuln_class_${vulnClass}` } as const)
  if (plan.kind === 'planned')
    for (const style of plan.styles) {
      const record = await sendStatementProbe(core, state, plan, style)
      const sealed = sealContainmentRound(core, state, record)
      if (sealed.kind !== 'sealed') {
        containmentCode ??= sealed.reason
        continue
      }
      const judged = buffer.judge(port => judgeQueryDiffRound(port, state, sealed.round))
      if (judged.verdict.confirmed) return { kind: 'contained', path, vulnClass, buffer, judged }
      containmentCode ??= queryDifferentialOutcomeOf(judged.verdict).reasonCode
    }
  const pair2 =
    resolved.pair2TrueEx && resolved.pair2FalseEx
      ? { trueEx: resolved.pair2TrueEx, falseEx: resolved.pair2FalseEx }
      : await replayFreshSecondPair(replayCtx, resolved.freshOperandReplay)

  const abba = [trueEx, falseEx, pair2.trueEx, pair2.falseEx]
  const first = await sixArmWindow(replayCtx, baselineEx, abba)
  if (first.kind === 'refused') return { ...first, path, trueEx }
  /** The window's screen verdict, or its randomized schedule's when entropy is the screen's one missing premise. */
  const judgeWindow = async (window: HostSixArmWindow): Promise<SettledWindow> => {
    const judged = buffer.judge(port =>
      judgeQueryDiffRound(port, state, sealSixArmRound(core, state, vulnClass, window)),
    )
    const screened = { kind: 'screened', judged } as const
    if (judged.verdict.reasonCode !== 'schedule_entropy_too_low') return screened
    const schedule = await randomizedWindow(replayCtx, baselineEx, window)
    if (schedule === null) return screened
    const proof = buffer.judge(port =>
      judgeQueryDiffRound(port, state, sealRandomizedRound(core, state, vulnClass, schedule)),
    )
    return { kind: 'proof_sent', judged: proof }
  }
  const fallbacks: QueryDiffFallback[] = []
  let last = await judgeWindow(first.window)
  const firstJudged = last.judged
  const framesBroken =
    last.kind === 'screened' && firstJudged.verdict.reasonCode === 'true_arm_error'
  if (framesBroken && isHttp2xx(baselineEx.status)) {
    for await (const { style: label, arms } of untriedBooleanStyleReplays(replayCtx)) {
      const styled = await sixArmWindow(replayCtx, baselineEx, arms)
      if (styled.kind === 'refused') {
        fallbacks.push({ label, ...styled })
        continue
      }
      last = await judgeWindow(styled.window)
      fallbacks.push({ label, kind: 'judged', judged: last.judged })
      if (last.kind === 'proof_sent') break
    }
  }
  const isOver = last.kind === 'proof_sent' || last.judged.verdict.confirmed
  const trigger = isOver ? null : recordedTrigger(state, trueEx, falseEx)
  if (trigger !== null) {
    const label = STORE_THEN_TRIGGER
    const stored = await storedRandomizedWindow(replayCtx, baselineEx, trigger)
    fallbacks.push(
      stored.kind === 'refused'
        ? { label, ...stored }
        : {
            label,
            kind: 'judged',
            judged: buffer.judge(port =>
              judgeQueryDiffRound(
                port,
                state,
                sealStoredRound(core, state, vulnClass, stored.schedule),
              ),
            ),
          },
    )
  }
  return {
    ...{ kind: 'windows', path, vulnClass, buffer, first: firstJudged },
    ...{ fallbacks, containmentCode },
  }
}

/**
 * `src` with its script-authored `Date` replaced by the baseline's. Byte-envelope parity lets `Date` differ per arm, so
 * re-sending each arm's own would freeze one value per polarity: a second leaf splitting true from false beside the
 * operand (`slot_unresolved`). With one shared value the operand alone moves. An absent `Date` on either side is kept
 * absent, for the kernel to judge.
 */
function withDateOf(
  src: RecordedRoundExchange,
  baselineEx: RecordedRoundExchange,
): RecordedRoundExchange {
  const date = headerCI(baselineEx.rawRequestHeaders, 'date')
  const name = Object.keys(src.rawRequestHeaders).find(k => k.trim().toLowerCase() === 'date')
  if (!date || name === undefined) return src
  return {
    ...src,
    rawRequestHeaders: asRawCallerHeaders({ ...src.rawRequestHeaders, [name]: date }),
  }
}

/**
 * P2-2D-4a2: the six-arm `observational_quotient` window (`kernel/causal/adapters/observational-quotient-adapter.ts`)
 * of a `query_differential` round:
 *  - recorded window: when the round recorded a repeat of its baseline before every ABBA arm (same actor,
 *    origin, method, request target and body: `actorRequestKeyOf`), `base_1 / base_2` are the two recorded baselines and `true_1 / false_1 / true_2 / false_2` the
 *    four settled ABBA arms, `false_2` the claim's probe (all six under one script-authored `Date`, or none);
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

/** `k` pairs' flat injected polarities, each pair's orientation one independent uniform CSPRNG bit (never redrawn). */
export const drawFirstOrderSchedule = (
  k: number = FIRST_ORDER_PAIR_FLOOR,
): readonly StoredPolarity[] =>
  Array.from({ length: k }, () => randomInt(2) === 0).flatMap((trueFirst): StoredPolarity[] =>
    trueFirst ? ['true', 'false'] : ['false', 'true'],
  )

/**
 * The first-order proof window: K = 16 fresh pairs of the screen's own frame with pairwise-disjoint canary words, then,
 * after every pre-window exchange committed, the orientation draw and one strict chain of `base_1`, `base_2` and the
 * pairs' arms: 34 exchanges. `null`: the screen's arms carry no host mint record. Transport failures throw.
 */
async function randomizedWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  { true_1, false_1 }: HostSixArmWindow,
): Promise<RandomizedSchedule<RecordedRoundExchange> | null> {
  const pairs = mintDisjointFreshPairs(ctx, true_1, false_1, FIRST_ORDER_PAIR_FLOOR)
  if (pairs === null) return null
  ctx.core.onCounter?.('coding_prove.query_diff.first_order_randomized_replay')
  const polarities = drawFirstOrderSchedule()
  const base_1 = await ctx.replay(baselineEx, [])
  const base_2 = await ctx.replay(baselineEx, [])
  const injected: { polarity: StoredPolarity; arm: RecordedRoundExchange }[] = []
  for (const [i, polarity] of polarities.entries()) {
    const pair = pairs[Math.floor(i / 2)]!
    const arm = await (polarity === 'true'
      ? ctx.replay(true_1, pair.t)
      : ctx.replay(false_1, pair.f))
    injected.push({ polarity, arm })
  }
  return { scheduleCustody: 'host_randomized', baselines: [base_1, base_2], injected }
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
 * and pair `j`'s two stores at steps `(2j, 2j + 1)` in orientation `o_j`, the recorded trigger read re-sent right after
 * every store (on the object that store created, when the trigger is bound to one): `2 + 2K` store -> trigger steps,
 * 140 exchanges, one strict chain on the round counter. The
 * pairing is fixed and public, so a clean twin that learns it from the operands' shared words still never learns the
 * orientations it must match. Refuses `operand_not_host_fresh` when the settled arms carry no host mint record;
 * transport failures throw.
 */
async function storedRandomizedWindow(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  trigger: RecordedTrigger,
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
    return { store, trigger: await ctx.replay(triggerAfter(trigger, store), []) }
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
    schedule: {
      scheduleCustody: 'host_randomized',
      triggerBinding: trigger.binding,
      baselines: [base_1, base_2],
      injected,
    },
  }
}

/**
 * The recorded six-arm window (`sixArmWindow`), or `null` when no baseline repeat precedes every ABBA arm, or when its
 * arms carry different script-authored `Date` values (the host then replays the window with one: `withDateOf`).
 */
function recordedWindow(
  state: RoundState,
  baselineEx: RecordedRoundExchange,
  [true_1, false_1, true_2, false_2]: readonly RecordedRoundExchange[],
): HostSixArmWindow | null {
  if (!true_1 || !false_1 || !true_2 || !false_2) return null
  const first = Math.min(...[true_1, false_1, true_2, false_2].map(e => e.seq))
  const baselineKey = actorRequestKeyOf(baselineEx)
  const repeats = state.exchanges.filter(e => e.seq < first && actorRequestKeyOf(e) === baselineKey)
  const at = repeats.findIndex(e => e.exchangeId === baselineEx.exchangeId)
  const [base_1, base_2] =
    at >= 0 && repeats[at + 1] !== undefined
      ? [baselineEx, repeats[at + 1]!]
      : at > 0
        ? [repeats[at - 1]!, baselineEx]
        : [baselineEx, undefined]
  if (base_2 === undefined) return null
  const window = { base_1, base_2, true_1, false_1, false_2, true_2 }
  const dates = Object.values(window).map(e => headerCI(e.rawRequestHeaders, 'date'))
  return new Set(dates).size === 1 ? window : null
}
