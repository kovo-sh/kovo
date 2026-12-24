/**
 * Sealed judgments (`layer: verify`, synchronous, zero sends): how an arm whose next send depends on the kernel's last
 * verdict (a re-arm, a re-settled sub-round, a sweep's representative) still settles in its custody builder.
 *
 *   - Preparation (`preparations/<name>.ts`) puts every request on the wire. Where the round reaches a kernel, it seals
 *     that evaluation as a {@link Judge}, a synchronous function of the {@link JudgePort} over facts already recorded,
 *     and carries on from its EXPECTED verdict: the pure kernel's reading with the KIS tap, the settlement tap and the counters muted.
 *   - The builder (`projector/builders/<name>.ts`) runs every sealed judgment live, once and in the order the round
 *     reached them ({@link judgeSealedRound}), and relays the standing one. Only a live run captures a KIS or counts.
 *
 * Fail closed: an expected confirmation no sealed judgment backs is never sealed, and a live verdict that disagrees with
 * its expected one throws (the judge read something that was not sealed), so preparation can never settle a round.
 */
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { openSettlementTap, tapSettlement } from '../prove-settlement-tenancy-tap.ts'

/** All a judge may reach: the pure kernel, the run's KIS tap and its counters (never the wire). */
export type JudgePort = Pick<ProveHostCore, 'kernel' | 'kernelSnapshots' | 'onCounter'>

/** The verdict a planned result stands for, under the port the calling judge runs on. */
type VerdictOf = (earlier: RoundExecutionResult) => RoundExecutionResult

/** One settlement as a synchronous function of the port; `verdictOf` reads an earlier judgment it builds on. */
export type Judge = (port: JudgePort, verdictOf: VerdictOf) => RoundExecutionResult

interface Judgment {
  readonly expected: RoundExecutionResult
  readonly judge: Judge
  /** The one live verdict (`null` until its builder ran): a judgment a later pass adopts again is never re-captured. */
  live: RoundExecutionResult | null
}

/** The judgment behind each expected verdict, by result identity (a round's read bracket outlives one settlement pass). */
const JUDGMENT_OF = new WeakMap<RoundExecutionResult, Judgment>()

/** One settlement pass's judgments, in the order its preparation reached them. */
export interface SettlementPlan {
  /** The port expected verdicts are read on ({@link planned}). */
  readonly muted: JudgePort
  readonly judgments: Judgment[]
}

/** What a preparation hands its builder: every judgment of the pass and the result that stands. */
export interface SealedRound {
  readonly judgments: readonly Judgment[]
  readonly standing: RoundExecutionResult
}

export const newSettlementPlan = ({ kernel }: Pick<JudgePort, 'kernel'>): SettlementPlan => ({
  muted: {
    kernel,
    kernelSnapshots: { kind: 'unavailable', reason: 'settlement_planning' },
    onCounter: undefined,
  },
  judgments: [],
})

/** Read the pure kernel only to plan: no KIS capture, no counter, and the round's settlement tap never sees it. */
export const planned = <T>(plan: SettlementPlan, read: (muted: JudgePort) => T): T =>
  tapSettlement(openSettlementTap(), () => read(plan.muted))

/** Seal `judge`, whose verdict on the plan's muted port is already known to be `expected`. */
export function sealExpected(
  plan: SettlementPlan,
  expected: RoundExecutionResult,
  judge: Judge,
): RoundExecutionResult {
  // A judge relaying an earlier judgment's own result adds nothing to seal.
  if (JUDGMENT_OF.has(expected)) return expected
  const judgment: Judgment = { expected, judge, live: null }
  JUDGMENT_OF.set(expected, judgment)
  plan.judgments.push(judgment)
  return expected
}

/** Seal one settlement at the point the round reaches it; returns the expected verdict the preparation plans from. */
export const sealJudgment = (plan: SettlementPlan, judge: Judge): RoundExecutionResult =>
  sealExpected(
    plan,
    planned(plan, muted => judge(muted, earlier => earlier)),
    judge,
  )

/** `earlier` relabelled by the pure `relay` (a hint, a receipt field, typed facts): sealed on the same judgment. */
export const sealRelay = (
  plan: SettlementPlan,
  earlier: RoundExecutionResult,
  relay: (verdict: RoundExecutionResult) => RoundExecutionResult,
): RoundExecutionResult => {
  const relayed = relay(earlier)
  if (relayed === earlier) return earlier
  return sealExpected(plan, relayed, (_port, verdictOf) => relay(verdictOf(earlier)))
}

/** Close a pass on the result that stands: a sealed judgment's, or a host gap that never reached a kernel. */
export function sealRound(plan: SettlementPlan, standing: RoundExecutionResult): SealedRound {
  requireBacked(standing)
  return { judgments: plan.judgments, standing }
}

/** Run every judgment of the pass live, in order, and relay the one that stands. */
export function judgeSealedRound(port: JudgePort, round: SealedRound): RoundExecutionResult {
  for (const judgment of round.judgments) judgeLive(port, judgment)
  return liveVerdictOf(port, round.standing)
}

function judgeLive(port: JudgePort, judgment: Judgment): RoundExecutionResult {
  if (judgment.live !== null) return judgment.live
  const live = judgment.judge(port, earlier => liveVerdictOf(port, earlier))
  const { expected } = judgment
  if (live.confirmed !== expected.confirmed || live.reasonCode !== expected.reasonCode)
    throw new Error(
      `sealed judgment diverged: expected ${expected.reasonCode}, judged ${live.reasonCode}`,
    )
  judgment.live = live
  return live
}

function liveVerdictOf(port: JudgePort, expected: RoundExecutionResult): RoundExecutionResult {
  const judgment = JUDGMENT_OF.get(expected)
  if (judgment !== undefined) return judgeLive(port, judgment)
  requireBacked(expected)
  return expected
}

/** A host gap may stand on its own; a confirmation only ever stands on the kernel judgment that produced it. */
function requireBacked(result: RoundExecutionResult): void {
  if (result.confirmed && !JUDGMENT_OF.has(result))
    throw new Error(`confirmation without a sealed judgment (${result.reasonCode})`)
}
