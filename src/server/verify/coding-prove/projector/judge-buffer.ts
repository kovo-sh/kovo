/**
 * The buffered kernel judge of one settlement pass (`layer: verify`, synchronous, zero sends): how an arm whose next send
 * depends on the kernel's last verdict (a re-arm, a re-settled sub-round, a sweep's representative) evaluates once.
 *
 *   - Preparation (`preparations/<name>.ts`) puts every request on the wire. Where the round reaches a kernel it judges
 *     there, live and once, and carries on from that verdict. The evaluation's effects (KIS captures, counters, settlement
 *     tap records) are held: each evaluation runs inside its own settlement tap, so nothing of it is observable yet.
 *   - The custody builder (`projector/builders/<name>.ts`) commits the pass: every adopted evaluation's effects, once and
 *     in the order the round reached them, then the standing result.
 *
 * Fail closed: a judge that throws holds nothing, a preparation that throws never reaches its commit, and a confirmation
 * no evaluation of the pass backs is never sealed.
 */
import { defineContract, maskedFact, pre } from '../../../core/contracts/index.ts'
import type { ProveKernelSnapshotPort } from '../prove-host-port-seams.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import {
  commitSettlementTap,
  openSettlementTap,
  tapSettlement,
} from '../prove-settlement-tenancy-tap.ts'
import type { JudgePort } from './kernel-kis-judge.ts'

/** A pass seals a confirmation only when one of its own kernel evaluations returned it. */
const KERNEL_BACKED = defineContract('verify.prove.pre_kernel_never_confirmed', 'soundness')

/** One finished kernel evaluation: its value, and its effects until a commit releases them (at most once). */
export interface HeldJudgment<T> {
  readonly value: T
  readonly release: () => void
}

/** What a preparation hands its builder: the pass's evaluations and the result that stands on them. */
export interface SealedRound {
  readonly commit: () => RoundExecutionResult
}

/** One settlement pass's evaluations, in the order its preparation reached them. */
export interface JudgeBuffer {
  /** Evaluate now, its effects held outside the pass: a preparation adopts it, or drops it with every effect. */
  readonly hold: <T>(evaluate: (port: JudgePort) => T) => HeldJudgment<T>
  /** Join a held evaluation to the pass; `result`, the reading of it the round may stand on, is backed from here on. */
  readonly adopt: (
    held: HeldJudgment<unknown>,
    result: RoundExecutionResult,
  ) => RoundExecutionResult
  /** Evaluate now as part of the pass, for a reading that settles nothing by itself. */
  readonly judge: <T>(evaluate: (port: JudgePort) => T) => T
  /** Evaluate one settlement now as part of the pass. */
  readonly settle: (evaluate: (port: JudgePort) => RoundExecutionResult) => RoundExecutionResult
  /** `earlier` relabelled (a hint, a receipt field, typed facts): backed by the same evaluation, never upgraded. */
  readonly relay: (
    earlier: RoundExecutionResult,
    label: (verdict: RoundExecutionResult) => RoundExecutionResult,
  ) => RoundExecutionResult
  /** Release the effects of every evaluation of the pass, in order. */
  readonly commit: () => void
  /** Close the pass on the result that stands: a backed one, or a host gap that never reached a kernel. */
  readonly seal: (standing: RoundExecutionResult) => SealedRound
}

type Effects = (() => void)[]

/** `live` with every effect queued instead of run; the kernel is the live one. */
function heldPortOf(live: JudgePort, effects: Effects): JudgePort {
  const queued =
    <A extends readonly unknown[]>(run: (...args: A) => void) =>
    (...args: A): void =>
      void effects.push(() => run(...args))
  const heldSnapshotsOf = (port: ProveKernelSnapshotPort): ProveKernelSnapshotPort =>
    port.kind === 'unavailable'
      ? port
      : {
          kind: 'bound',
          onRbacKernel: queued(port.onRbacKernel),
          onTenancyCanaryEvaluated: queued(port.onTenancyCanaryEvaluated),
          onProjectorSettled: queued(port.onProjectorSettled),
          onCausalProofEvaluated: queued(port.onCausalProofEvaluated),
          onScenarioOracleEvaluated: queued(port.onScenarioOracleEvaluated),
          onDirectKernelEvaluated: queued(port.onDirectKernelEvaluated),
        }
  return {
    kernel: live.kernel,
    kernelSnapshots: heldSnapshotsOf(live.kernelSnapshots),
    onCounter: queued((name: string, delta?: number) => live.onCounter?.(name, delta)),
  }
}

function holdJudgment<T>(live: JudgePort, evaluate: (port: JudgePort) => T): HeldJudgment<T> {
  const tap = openSettlementTap()
  const effects: Effects = []
  const value = tapSettlement(tap, () => evaluate(heldPortOf(live, effects)))
  let released = false
  return {
    value,
    release: () => {
      if (released) return
      released = true
      commitSettlementTap(tap)
      for (const run of effects) run()
    },
  }
}

export function openJudgeBuffer(live: JudgePort): JudgeBuffer {
  const pass: HeldJudgment<unknown>[] = []
  const backed = new Set<RoundExecutionResult>()
  const hold: JudgeBuffer['hold'] = evaluate => holdJudgment(live, evaluate)
  const adopt: JudgeBuffer['adopt'] = (held, result) => {
    pass.push(held)
    backed.add(result)
    return result
  }
  const commit = (): void => {
    for (const held of pass) held.release()
  }
  return {
    hold,
    adopt,
    judge: evaluate => {
      const held = hold(evaluate)
      pass.push(held)
      return held.value
    },
    settle: evaluate => {
      const held = hold(evaluate)
      return adopt(held, held.value)
    },
    relay: (earlier, label) => {
      const relayed = label(earlier)
      if (backed.has(earlier) && relayed.confirmed === earlier.confirmed) backed.add(relayed)
      return relayed
    },
    commit,
    seal: standing => {
      pre(KERNEL_BACKED, !standing.confirmed || backed.has(standing), {
        evaluations: pass.length,
        reason: maskedFact(standing.reasonCode),
      })
      return {
        commit: () => {
          commit()
          return standing
        },
      }
    },
  }
}
