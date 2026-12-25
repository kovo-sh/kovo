/**
 * The live settlement of one oracle family through its pure projector (`layer: verify`, synchronous, zero sends): a
 * custody builder (`projector/builders/<name>.ts`) seals the finished round's host records into the projector's custody,
 * the family's `GENERATED_ORACLE_PROJECTORS` module hands it to the untouched kernel, and the builder relays the
 * kernel's own verdict. `settleThroughProjector` (one kernel input) and `projectLive` (a builder that judges several) cover
 * the graph projectors without witness pointers, whose whole kernel input is custody (`judgeKernelWithKis` is their one KIS tap);
 * `evaluateIdSlotRequest` covers the causal families, whose id-slot projector places the round's ledger.
 */
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import type { CausalProofFacadeResult, CausalProofRequest } from '../../../kernel/index.ts'
import type { ProjectorSettlementContext } from '../oracle-module-contract.ts'
import {
  GENERATED_ORACLE_PROJECTORS,
  type OracleFamily,
} from '../oracles/generated-oracle-projectors.ts'
import { evaluateCausalProofWithKis, type CausalKisCore } from '../prove-causal-authz-settlement.ts'
import { roundProbeOf, type RoundExecutionResult } from '../prove-round-state.ts'
import type { IdSlotProjectorModule } from './exchange-id-projector.ts'
import { judgeKernelWithKis, type JudgePort } from './kernel-kis-judge.ts'
import { liveInputOf } from './live-slot-facts.ts'
import type {
  ExchangeRef,
  ProjectionOutcome,
  ProveFact,
  UniversalProjectionInput,
  UniversalProjectorModule,
} from './universal-fact-projector.ts'

type Projectors = typeof GENERATED_ORACLE_PROJECTORS
type PartsOf<M> =
  M extends UniversalProjectorModule<string, infer E, infer C, infer V>
    ? { readonly exchange: E; readonly custody: C; readonly verdict: V }
    : never
type LiveParts = { [F in OracleFamily]: PartsOf<Projectors[F]> }
/** The families a builder may settle: a projector that reads its exchanges by id only (`defineGraphProjector`). */
type LiveFamily = {
  [F in OracleFamily]: ExchangeRef extends LiveParts[F]['exchange'] ? F : never
}[OracleFamily]
type LiveProjectors = {
  [F in LiveFamily]: {
    project(
      input: UniversalProjectionInput<ExchangeRef, LiveParts[F]['custody']>,
    ): ProjectionOutcome<LiveParts[F]['verdict']>
  }
}

/** A builder's reading of the round: sealed custody plus its verdict relay, or the round settled before any kernel call. */
export type LiveCustody<C, V> =
  | {
      readonly kind: 'sealed'
      readonly custody: C
      readonly relay: (verdict: V) => RoundExecutionResult
    }
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }

/**
 * The kernel verdict `family`'s projector relays on sealed live custody (a refusal is a builder bug: it throws), confirmed
 * AND rejected accounted for on the run's KIS port: the snapshot the family's own codec captured, or `probeIds` when its
 * projector settles `direct` (no codec).
 */
function judgeProjected<F extends LiveFamily>(
  core: JudgePort,
  family: F,
  custody: LiveParts[F]['custody'],
  probeIds: readonly string[],
): LiveParts[F]['verdict'] {
  const projectors: LiveProjectors = GENERATED_ORACLE_PROJECTORS
  const judged = judgeKernelWithKis(core, {
    family,
    evaluate: () => {
      const out = projectors[family].project({
        facts: [],
        custody,
        anonControls: { kind: 'explicit' },
        meta: { opId: null, failedStage: null, personas: [] },
        kernel: core.kernel,
      })
      // A refusal means the builder sealed a required field empty: fail closed, no verdict.
      if (out.kind === 'refused')
        throw new Error(
          `${family} projector refused a live round: ${JSON.stringify(out.refusal)}`,
        )
      return out.result
    },
    veto: () => null,
    capture: ({ verdict: settled }) =>
      settled.kind === 'direct'
        ? { kind: 'direct', probeIds }
        : { kind: 'codec', seal: port => port.onProjectorSettled(settled.snapshot) },
  })
  return judged.verdict.verdict
}

/**
 * {@link judgeProjected} for a builder that judges sealed inputs of its own. It names no probe, so a `direct` family
 * settled here registers none; such a builder calls `judgeKernelWithKis` itself to account for its rounds.
 */
export const projectLive = <F extends LiveFamily>(
  core: JudgePort,
  family: F,
  custody: LiveParts[F]['custody'],
): LiveParts[F]['verdict'] => judgeProjected(core, family, custody, [])

/** Settle a round through `family`'s projector over the custody `build` seals from the host's records. */
export function settleThroughProjector<
  F extends LiveFamily,
  X extends ProjectorSettlementContext = ProjectorSettlementContext,
>(
  family: F,
  build: (ctx: X) => LiveCustody<LiveParts[F]['custody'], LiveParts[F]['verdict']>,
): (ctx: X) => RoundExecutionResult {
  return ctx => {
    const built = build(ctx)
    if (built.kind === 'settled') return built.result
    const probe = roundProbeOf(ctx.state)
    const probeIds = probe === undefined ? [] : [probe.exchangeId]
    return built.relay(judgeProjected(ctx.core, family, built.custody, probeIds))
  }
}

/**
 * Evaluate a causal family's kernel request as its id-slot projector assembles it (cited ids from the tagged facts, the
 * ledger from their order, every other field sealed custody), through the run's one KIS tap.
 */
export function evaluateIdSlotRequest<C, I extends CausalProofRequest>(
  core: CausalKisCore,
  projector: IdSlotProjectorModule<string, RawFactExchangeInput, C, I>,
  facts: readonly ProveFact<RawFactExchangeInput>[],
  custody: C,
): { readonly request: I; readonly result: CausalProofFacadeResult } {
  const request = liveInputOf(projector.family, projector.assemble({ facts, custody }))
  return { request, result: evaluateCausalProofWithKis(core, request) }
}
