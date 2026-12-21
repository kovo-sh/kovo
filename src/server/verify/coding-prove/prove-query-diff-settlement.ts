/**
 * Query-differential settlement (`layer: verify`; the `query_differential` arm, `oracles/query-differential.settle.ts`): the
 * round's boolean pairs (host-replayed base / second pair / untried styles when missing) judged by the untouched
 * non-authz custody kernel. The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { QuotientCanary } from '../../kernel/causal/effects/observational-quotient-effect.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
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
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { replayFreshSecondPair, untriedBooleanStyleReplays } from './prove-query-diff-replays.ts'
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
  const [t, f] = [unicodeTokens(trueText), unicodeTokens(falseText)]
  const words = t.length === f.length ? [...new Set(t.filter((w, i) => w !== f[i]))] : []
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

  const baseline = toOutcomeOracleExchange(baselineEx)
  const settleArms = (arms: readonly RecordedRoundExchange[]): NonAuthzCustodyOutcome => {
    const [t1, f1, t2, f2] = arms.map(toOutcomeOracleExchange)
    const pair = (t: typeof t1, f: typeof f1) => ({ trueStep: t!, falseStep: f! })
    const roundCanaries = {
      round_1: roundCanaryOf(state, arms[0]!, arms[1]!),
      round_2: roundCanaryOf(state, arms[2]!, arms[3]!),
    }
    const input = { vulnClass, baseline, pair1: pair(t1, f1), pair2: pair(t2, f2), roundCanaries }
    return dispatchNonAuthzCustody({ family: 'query_differential', input })
  }
  let arms = [trueEx, falseEx, pair2.trueEx, pair2.falseEx]
  let out = settleArms(arms)
  const replays: string[] = []
  if (out.reasonCode === 'identical_error_envelopes' && isHttp2xx(baselineEx.status)) {
    for await (const replay of untriedBooleanStyleReplays(replayCtx)) {
      const styled = settleArms(replay.arms)
      replays.push(`${replay.style} -> ${styled.reasonCode}`)
      if (!styled.confirmed) continue
      ;[arms, out] = [replay.arms, styled]
      break
    }
  }
  const replayNote =
    replays.length > 0 ? `; host replayed untried boolean styles: ${replays.join(', ')}` : ''
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    exchangeIds: [baselineEx, ...arms].map(e => e.exchangeId),
  }
  return relayCustodyOutcome(
    out,
    normalizePathTemplate(trueEx.path),
    receipt,
    `${out.reason}${replayNote}`,
  )
}
