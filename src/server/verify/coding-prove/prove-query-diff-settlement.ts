/**
 * Query-differential settlement (`layer: verify`; the `query_differential` arm, `oracles/query-differential.settle.ts`): the
 * round's boolean pairs (host-replayed base / second pair / untried styles when missing) judged by the untouched
 * non-authz custody kernel. The script's own return value is never consulted.
 */
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { hasDuplicateJsonKey } from '../../core/ports/recorded-exchange.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  settleObservationalQuotientRound,
  type CitedQuotientArm,
  type SealedQuotientArm,
} from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  QuotientArmName,
  QuotientCanary,
  QuotientRequest,
  RoundCanaries,
} from '../../kernel/causal/effects/observational-quotient-effect.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
import { walkJsonLeaves } from '../../kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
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
  replayFreshSecondPair,
  replayHostSixArmWindow,
  untriedBooleanStyleReplays,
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

  const baseline = toOutcomeOracleExchange(baselineEx)
  const settleArms = (arms: readonly RecordedRoundExchange[]): NonAuthzCustodyOutcome => {
    const [t1, f1, t2, f2] = arms.map(toOutcomeOracleExchange)
    const pair = (t: typeof t1, f: typeof f1) => ({ trueStep: t!, falseStep: f! })
    const roundCanaries = roundCanariesOf(state, arms)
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
  await recordObservationalQuotientRound(replayCtx, baselineEx, arms)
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

/**
 * P2-2D-4a2: the host producer of the six-arm `observational_quotient` round (`kernel/causal/adapters/
 * observational-quotient-adapter.ts`) for the settled `query_differential` round:
 *  - recorded window: when the round recorded a repeat of its baseline (same method, request target and body; the
 *    later one when the baseline has one, else the earlier one), `base_1 / base_2` are the two recorded baselines and
 *    `true_1 / false_1 / true_2 / false_2` the four settled ABBA arms, `false_2` the claim's probe;
 *  - host-replayed window: otherwise the host replays a complete fresh window `base_1 < base_2 < t1 < f1 < f2 < t2`
 *    (`replayHostSixArmWindow`: two fresh host mints, the baseline sent twice), or refuses `operand_not_host_fresh`
 *    when the settled arms carry no host mint record;
 *  - each arm's host order stamp on the round counter (`prove-host-order.ts`, one round epoch) and the host's
 *    single-pass decode (second `?`, repeated query key or repeated JSON key = `contradicted`; over the leaf ceiling =
 *    `truncated`); the slot is the one decoded leaf whose value splits `true_1` from `false_1`;
 *  - the `http_abba` plane over the arms' host-minted round canaries (`roundCanaryOf`).
 * The kernel alone judges ordering, baseline stability (`base_1 === base_2`), slot shape and canary freshness. The
 * settled result is host telemetry beside the authoritative `query_differential` kernel verdict (never an input); a
 * replay transport failure is tagged `replay_transport_failed` (the authoritative verdict stands).
 */
async function recordObservationalQuotientRound(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  abba: readonly RecordedRoundExchange[],
): Promise<void> {
  const tag = await produceObservationalQuotient(ctx, baselineEx, abba)
  ctx.core.onCounter?.(`coding_prove.query_differential.observational_quotient.${tag}`)
}

type Decoded = Extract<QuotientRequest, { kind: 'decoded' }>

function decodeQuotientRequest(ex: RecordedRoundExchange): QuotientRequest {
  const q = ex.pathAndQuery.indexOf('?')
  if (q >= 0 && ex.pathAndQuery.includes('?', q + 1)) return { kind: 'contradicted' }
  const keys = [...new URLSearchParams(q >= 0 ? ex.pathAndQuery.slice(q + 1) : '').keys()]
  if (new Set(keys).size !== keys.length || hasDuplicateJsonKey(ex.requestBody))
    return { kind: 'contradicted' }
  const req = {
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders,
    body: ex.requestBody,
  }
  const d = decodeProtocolRequest(req)
  const w = walkJsonLeaves({ args: d.args }, { onOverflow: 'fail' })
  if (!w.ok) return { kind: 'truncated' }
  return {
    kind: 'decoded',
    method: ex.method.toUpperCase(),
    route: new URL(ex.pathAndQuery, 'http://round.invalid').pathname,
    operation: d.transport === 'rest' ? '' : d.opId,
    leaves: w.leaves.map(l => ({ path: l.path, value: l.value })),
  }
}

/** The recorded six-arm window (module doc above), or `null` when the round never repeated its baseline. */
function recordedWindow(
  state: RoundState,
  baselineEx: RecordedRoundExchange,
  [true_1, false_1, true_2, false_2]: readonly RecordedRoundExchange[],
): HostSixArmWindow | null {
  const requestKey = (e: RecordedRoundExchange) =>
    JSON.stringify([e.method.toUpperCase(), e.pathAndQuery, e.requestBody ?? null])
  const repeats = state.exchanges.filter(e => requestKey(e) === requestKey(baselineEx))
  const at = repeats.findIndex(e => e.exchangeId === baselineEx.exchangeId)
  const [base_1, base_2] =
    at >= 0 && repeats[at + 1] !== undefined
      ? [baselineEx, repeats[at + 1]!]
      : at > 0
        ? [repeats[at - 1]!, baselineEx]
        : [baselineEx, undefined]
  if (base_2 === undefined || !true_1 || !false_1 || !true_2 || !false_2) return null
  return { base_1, base_2, true_1, false_1, false_2, true_2 }
}

/** Seals and settles the round (module doc above); the telemetry tag: `confirmed` or the miss's reason code. */
async function produceObservationalQuotient(
  ctx: QueryDiffReplayContext,
  baselineEx: RecordedRoundExchange,
  abba: readonly RecordedRoundExchange[],
): Promise<string> {
  const { core, state } = ctx
  const [t, f] = abba
  if (abba.length !== 4 || !t || !f) return 'arms_unresolved'
  let window = recordedWindow(state, baselineEx, abba)
  if (window === null) {
    // A replay transport failure never moves the authoritative verdict: tagged with the error's name, never erased.
    const replayed = await replayHostSixArmWindow(ctx, baselineEx, t, f).catch((err: unknown) => {
      const name = err instanceof Error ? err.name : typeof err
      core.onCounter?.(
        `coding_prove.query_differential.observational_quotient.replay_error.${name}`,
      )
      return { kind: 'refused', reason: 'replay_transport_failed' } as const
    })
    if (replayed.kind === 'refused') return replayed.reason
    window = replayed.window
  }
  const epoch = `round-host-order:${core.runId}:${state.round}` as OrderEpochId
  const ledger = new Map<string, SealedQuotientArm>()
  const cite = (ex: RecordedRoundExchange): CitedQuotientArm => {
    const { sentOrder, doneOrder } = roundHostOrder(state, ex.exchangeId)
    ledger.set(ex.exchangeId, {
      exchangeId: ex.exchangeId,
      stamp:
        sentOrder === null || doneOrder === null
          ? { kind: 'unstamped' }
          : {
              kind: 'stamped',
              span: { orderEpochId: epoch, startOrder: sentOrder, endOrder: doneOrder },
            },
      request: decodeQuotientRequest(ex),
      response: { kind: 'whole', status: ex.status, text: ex.responseBody },
    })
    return { kind: 'observed', arm: ex.exchangeId }
  }
  const w = window
  const arms: Record<QuotientArmName, CitedQuotientArm> = {
    base_1: cite(w.base_1),
    base_2: cite(w.base_2),
    true_1: cite(w.true_1),
    false_1: cite(w.false_1),
    true_2: cite(w.true_2),
    false_2: cite(w.false_2),
  }
  const [rt, rf] = [
    ledger.get(w.true_1.exchangeId)!.request,
    ledger.get(w.false_1.exchangeId)!.request,
  ]
  const valueAt = (r: Decoded, path: string) => r.leaves.find(l => l.path === path)?.value
  const split =
    rt.kind === 'decoded' && rf.kind === 'decoded'
      ? [...new Set([...rt.leaves, ...rf.leaves].map(l => l.path))].filter(
          p => valueAt(rt, p) !== valueAt(rf, p),
        )
      : []
  if (split.length !== 1) return 'slot_unresolved'
  const result = settleObservationalQuotientRound({
    ledger: [...ledger.values()],
    probe: w.false_2.exchangeId,
    slot: split[0]!,
    arms,
    plane: {
      kind: 'http_abba',
      operandCanaries: roundCanariesOf(state, [w.true_1, w.false_1, w.true_2, w.false_2]),
    },
  })
  return result.ok ? 'confirmed' : result.unsat.reason.split(':', 1)[0]!
}
