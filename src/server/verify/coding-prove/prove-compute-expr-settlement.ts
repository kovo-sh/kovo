/**
 * `compute_expr` round settlement (`layer: verify`): same-exchange and stored/workflow (`mode: 'stored'`) custody
 * assembly for the untouched `compute_expr` kernel (the verbatim handle-swapping replay is `prove-control-replay.ts`
 * `replayExchange`). A stored step's render is the whole `kovo.settle` series that re-reads it: earlier (pending)
 * reads ride as the kernel's `pendingReads`, the settled last read is the eval witness; series selection, order and
 * same-request checks stay in the kernel.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { ComputeExprVulnClass } from '../../kernel/oracles/compute-expr.ts'
import {
  dispatchNonAuthzCustody,
  dispatchStoredComputeExprCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import {
  recordAlgebraicEvalRound,
  type AlgebraicEvalProducerInput,
  type HostEvalChallenge,
  type HostEvalDelivery,
} from './prove-algebraic-eval-producer.ts'
import { attestComputeExprActorBoundary } from './prove-compute-expr-actor-boundary.ts'
import {
  replayDifferentialArm,
  replayExchange,
  replayTwinnedChallenge,
  type ControlReplayOutcome,
} from './prove-control-replay.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintMathChallenge, mintMathTwins } from './prove-host-mints.ts'
import { settledKernelClass } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type MathMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'
import { relayCustodyOutcome, rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  STORED_CHOREOGRAPHY_HINT,
  STORED_SECOND_CHALLENGE_HINT,
} from './oracle-spec-recipe-copy.ts'

/** The kernel class domain of the compute-expr settlement (exhaustive over the kernel type). */
const COMPUTE_EXPR_CLASSES = { ssti: true, cmdi: true, code_eval: true } as const satisfies Record<
  ComputeExprVulnClass,
  true
>

/** Fail closed when neither the mode, the oracle name nor a registry mode of the route is a kernel class here; the
 * hint lists the settlement's kernel classes as the valid `--mode` values. */
export const kernelClassUnresolved = (
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  classes: Readonly<Record<string, true>>,
): RoundExecutionResult =>
  rejectedSettlement(
    pathTemplate,
    'kernel_class_unresolved',
    `oracle ${input.oracle} (mode ${input.mode ?? 'unset'}) names no kernel class this settlement evaluates; ` +
      `re-run with --mode ${Object.keys(classes).join('|')}`,
  )

export async function settleComputeExpr(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = settledKernelClass(input.oracle, input.mode, COMPUTE_EXPR_CLASSES)
  if (vulnClass === null) return kernelClassUnresolved(input, pathTemplate, COMPUTE_EXPR_CLASSES)
  // `mode: 'stored'` or any `afterRead` readback: 2-step store -> render custody; otherwise same-exchange (default).
  if (input.mode === 'stored' || state.exchanges.some(e => e.roleTag === 'afterRead'))
    return settleStoredComputeExpr(core, state, pathTemplate, vulnClass, usedPlaintexts)

  const usedChallenges = state.mathChallenges
    .map(mc => ({
      mc,
      ex: state.exchanges.find(e => e.usedHandles.includes(mc.exprHandle)),
      benignEx: state.exchanges.find(e => e.usedHandles.includes(mc.benignHandle)),
    }))
    .filter((row): row is UsedChallenge => row.ex !== undefined)

  if (usedChallenges.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'missing_host_math_challenge',
      'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.',
    )
  }

  const first = usedChallenges[0]!
  const arms = first.benignEx
    ? await scriptControlArms(
        { core, state, usedPlaintexts, vulnClass },
        { ...first, benignEx: first.benignEx },
        usedChallenges[1],
      )
    : await replayedControlArms({ core, state, usedPlaintexts, vulnClass }, first)
  if (arms.kind === 'refused') {
    return rejectedSettlement(
      normalizePathTemplate(first.ex.path),
      'missing_benign_control',
      'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression ' +
        `(host control replay refused: ${arms.refusal}).`,
    )
  }
  const { benignEx, aEx, secondMc, secondEx } = arms
  const twinned = await twinnedChallenges(core, state, [
    { mc: first.mc, delivery: { kind: 'same_exchange', arm: aEx } },
    { mc: secondMc, delivery: { kind: 'same_exchange', arm: secondEx } },
  ])
  const actorBoundary = await attestComputeExprActorBoundary(core, state, secondEx)
  recordTwinnedRound(core, state, { kind: 'same_exchange', arm: benignEx }, twinned, actorBoundary)
  const out: NonAuthzCustodyOutcome = dispatchNonAuthzCustody({
    family: 'compute_expr',
    input: {
      vulnClass,
      actorBoundary,
      benignControl: {
        literal: first.mc.benignLiteral,
        exchange: toOutcomeOracleExchange(benignEx),
      },
      challengeA: {
        expr: first.mc.expr,
        factors: first.mc.factors,
        expected: first.mc.expected,
        operator: first.mc.challenge.operator,
        exchange: toOutcomeOracleExchange(aEx),
      },
      challengeB: {
        expr: secondMc.expr,
        factors: secondMc.factors,
        expected: secondMc.expected,
        operator: secondMc.challenge.operator,
        exchange: toOutcomeOracleExchange(secondEx),
      },
    },
  })

  return relayCustodyOutcome(out, normalizePathTemplate(first.ex.path), {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    exchangeIds: [benignEx.exchangeId, aEx.exchangeId, secondEx.exchangeId],
  })
}

/**
 * Host twin auto-replay for the `algebraic_eval` round: per settled challenge, in order, its byte-exact separator twin
 * and malformed-eval deletion twin, then the challenge re-sent in its own slot (`replayTwinnedChallenge`). Runs before
 * the actor-boundary attestation, so a lower-tier replay still follows every challenge. `null`: a challenge expression
 * carries no in-order operands, so no twin exists to replay (nothing is sent for it or any later challenge).
 */
async function twinnedChallenges(
  core: ProveHostCore,
  state: RoundState,
  settled: readonly { readonly mc: MathMintRecord; readonly delivery: HostEvalDelivery }[],
): Promise<HostEvalChallenge[] | null> {
  const out: HostEvalChallenge[] = []
  for (const { mc, delivery } of settled) {
    const twins = mintMathTwins(state, mc)
    if (twins === null) return null
    const r = await replayTwinnedChallenge(core, state, delivery, mc.exprHandle, twins)
    out.push({
      factors: mc.factors,
      operator: mc.challenge.operator,
      delivery: r.challenge,
      twins: { separator: r.separatorTwin, malformed: r.malformedTwin },
    })
  }
  return out
}

/** Seal the twinned challenges' `algebraic_eval` round (probe: the last challenge's evaluated arm) as host telemetry. */
function recordTwinnedRound(
  core: ProveHostCore,
  state: RoundState,
  control: HostEvalDelivery,
  challenges: readonly HostEvalChallenge[] | null,
  actorBoundary: AlgebraicEvalProducerInput['actorBoundary'],
): void {
  const last = challenges?.at(-1)
  if (!challenges || !last) {
    core.onCounter?.('coding_prove.compute_expr.algebraic_eval.twin_unresolved')
    return
  }
  const probe = last.delivery.kind === 'stored' ? last.delivery.render : last.delivery.arm
  recordAlgebraicEvalRound(core, state, {
    control,
    challenges,
    actorBoundary,
    probe: probe.exchangeId,
  })
}

interface UsedChallenge {
  readonly mc: MathMintRecord
  readonly ex: RecordedRoundExchange
  readonly benignEx: RecordedRoundExchange | undefined
}

/** The same-exchange custody arms: benign control, challenge A and challenge B (with B's host-minted challenge). */
type ComputeExprArms =
  | {
      readonly kind: 'arms'
      readonly benignEx: RecordedRoundExchange
      readonly aEx: RecordedRoundExchange
      readonly secondMc: MathMintRecord
      readonly secondEx: RecordedRoundExchange
    }
  | Extract<ControlReplayOutcome, { kind: 'refused' }>

interface ArmsContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly usedPlaintexts: Set<string>
  readonly vulnClass: ComputeExprVulnClass
}

const mintSiblingChallenge = (
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  vulnClass: ComputeExprVulnClass,
  mc: MathMintRecord,
): MathMintRecord =>
  mintMathChallenge(core, state, usedPlaintexts, {
    openDelim: mc.openDelim,
    closeDelim: mc.closeDelim,
    template: mc.template,
    mode: vulnClass,
  })

/** The script sent the benign control: its arms stand; a single challenge gets a host-replayed sibling B. */
async function scriptControlArms(
  { core, state, usedPlaintexts, vulnClass }: ArmsContext,
  first: UsedChallenge & { readonly benignEx: RecordedRoundExchange },
  second: UsedChallenge | undefined,
): Promise<ComputeExprArms> {
  const { benignEx } = first
  if (second)
    return { kind: 'arms', benignEx, aEx: first.ex, secondMc: second.mc, secondEx: second.ex }
  const secondMc = mintSiblingChallenge(core, state, usedPlaintexts, vulnClass, first.mc)
  const secondEx = await replayExchange(core, state, first.ex, [
    [first.mc.exprHandle, secondMc.exprHandle],
  ])
  return { kind: 'arms', benignEx, aEx: first.ex, secondMc, secondEx }
}

/**
 * No script-sent benign control: the host re-runs the full `control -> A -> B` sequence from challenge A's recorded
 * request (benign literal, then A, then a fresh sibling B, in A's slot) behind every script exchange, never
 * backfilling a control after the script's A already reached the target.
 */
async function replayedControlArms(
  { core, state, usedPlaintexts, vulnClass }: ArmsContext,
  first: UsedChallenge,
): Promise<ComputeExprArms> {
  const secondMc = mintSiblingChallenge(core, state, usedPlaintexts, vulnClass, first.mc)
  const family = 'compute_expr'
  const { exprHandle, benignHandle } = first.mc
  const replayed = await replayDifferentialArm(core, state, {
    family,
    steps: [
      { src: first.ex, swap: { family, arm: 'control', exprHandle, benignHandle } },
      { src: first.ex, swap: { family, arm: 'challenge_a' } },
      {
        src: first.ex,
        swap: { family, arm: 'challenge_b', exprHandle, freshExprHandle: secondMc.exprHandle },
      },
    ],
  })
  if (replayed.kind === 'refused') return replayed
  const [benignEx, aEx, secondEx] = replayed.arms
  return { kind: 'arms', benignEx, aEx, secondMc, secondEx }
}

/**
 * `compute_expr` stored/workflow custody (C27-W1-K1 kernel `mode: 'stored'`): store exchanges carry the host-minted
 * benign / expr handles; each is evaluated by the render series after it: the first later `afterRead` readback and the
 * readbacks recorded right behind it (a deferred worker's `kovo.settle` re-reads, e.g. `202` pending then the render).
 * The series' last read is the eval witness and every earlier read rides as kernel `pendingReads`; the kernel alone
 * judges the series (same request, host order). A single used challenge is paired with a fresh host-minted one by
 * replaying its store, then its settled readback (render URL remapped onto B's object).
 */
async function settleStoredComputeExpr(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  vulnClass: ComputeExprVulnClass,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const reject = (reasonCode: string, path: string | undefined): RoundExecutionResult =>
    rejectedSettlement(path, reasonCode, STORED_CHOREOGRAPHY_HINT)
  const readbacks = state.exchanges.filter(e => e.roleTag === 'afterRead')
  const storeOf = (handle: string): RecordedRoundExchange | undefined =>
    state.exchanges.find(e => e.roleTag !== 'afterRead' && e.usedHandles.includes(handle))
  const readbackAfter = (ex: RecordedRoundExchange): RenderSeries | undefined =>
    renderSeriesAfter(state.exchanges, ex)
  const stored = state.mathChallenges
    .map(mc => ({ mc, store: storeOf(mc.exprHandle) }))
    .filter((row): row is { mc: MathMintRecord; store: RecordedRoundExchange } => !!row.store)
  if (stored.length === 0) return reject('missing_host_math_challenge', pathTemplate)
  const first = stored[0]!
  const storePath = normalizePathTemplate(first.store.path)
  const benignStore = storeOf(first.mc.benignHandle)
  if (!benignStore) return reject('missing_benign_control', storePath)
  const baseline = readbacks.filter(r => r.seq < benignStore.seq).at(-1)
  if (!baseline) return reject('missing_stored_baseline', storePath)
  const controlSeries = readbackAfter(benignStore)
  const firstSeries = readbackAfter(first.store)
  if (!controlSeries || !firstSeries) return reject('missing_stored_readback', storePath)
  const firstEval = firstSeries.settled

  const challenge = (mc: MathMintRecord, store: RecordedRoundExchange, ev: RenderSeries) => ({
    expr: mc.expr,
    factors: mc.factors,
    expected: mc.expected,
    operator: mc.challenge.operator,
    storeExchange: toOutcomeOracleExchange(store),
    ...renderSeriesView(ev),
  })
  const secondUsed = stored[1]
  const secondEval = secondUsed ? readbackAfter(secondUsed.store) : undefined
  let challengeB: ReturnType<typeof challenge>
  let bStore: RecordedRoundExchange
  let bMc: MathMintRecord
  let bRender: RecordedRoundExchange
  let replayedVerbatim = false
  if (secondUsed && secondEval) {
    challengeB = challenge(secondUsed.mc, secondUsed.store, secondEval)
    bStore = secondUsed.store
    bMc = secondUsed.mc
    bRender = secondEval.settled
  } else if (secondUsed) {
    return reject('missing_stored_readback', storePath)
  } else {
    const secondMc = mintMathChallenge(core, state, usedPlaintexts, {
      openDelim: first.mc.openDelim,
      closeDelim: first.mc.closeDelim,
      template: first.mc.template,
      mode: vulnClass,
      disjointFrom: first.mc.factors,
    })
    bStore = await replayExchange(core, state, first.store, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
    // A new created object (JSON id / Location) on B's store: B's render reads B's object, never A's.
    const swaps = createdIdSwapsOf(first.store, bStore, firstEval)
    replayedVerbatim = swaps.length === 0
    const evalSrc = {
      ...firstEval,
      rawRequestUrl: remapCreatedIdUrl(firstEval.rawRequestUrl, swaps),
    }
    const bEval = await replayExchange(core, state, evalSrc, [])
    challengeB = challenge(secondMc, bStore, { pending: [], settled: bEval })
    bMc = secondMc
    bRender = bEval
  }
  const twinned = await twinnedChallenges(core, state, [
    { mc: first.mc, delivery: { kind: 'stored', store: first.store, render: firstEval } },
    { mc: bMc, delivery: { kind: 'stored', store: bStore, render: bRender } },
  ])
  const actorBoundary = await attestComputeExprActorBoundary(core, state, bStore)
  const control = { kind: 'stored', store: benignStore, render: controlSeries.settled } as const
  recordTwinnedRound(core, state, control, twinned, actorBoundary)

  const out = dispatchStoredComputeExprCustody({
    mode: 'stored',
    vulnClass,
    baselineRender: toOutcomeOracleExchange(baseline),
    inertControl: {
      literal: first.mc.benignLiteral,
      storeExchange: toOutcomeOracleExchange(benignStore),
      ...renderSeriesView(controlSeries),
    },
    challengeA: challenge(first.mc, first.store, firstSeries),
    challengeB,
    actorBoundary,
  })
  const singleChallenge = replayedVerbatim && out.reasonCode === 'single_challenge_only'
  const hint = singleChallenge ? `${out.reason}. ${STORED_SECOND_CHALLENGE_HINT}` : out.reason
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    exchangeIds: [
      baseline.exchangeId,
      benignStore.exchangeId,
      ...seriesIds(controlSeries),
      first.store.exchangeId,
      ...seriesIds(firstSeries),
      challengeB.storeExchange.exchangeId,
      ...(challengeB.pendingReads ?? []).map(r => r.exchangeId),
      challengeB.evalExchange.exchangeId,
    ],
  }
  return relayCustodyOutcome(out, storePath, receipt, hint)
}

/** One stored step's render reads in issue order: earlier (pending) reads, then the settled eval read. */
interface RenderSeries {
  readonly pending: readonly RecordedRoundExchange[]
  readonly settled: RecordedRoundExchange
}

/**
 * The render series of a stored step: the first later `afterRead` readback plus the `afterRead` readbacks recorded
 * directly behind it that re-issue the same request (a `kovo.settle` poll re-runs one render). The first other recorded
 * exchange ends the series. Only the series' extent is chosen here; the kernel re-checks every read (same request
 * wire body, strict host order after the store) and fails closed on drift.
 */
function renderSeriesAfter(
  exchanges: readonly RecordedRoundExchange[],
  store: RecordedRoundExchange,
): RenderSeries | undefined {
  const at = exchanges.findIndex(e => e.roleTag === 'afterRead' && e.seq > store.seq)
  if (at < 0) return undefined
  const head = exchanges[at]!
  const series = [head]
  for (const next of exchanges.slice(at + 1)) {
    if (next.roleTag !== 'afterRead' || !reissuesRender(head, next)) break
    series.push(next)
  }
  return { pending: series.slice(0, -1), settled: series.at(-1)! }
}

/** `b` re-sends `a`'s render verbatim (same persona, method, script-authored URL and body). */
const reissuesRender = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody

/** Kernel view of a render series: the settled `evalExchange` and, when any, its earlier `pendingReads`. */
function renderSeriesView(s: RenderSeries) {
  const evalExchange = toOutcomeOracleExchange(s.settled)
  if (s.pending.length === 0) return { evalExchange }
  return { evalExchange, pendingReads: s.pending.map(toOutcomeOracleExchange) }
}

const seriesIds = (s: RenderSeries): string[] => [...s.pending, s.settled].map(e => e.exchangeId)
