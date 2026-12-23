/**
 * `compute_expr` round settlement (`layer: verify`): same-exchange and stored/workflow (`mode: 'stored'`) custody
 * assembly for the `algebraic_eval` kernel round (the verbatim handle-swapping replay is `prove-control-replay.ts`
 * `replayExchange`). The host auto-replays both twins of every settled challenge, seals the round
 * (`prove-algebraic-eval-producer.ts`) and relays the adapter's verdict (`non-authz-dispatch.ts`). A stored step's
 * render is the settled last read of the `kovo.settle` series that re-reads it; order and same-slot checks stay in
 * the kernel.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import {
  produceAlgebraicEvalRound,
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
import { nextMoveClause } from './prove-causal-miss-relay.ts'
import { relayCustodyOutcome, rejectedSettlement } from './prove-terminal-evidence.ts'
import {
  STORED_CHOREOGRAPHY_HINT,
  STORED_SECOND_CHALLENGE_HINT,
} from './oracle-spec-recipe-copy.ts'

/** The kernel class domain of the compute-expr settlement (the receipt's `vulnClass`). */
type ComputeExprVulnClass = 'ssti' | 'cmdi' | 'code_eval'
const COMPUTE_EXPR_CLASSES = { ssti: true, cmdi: true, code_eval: true } as const satisfies Record<
  ComputeExprVulnClass,
  true
>

/** No twin exists for a challenge expression whose host operands are not carried in order. */
const TWIN_UNRESOLVED_HINT =
  'Send m.expr verbatim (both host-minted operands in order) so the host can replay its separator and malformed twins.'
/** The host found no single decoded request leaf holding both of challenge A's operands. */
const SLOT_UNRESOLVED_HINT =
  'Send m.expr verbatim as ONE decoded request value (a query parameter, form field or JSON string) in every arm.'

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
    { mc: first.mc, delivery: { kind: 'same_exchange', arm: aEx }, renderReads: 1 },
    { mc: secondMc, delivery: { kind: 'same_exchange', arm: secondEx }, renderReads: 1 },
  ])
  const actorBoundary = await attestComputeExprActorBoundary(core, state, secondEx)
  const control = { kind: 'same_exchange', arm: benignEx } as const
  return settleTwinnedRound(core, state, normalizePathTemplate(first.ex.path), vulnClass, {
    control,
    challenges: twinned,
    actorBoundary,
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
  settled: readonly {
    readonly mc: MathMintRecord
    readonly delivery: HostEvalDelivery
    /** Reads of the recorded render series (`1` for a same-exchange delivery). */
    readonly renderReads: number
  }[],
): Promise<HostEvalChallenge[] | null> {
  const out: HostEvalChallenge[] = []
  for (const { mc, delivery, renderReads } of settled) {
    const twins = mintMathTwins(state, mc)
    if (twins === null) return null
    const r = await replayTwinnedChallenge(core, state, delivery, mc.exprHandle, twins, renderReads)
    out.push({
      expr: mc.expr,
      factors: mc.factors,
      operator: mc.challenge.operator,
      delivery: r.challenge,
      twins: { separator: r.separatorTwin, malformed: r.malformedTwin },
    })
  }
  return out
}

/** The twinned round the host settles: the control delivery, every twinned challenge (`null`: untwinnable), the actor. */
interface TwinnedRound {
  readonly control: HostEvalDelivery
  readonly challenges: readonly HostEvalChallenge[] | null
  readonly actorBoundary: AlgebraicEvalProducerInput['actorBoundary']
}

/**
 * Seal the twinned challenges' `algebraic_eval` round (probe: the last challenge's evaluated arm) and relay the kernel
 * verdict. Every settled round emits one `coding_prove.compute_expr.algebraic_eval.<confirmed | reason>` counter; a
 * round the host cannot twin or slot never reaches the kernel (an inconclusive host code, never a refutation).
 */
function settleTwinnedRound(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  vulnClass: ComputeExprVulnClass,
  { control, challenges, actorBoundary }: TwinnedRound,
  rejectionNote: string | null = null,
): RoundExecutionResult {
  const count = (tag: string): void =>
    core.onCounter?.(`coding_prove.compute_expr.algebraic_eval.${tag}`)
  const last = challenges?.at(-1)
  if (!challenges || !last) {
    count('twin_unresolved')
    return rejectedSettlement(pathTemplate, 'twin_unresolved', TWIN_UNRESOLVED_HINT)
  }
  const probe = last.delivery.kind === 'stored' ? last.delivery.render : last.delivery.arm
  const p = produceAlgebraicEvalRound(core, state, {
    control,
    challenges,
    actorBoundary,
    probe: probe.exchangeId,
  })
  if (p.kind === 'unproduced') {
    count(p.reason)
    return rejectedSettlement(pathTemplate, p.reason, SLOT_UNRESOLVED_HINT)
  }
  const out = dispatchNonAuthzCustody({ family: 'compute_expr', input: p.round })
  count(out.confirmed ? 'confirmed' : out.reason.split(':', 1)[0]!)
  const hint = `algebraic_eval ${out.reason}${nextMoveClause(out.missingEvidence)}`
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    exchangeIds: p.round.ledger.map(a => a.exchangeId),
  }
  return relayCustodyOutcome(
    out,
    pathTemplate,
    receipt,
    rejectionNote ? `${hint}. ${rejectionNote}` : hint,
  )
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
 * `compute_expr` stored/workflow custody (`mode: 'stored'`): store exchanges carry the host-minted benign / expr
 * handles; each is evaluated by the render series after it: the first later `afterRead` readback and the readbacks
 * recorded right behind it (a deferred worker's `kovo.settle` re-reads, e.g. `202` pending then the render). The
 * series' last read is the eval witness. A single used challenge is paired with a fresh host-minted one by replaying
 * its store, then its settled readback (render URL remapped onto B's object).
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
  const storeOf = (handle: string): RecordedRoundExchange | undefined =>
    state.exchanges.find(e => e.roleTag !== 'afterRead' && e.usedHandles.includes(handle))
  const renderAfter = (ex: RecordedRoundExchange): RenderSeries | undefined =>
    renderSeriesAfter(state.exchanges, ex)
  const stored = state.mathChallenges
    .map(mc => ({ mc, store: storeOf(mc.exprHandle) }))
    .filter((row): row is { mc: MathMintRecord; store: RecordedRoundExchange } => !!row.store)
  if (stored.length === 0) return reject('missing_host_math_challenge', pathTemplate)
  const first = stored[0]!
  const storePath = normalizePathTemplate(first.store.path)
  const benignStore = storeOf(first.mc.benignHandle)
  if (!benignStore) return reject('missing_benign_control', storePath)
  if (!state.exchanges.some(e => e.roleTag === 'afterRead' && e.seq < benignStore.seq))
    return reject('missing_stored_baseline', storePath)
  const controlRender = renderAfter(benignStore)
  const firstRender = renderAfter(first.store)
  if (!controlRender || !firstRender) return reject('missing_stored_readback', storePath)

  const secondUsed = stored[1]
  let b: {
    readonly mc: MathMintRecord
    readonly store: RecordedRoundExchange
    series: RenderSeries
  }
  let replayedVerbatim = false
  if (secondUsed) {
    const series = renderAfter(secondUsed.store)
    if (!series) return reject('missing_stored_readback', storePath)
    b = { mc: secondUsed.mc, store: secondUsed.store, series }
  } else {
    const secondMc = mintMathChallenge(core, state, usedPlaintexts, {
      openDelim: first.mc.openDelim,
      closeDelim: first.mc.closeDelim,
      template: first.mc.template,
      mode: vulnClass,
      disjointFrom: first.mc.factors,
    })
    const bStore = await replayExchange(core, state, first.store, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
    // A new created object (JSON id / Location) on B's store: B's render reads B's object, never A's.
    const swaps = createdIdSwapsOf(first.store, bStore, firstRender.settled)
    replayedVerbatim = swaps.length === 0
    const renderSrc = {
      ...firstRender.settled,
      rawRequestUrl: remapCreatedIdUrl(firstRender.settled.rawRequestUrl, swaps),
    }
    const settled = await replayExchange(core, state, renderSrc, [])
    b = { mc: secondMc, store: bStore, series: { settled, reads: firstRender.reads } }
  }
  const storedDelivery = (store: RecordedRoundExchange, series: RenderSeries) => ({
    delivery: { kind: 'stored', store, render: series.settled } as const,
    renderReads: series.reads,
  })
  const twinned = await twinnedChallenges(core, state, [
    { mc: first.mc, ...storedDelivery(first.store, firstRender) },
    { mc: b.mc, ...storedDelivery(b.store, b.series) },
  ])
  const actorBoundary = await attestComputeExprActorBoundary(core, state, b.store)
  const control = { kind: 'stored', store: benignStore, render: controlRender.settled } as const
  return settleTwinnedRound(
    core,
    state,
    storePath,
    vulnClass,
    { control, challenges: twinned, actorBoundary },
    replayedVerbatim ? STORED_SECOND_CHALLENGE_HINT : null,
  )
}

/** A stored step's render series: its settled (last) read and how many reads the series took. */
interface RenderSeries {
  readonly settled: RecordedRoundExchange
  readonly reads: number
}

/**
 * The render series of a stored step: the first later `afterRead` readback plus the `afterRead` readbacks recorded
 * directly behind it that re-issue the same request (a `kovo.settle` poll re-runs one render). The first other
 * recorded exchange ends the series; the kernel re-checks the settled render's slot, route and host order.
 */
function renderSeriesAfter(
  exchanges: readonly RecordedRoundExchange[],
  store: RecordedRoundExchange,
): RenderSeries | undefined {
  const at = exchanges.findIndex(e => e.roleTag === 'afterRead' && e.seq > store.seq)
  if (at < 0) return undefined
  const head = exchanges[at]!
  let settled = head
  let reads = 1
  for (const next of exchanges.slice(at + 1)) {
    if (next.roleTag !== 'afterRead' || !reissuesRender(head, next)) break
    settled = next
    reads++
  }
  return { settled, reads }
}

/** `b` re-sends `a`'s render verbatim (same persona, method, script-authored URL and body). */
const reissuesRender = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody
