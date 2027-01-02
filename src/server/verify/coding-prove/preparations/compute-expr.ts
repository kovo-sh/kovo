/**
 * Host preparation of `compute_expr` (`layer: verify`): completes the round's custody arms (a host-replayed
 * `control -> A -> B` sequence when the script sent no benign control, a fresh sibling challenge B when it sent one
 * challenge), replays both twins of every settled challenge, then attests the actor boundary. The verbatim handle-swapping
 * replay is `prove-control-replay.ts`; the builder (`projector/builders/compute-expr.ts`) seals the finished round.
 */
import { assertNever } from '../../../run-status.ts'
import type { ArmPrepare, RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  computeExprRoundOf,
  type ComputeExprEvidence,
  type ComputeExprReplay,
  type ComputeExprRound,
  type ComputeExprTwins,
  type ComputeExprVulnClass,
  type StoredChallenge,
  type UsedChallenge,
} from '../projector/builders/compute-expr.ts'
import type { HostEvalChallenge } from '../prove-algebraic-eval-producer.ts'
import { attestComputeExprActorBoundary } from '../prove-compute-expr-actor-boundary.ts'
import {
  replayDifferentialArm,
  replayExchange,
  replayTwinnedChallenge,
  type ChallengeReplaySource,
  type ControlReplayOutcome,
} from '../prove-control-replay.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { mintMathChallenge, mintMathTwins } from '../prove-host-mints.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import type { MathMintRecord, RoundState } from '../prove-round-state.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from '../prove-stored-created-id-remap.ts'
import { newReplayPatience, type ReplayPatience } from '../prove-stored-render-replay.ts'

type RoundOf<K extends ComputeExprRound['kind']> = Extract<ComputeExprRound, { readonly kind: K }>
type ReplayContext = Pick<RouteSettlementContext, 'core' | 'state' | 'usedPlaintexts'>

/** A round with an evidence gap has nothing to replay: its builder names the gap. */
export const prepare: ArmPrepare<ComputeExprEvidence> = async ctx => ({
  kind: 'ready',
  evidence: await evidenceOf(ctx),
})

async function evidenceOf(ctx: RouteSettlementContext): Promise<ComputeExprEvidence> {
  const round = computeExprRoundOf(ctx)
  switch (round.kind) {
    case 'gap':
      return round
    case 'same_exchange':
      return replaySameExchange(ctx, round)
    case 'stored':
      return replayStored(ctx, round)
    default:
      return assertNever(round, 'compute_expr round')
  }
}

async function replaySameExchange(
  ctx: ReplayContext,
  { path, vulnClass, first, second }: RoundOf<'same_exchange'>,
): Promise<ComputeExprReplay> {
  const { core, state } = ctx
  const arms = first.benignEx
    ? await scriptControlArms(ctx, vulnClass, { ...first, benignEx: first.benignEx }, second)
    : await replayedControlArms(ctx, vulnClass, first)
  if (arms.kind === 'refused') return { kind: 'refused', path, refusal: arms.refusal }
  const { benignEx, aEx, secondMc, secondEx } = arms
  const settled = [
    { mc: first.mc, src: { kind: 'same_exchange', arm: aEx } },
    { mc: secondMc, src: { kind: 'same_exchange', arm: secondEx } },
  ] as const
  const twins = await twinnedChallenges(core, state, settled, newReplayPatience())
  return {
    ...{ kind: 'twinned', path, vulnClass, twins },
    control: { kind: 'same_exchange', arm: benignEx },
    actorBoundary: await attestComputeExprActorBoundary(core, state, {
      kind: 'same_exchange',
      arm: secondEx,
    }),
    rejectionNote: null,
  }
}

/**
 * Host twin auto-replay for the `algebraic_eval` round: per settled challenge, in order, its byte-exact separator twin
 * and malformed-eval deletion twin, then the challenge re-sent in its own slot (`replayTwinnedChallenge`). Runs before
 * the actor-boundary attestation, so a lower-tier replay still follows every challenge. `no_twin`: a challenge expression
 * carries no in-order operands, so no twin exists to replay; `separator_pending`: a separator twin's queued job never
 * landed (nothing is sent for a later challenge of either).
 */
async function twinnedChallenges(
  core: ProveHostCore,
  state: RoundState,
  settled: readonly {
    readonly mc: MathMintRecord
    readonly src: ChallengeReplaySource
  }[],
  patience: ReplayPatience,
): Promise<ComputeExprTwins> {
  const out: HostEvalChallenge[] = []
  for (const { mc, src } of settled) {
    const twins = mintMathTwins(state, mc)
    if (twins === null) return { kind: 'no_twin' }
    const r = await replayTwinnedChallenge(core, state, src, mc.exprHandle, twins, patience)
    if (r.kind === 'separator_pending') return r
    out.push({
      expr: mc.expr,
      factors: mc.factors,
      operator: mc.challenge.operator,
      delivery: r.challenge,
      twins: { separator: r.separatorTwin, malformed: r.malformedTwin },
    })
  }
  return { kind: 'challenges', challenges: out }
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

const mintSiblingChallenge = (
  { core, state, usedPlaintexts }: ReplayContext,
  vulnClass: ComputeExprVulnClass,
  mc: MathMintRecord,
): MathMintRecord =>
  mintMathChallenge(core, state, usedPlaintexts, {
    openDelim: mc.openDelim,
    closeDelim: mc.closeDelim,
    template: mc.template,
    operator: mc.challenge.operator,
    mode: vulnClass,
  })

/** The script sent the benign control: its arms stand; a single challenge gets a host-replayed sibling B. */
async function scriptControlArms(
  ctx: ReplayContext,
  vulnClass: ComputeExprVulnClass,
  first: UsedChallenge & { readonly benignEx: RecordedRoundExchange },
  second: UsedChallenge | undefined,
): Promise<ComputeExprArms> {
  const { benignEx } = first
  if (second)
    return { kind: 'arms', benignEx, aEx: first.ex, secondMc: second.mc, secondEx: second.ex }
  const secondMc = mintSiblingChallenge(ctx, vulnClass, first.mc)
  const secondEx = await replayExchange(ctx.core, ctx.state, first.ex, [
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
  ctx: ReplayContext,
  vulnClass: ComputeExprVulnClass,
  first: UsedChallenge,
): Promise<ComputeExprArms> {
  const secondMc = mintSiblingChallenge(ctx, vulnClass, first.mc)
  const family = 'compute_expr'
  const { exprHandle, benignHandle } = first.mc
  const replayed = await replayDifferentialArm(ctx.core, ctx.state, {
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

/** The replayed store named no new object the render URL carries: the short code, then how to record the readback. */
const CREATED_ID_UNMAPPED_NOTE =
  "stored_challenge_b_created_id_unmapped: the host's replayed store answered no new id that the render URL carries. " +
  "Take the id from the store's JSON body or Location header, send only the store in kovo.probe(fn), and read the " +
  'render route in { observe: () => user.fetch(renderUrl) } (or { after: fn } when the store creates the id), ' +
  'never as a trailing read inside the same block'

/**
 * A stored round that used a single challenge is paired with a fresh host-minted one by replaying its store, then its
 * settled readback (render URL remapped onto B's object).
 */
async function replayStored(
  ctx: ReplayContext,
  { path, vulnClass, control, first, second }: RoundOf<'stored'>,
): Promise<ComputeExprReplay> {
  const { core, state } = ctx
  const b = second
    ? { challenge: second, verbatim: false }
    : await replayStoredSibling(ctx, vulnClass, first)
  const patience = newReplayPatience()
  const stored = ({ mc, store, series }: StoredChallenge, pacedBy: StoredChallenge) => ({
    mc,
    src: {
      ...({ kind: 'stored', store, render: series.settled } as const),
      step: { store: pacedBy.store, reads: pacedBy.series.reads },
    },
  })
  // A host-replayed sibling read its render once, unpaced: the script's own challenge A paces its replay.
  const [a, sibling] = [stored(first, first), stored(b.challenge, second ?? first)]
  const twins = await twinnedChallenges(core, state, [a, sibling], patience)
  return {
    ...{ kind: 'twinned', path, vulnClass, control, twins },
    actorBoundary: await attestComputeExprActorBoundary(core, state, {
      ...a.src,
      patience,
      exprHandle: first.mc.exprHandle,
      mintFresh: () => mintSiblingChallenge(ctx, vulnClass, first.mc),
    }),
    rejectionNote: b.verbatim ? CREATED_ID_UNMAPPED_NOTE : null,
  }
}

/** Challenge B of a stored round (`verbatim`: B's store created no new object, so A's render URL was re-read as is). */
async function replayStoredSibling(
  { core, state, usedPlaintexts }: ReplayContext,
  vulnClass: ComputeExprVulnClass,
  first: StoredChallenge,
): Promise<{ readonly challenge: StoredChallenge; readonly verbatim: boolean }> {
  const mc = mintMathChallenge(core, state, usedPlaintexts, {
    openDelim: first.mc.openDelim,
    closeDelim: first.mc.closeDelim,
    template: first.mc.template,
    operator: first.mc.challenge.operator,
    mode: vulnClass,
    disjointFrom: first.mc.factors,
  })
  const store = await replayExchange(core, state, first.store, [
    [first.mc.exprHandle, mc.exprHandle],
  ])
  const render = first.series.settled
  // A new created object (JSON id / Location) on B's store: B's render reads B's object, never A's.
  const swaps = createdIdSwapsOf(first.store, store, render)
  const renderSrc = { ...render, rawRequestUrl: remapCreatedIdUrl(render.rawRequestUrl, swaps) }
  const settled = await replayExchange(core, state, renderSrc, [])
  return {
    challenge: { mc, store, series: { settled, reads: [settled] } },
    verbatim: swaps.length === 0,
  }
}
