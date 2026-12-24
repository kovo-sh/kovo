/**
 * `compute_expr` custody builder (`layer: verify`, synchronous, zero sends): reads the round's same-exchange or
 * stored / workflow (`mode: 'stored'`) arms ({@link computeExprRoundOf}: the preparation and the builder read the same),
 * and seals the twinned round the host already replayed (`preparations/compute-expr.ts`) through
 * `prove-algebraic-eval-producer.ts` -> the `compute_expr` projector -> the untouched `algebraic_eval` kernel adapter. A
 * stored step's render is the settled last read of the `kovo.settle` series that re-reads it; order and same-slot checks
 * stay in the kernel.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { AlgebraicEvalRound } from '../../../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import {
  algebraicEvalOutcomeOf,
  type AlgebraicEvalRelay,
} from '../../../inline/non-authz-dispatch.ts'
import type {
  PreparedSettlementContext,
  ProjectorSettlementContext,
} from '../../oracle-module-contract.ts'
import { STORED_CHOREOGRAPHY_HINT } from '../../oracle-spec-recipe-copy.ts'
import {
  produceAlgebraicEvalRound,
  type AlgebraicEvalProducerInput,
  type HostEvalChallenge,
  type HostEvalDelivery,
} from '../../prove-algebraic-eval-producer.ts'
import { nextMoveClause } from '../../prove-causal-miss-relay.ts'
import { settledKernelClass } from '../../prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type MathMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { rejectedSettlement, relayCustodyOutcome } from '../../prove-terminal-evidence.ts'
import { kernelClassUnresolved } from '../../support/kernel-class-unresolved.ts'
import { settleThroughProjector, type LiveCustody } from '../live-settlement.ts'

/** The kernel class domain of the compute-expr settlement (the receipt's `vulnClass`). */
export type ComputeExprVulnClass = 'ssti' | 'cmdi' | 'code_eval'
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

/** A host math challenge a request carried, with the exchange that sent its host benign literal (when one did). */
export interface UsedChallenge {
  readonly mc: MathMintRecord
  readonly ex: RecordedRoundExchange
  readonly benignEx: RecordedRoundExchange | undefined
}

/** A stored step: the store carrying the host handle and the render series after it. */
export interface StoredChallenge {
  readonly mc: MathMintRecord
  readonly store: RecordedRoundExchange
  readonly series: RenderSeries
}

/** The round's recorded custody arms, or the evidence gap that leaves nothing to replay or judge. */
export type ComputeExprRound =
  | { readonly kind: 'gap'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'same_exchange'
      readonly path: string
      readonly vulnClass: ComputeExprVulnClass
      readonly first: UsedChallenge
      readonly second: UsedChallenge | undefined
    }
  | {
      readonly kind: 'stored'
      readonly path: string
      readonly vulnClass: ComputeExprVulnClass
      readonly control: Extract<HostEvalDelivery, { readonly kind: 'stored' }>
      readonly first: StoredChallenge
      readonly second: StoredChallenge | undefined
    }

/** What the host replayed: the twinned round, or why it refused the control replay. */
export type ComputeExprReplay =
  | { readonly kind: 'refused'; readonly path: string; readonly refusal: string }
  | {
      readonly kind: 'twinned'
      readonly path: string
      readonly vulnClass: ComputeExprVulnClass
      readonly control: HostEvalDelivery
      /** Every twinned challenge in send order (`null`: an expression without in-order operands has no twin). */
      readonly challenges: readonly HostEvalChallenge[] | null
      readonly actorBoundary: AlgebraicEvalProducerInput['actorBoundary']
      /** Extra coaching a rejection of this replay carries. */
      readonly rejectionNote: string | null
    }

/** Reads the round's challenge arms (pure). */
export function computeExprRoundOf({ state, input }: ProjectorSettlementContext): ComputeExprRound {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = settledKernelClass(input.oracle, input.mode, COMPUTE_EXPR_CLASSES)
  if (vulnClass === null)
    return { kind: 'gap', result: kernelClassUnresolved(input, pathTemplate, COMPUTE_EXPR_CLASSES) }
  // `mode: 'stored'`, or a challenge whose own response lacks its answer while an `afterRead` is bound or a later read
  // serves it: 2-step store -> render custody. Otherwise same-exchange (default), readbacks or not.
  if (input.mode === 'stored' || settlesOnLaterRead(state))
    return storedRoundOf(state, pathTemplate, vulnClass)
  const [first, second] = state.mathChallenges
    .map(mc => ({
      mc,
      ex: state.exchanges.find(e => e.usedHandles.includes(mc.exprHandle)),
      benignEx: state.exchanges.find(e => e.usedHandles.includes(mc.benignHandle)),
    }))
    .filter((row): row is UsedChallenge => row.ex !== undefined)
  if (first === undefined)
    return {
      kind: 'gap',
      result: rejectedSettlement(
        pathTemplate,
        'missing_host_math_challenge',
        'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.',
      ),
    }
  const path = normalizePathTemplate(first.ex.path)
  return { kind: 'same_exchange', path, vulnClass, first, second }
}

/**
 * Stored / workflow custody: store exchanges carry the host-minted benign / expr handles; each challenge is evaluated
 * by the first later render series whose settled read serves its answer (else the first later one, which the kernel
 * rejects), and the control by the first later series on that same render route. A series is one readback and the
 * readbacks recorded right behind it (a deferred worker's `kovo.settle` re-reads, e.g. `202` pending then the render);
 * its last read is the eval witness.
 */
function storedRoundOf(
  state: RoundState,
  pathTemplate: string | undefined,
  vulnClass: ComputeExprVulnClass,
): ComputeExprRound {
  const gap = (reasonCode: string, path: string | undefined): ComputeExprRound => ({
    kind: 'gap',
    result: rejectedSettlement(path, reasonCode, STORED_CHOREOGRAPHY_HINT),
  })
  const storeOf = (handle: string): RecordedRoundExchange | undefined =>
    state.exchanges.find(e => !isBoundReadback(e) && e.usedHandles.includes(handle))
  const isRead = renderReadOf(state.exchanges)
  const [first, second] = state.mathChallenges
    .map(mc => ({ mc, store: storeOf(mc.exprHandle) }))
    .filter((row): row is { mc: MathMintRecord; store: RecordedRoundExchange } => !!row.store)
  if (first === undefined) return gap('missing_host_math_challenge', pathTemplate)
  const path = normalizePathTemplate(first.store.path)
  const benignStore = storeOf(first.mc.benignHandle)
  if (!benignStore) return gap('missing_benign_control', path)
  // `kovo.prove({ control, observe, probe })` runs control < beforeRead < probe: that bound owner read ahead of the
  // challenge is the round's baseline (and the control's render), so it need not precede the control.
  const isBaseline = (e: RecordedRoundExchange): boolean =>
    (isRead(e) && e.seq < benignStore.seq) ||
    (e.roleTag === 'beforeRead' && e.seq < first.store.seq)
  if (!state.exchanges.some(isBaseline)) return gap('missing_stored_baseline', path)
  const renderOf = (
    store: RecordedRoundExchange,
    wanted: (settled: RecordedRoundExchange) => boolean,
  ) => {
    const series = renderSeriesAfter(state.exchanges, store, isRead)
    return series.find(s => wanted(s.settled)) ?? series[0]
  }
  const firstRender = renderOf(first.store, r => servesAnswer(r, first.mc))
  const secondRender = second && renderOf(second.store, r => servesAnswer(r, second.mc))
  const controlRender =
    firstRender && renderOf(benignStore, r => sameRenderRoute(r, firstRender.settled))
  if (!controlRender || !firstRender || (second && !secondRender))
    return gap('missing_stored_readback', path)
  return {
    kind: 'stored',
    path,
    vulnClass,
    control: { kind: 'stored', store: benignStore, render: controlRender.settled },
    first: { ...first, series: firstRender },
    second: second && secondRender ? { ...second, series: secondRender } : undefined,
  }
}

type ComputeExprCustody = LiveCustody<AlgebraicEvalRound, AlgebraicEvalRelay>

export const settle = settleThroughProjector('compute_expr', custodyOf)

const settled = (result: RoundExecutionResult): ComputeExprCustody => ({ kind: 'settled', result })

function custodyOf(ctx: PreparedSettlementContext): ComputeExprCustody {
  const { prepared } = ctx
  if (prepared.kind !== 'compute_expr') {
    const round = computeExprRoundOf(ctx)
    if (round.kind === 'gap') return settled(round.result)
    throw new Error(`compute_expr settled without its host-replayed twins (${prepared.kind})`)
  }
  const { replay } = prepared
  if (replay.kind === 'refused')
    return settled(
      rejectedSettlement(
        replay.path,
        'missing_benign_control',
        'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression ' +
          `(host control replay refused: ${replay.refusal}).`,
      ),
    )
  return twinnedCustodyOf(ctx, replay)
}

/**
 * Seals the twinned challenges' `algebraic_eval` round (probe: the last challenge's evaluated arm) and relays the kernel
 * verdict. Every settled round emits one `coding_prove.compute_expr.algebraic_eval.<confirmed | reason>` counter; a
 * round the host cannot twin or slot never reaches the kernel (an inconclusive host code, never a refutation).
 */
function twinnedCustodyOf(
  { core, state }: PreparedSettlementContext,
  replay: Extract<ComputeExprReplay, { readonly kind: 'twinned' }>,
): ComputeExprCustody {
  const { path, vulnClass, control, challenges, actorBoundary, rejectionNote } = replay
  const count = (tag: string): void =>
    core.onCounter?.(`coding_prove.compute_expr.algebraic_eval.${tag}`)
  const last = challenges?.at(-1)
  if (!challenges || !last) {
    count('twin_unresolved')
    return settled(rejectedSettlement(path, 'twin_unresolved', TWIN_UNRESOLVED_HINT))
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
    return settled(rejectedSettlement(path, p.reason, SLOT_UNRESOLVED_HINT))
  }
  const { round } = p
  return {
    kind: 'sealed',
    custody: round,
    relay: verdict => {
      const out = algebraicEvalOutcomeOf(verdict, round.probe)
      count(out.confirmed ? 'confirmed' : out.reason.split(':', 1)[0]!)
      const hint = `algebraic_eval ${out.reason}${nextMoveClause(out.missingEvidence)}`
      const receipt = {
        vulnClass,
        witnessId: out.witnessId,
        actorPrivilege: actorBoundary.actorPrivilege,
        exchangeIds: round.ledger.map(a => a.exchangeId),
      }
      return relayCustodyOutcome(
        out,
        path,
        receipt,
        rejectionNote ? `${hint}. ${rejectionNote}` : hint,
      )
    },
  }
}

/** A stored step's render series: its settled (last) read and how many reads the series took. */
export interface RenderSeries {
  readonly settled: RecordedRoundExchange
  readonly reads: number
}

/** A readback slot the script bound (`kovo.prove` / `kovo.diff` `observe`, `before`, `after`). */
const isBoundReadback = (e: RecordedRoundExchange): boolean =>
  e.roleTag === 'beforeRead' || e.roleTag === 'afterRead'

/**
 * Which exchanges are a round's stored readbacks: the bound `beforeRead` / `afterRead` ones once an `afterRead` is
 * bound, else every handle-free one.
 */
function renderReadOf(
  exchanges: readonly RecordedRoundExchange[],
): (e: RecordedRoundExchange) => boolean {
  return exchanges.some(e => e.roleTag === 'afterRead')
    ? isBoundReadback
    : e => e.usedHandles.length === 0
}

/** Selects a candidate render only: the kernel decides whether the served answer is an evaluation. */
const servesAnswer = (ex: RecordedRoundExchange, mc: MathMintRecord): boolean =>
  ex.responseBody.includes(mc.expected)

const sameRenderRoute = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.method === b.method && normalizePathTemplate(a.path) === normalizePathTemplate(b.path)

/**
 * The first sent challenge's own response lacks its answer, and an `afterRead` is bound (whatever it serves: the kernel
 * judges it) or a later handle-free read serves it. With no challenge sent, a bound `afterRead` alone selects it.
 */
function settlesOnLaterRead({ mathChallenges, exchanges }: RoundState): boolean {
  const readBack = exchanges.some(e => e.roleTag === 'afterRead')
  for (const mc of mathChallenges) {
    const ex = exchanges.find(e => e.usedHandles.includes(mc.exprHandle))
    if (ex === undefined) continue
    return (
      !servesAnswer(ex, mc) &&
      (readBack ||
        exchanges.some(e => e.seq > ex.seq && e.usedHandles.length === 0 && servesAnswer(e, mc)))
    )
  }
  return readBack
}

/**
 * Every render series recorded after a stored step, in order: a readback plus the readbacks recorded directly behind it
 * that re-issue the same request (a `kovo.settle` poll re-runs one render). Any other recorded exchange ends a series;
 * the kernel re-checks the settled render's slot, route and host order.
 */
function renderSeriesAfter(
  exchanges: readonly RecordedRoundExchange[],
  store: RecordedRoundExchange,
  isRead: (e: RecordedRoundExchange) => boolean,
): RenderSeries[] {
  const out: RenderSeries[] = []
  let open: RenderSeries | null = null
  for (const e of exchanges) {
    if (e.seq <= store.seq) continue
    if (!isRead(e)) {
      open = null
      continue
    }
    if (open !== null && reissuesRender(open.settled, e)) {
      open = { settled: e, reads: open.reads + 1 }
      out[out.length - 1] = open
    } else {
      open = { settled: e, reads: 1 }
      out.push(open)
    }
  }
  return out
}

/** `b` re-sends `a`'s render verbatim (same persona, method, script-authored URL and body). */
const reissuesRender = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody
