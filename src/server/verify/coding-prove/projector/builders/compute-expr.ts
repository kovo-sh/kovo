/**
 * `compute_expr` custody builder (`layer: verify`, synchronous, zero sends): reads the round's same-exchange or
 * stored / workflow (`mode: 'stored'`) arms ({@link computeExprRoundOf}: the preparation and the builder read the same),
 * and seals the twinned round the host already replayed (`preparations/compute-expr.ts`) through
 * `prove-algebraic-eval-producer.ts` -> `judgeKernelWithKis` -> the untouched `algebraic_eval` kernel adapter. A
 * stored step's render is the settled last read of the `kovo.settle` series that re-reads it; order and same-slot checks
 * stay in the kernel.
 */
import { headerCI } from '../../../../core/http/header-read.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { AlgebraicEvalRound } from '../../../../kernel/causal/adapters/algebraic-eval-adapter.ts'
import { settleAlgebraicEvalRound } from '../../../../kernel/index.ts'
import { algebraicEvalOutcomeOf } from '../../../inline/non-authz-dispatch.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import {
  produceAlgebraicEvalRound,
  type AlgebraicEvalProducerInput,
  type HostEvalChallenge,
  type HostEvalDelivery,
} from '../../prove-algebraic-eval-producer.ts'
import { uploadedInputOf } from '../../prove-inert-upload.ts'
import { nextMoveClause } from '../../causal/producer-kit.ts'
import { settledKernelClass } from '../../prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../../prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type MathMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import {
  type StoredRenderGapFacts,
  type SlotVarianceGapFacts,
  type StoredRenderMissingArm,
  withRejectFacts,
} from '../../prove-reject-facts-types.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from '../../prove-stored-created-id-remap.ts'
import type { RecordedStoredStep } from '../../prove-stored-render-replay.ts'
import { adjudicateRoundProbe } from '../../prove-round-probe.ts'
import { rejectedSettlement, relayCustodyOutcome } from '../../prove-terminal-evidence.ts'
import { kernelClassUnresolved } from '../../support/kernel-class-unresolved.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/** The kernel class domain of the compute-expr settlement (the receipt's `vulnClass`). */
export type ComputeExprVulnClass = 'ssti' | 'cmdi' | 'code_eval'
const COMPUTE_EXPR_CLASSES = { ssti: true, cmdi: true, code_eval: true } as const satisfies Record<
  ComputeExprVulnClass,
  true
>

/** No twin exists for a challenge expression whose host operands are not carried in order. */
const TWIN_UNRESOLVED_HINT =
  'Send m.expr verbatim (both host-minted operands in order) so the host can replay its separator and malformed twins.'
/** The separator twin's queued job never landed, so the round has no negative control to judge. */
const TWIN_PENDING_HINT =
  'The host re-sent the slot with a harmless value and its job was still pending when the settle budget ended, so ' +
  'nothing was judged. Retry when the queue is idle, reading the job through kovo.settle(read, { until })'
/** The kernel's reason for a round that passed every control and showed no computed result. */
const CHALLENGE_UNSOLVED = 'challenge_unsolved'
/** The host found no single decoded request leaf holding both of challenge A's operands. */
const SLOT_UNRESOLVED_HINT =
  'Send m.expr verbatim as ONE decoded request value (a whole path segment, query parameter, form field or JSON ' +
  'string) in every arm.'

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

/** Every twinned challenge in send order, or why the host has no twins to judge them by. */
export type ComputeExprTwins =
  | { readonly kind: 'challenges'; readonly challenges: readonly HostEvalChallenge[] }
  /** A challenge expression without in-order operands has no twin. */
  | { readonly kind: 'no_twin' }
  | { readonly kind: 'separator_pending' }

/** What the host replayed: the twinned round, or why it refused the control replay. */
export type ComputeExprReplay =
  | { readonly kind: 'refused'; readonly path: string; readonly refusal: string }
  | {
      readonly kind: 'twinned'
      readonly path: string
      readonly vulnClass: ComputeExprVulnClass
      readonly control: HostEvalDelivery
      readonly twins: ComputeExprTwins
      readonly actorBoundary: AlgebraicEvalProducerInput['actorBoundary']
      /** Extra coaching a rejection of this replay carries. */
      readonly rejectionNote: string | null
    }

/** The round's evidence gap, or what the host's replays of its challenges recorded. */
export type ComputeExprEvidence =
  | Extract<ComputeExprRound, { readonly kind: 'gap' }>
  | ComputeExprReplay

/** Reads the round's challenge arms (pure). */
export function computeExprRoundOf({ state, input }: ProjectorSettlementContext): ComputeExprRound {
  const pathTemplate = inferPathTemplate(input, state)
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
      result: mathChallengeGap(pathTemplate, state.mathChallenges.length > 0),
    }
  const path = normalizePathTemplate(first.ex.path)
  return { kind: 'same_exchange', path, vulnClass, first, second }
}

/** No recorded request carries a host expression: the script never minted one, or minted it and never sent `m.expr`. */
function mathChallengeGap(path: string | undefined, minted: boolean): RoundExecutionResult {
  const hint = minted
    ? 'kovo.mint("mathChallenge") ran, but no recorded request carries m.expr: send it as the probe\'s slot value.'
    : 'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.'
  return withRejectFacts(rejectedSettlement(path, 'missing_host_math_challenge', hint), {
    kind: 'math_challenge_gap',
    minted,
    sent: false,
  })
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
  const { exchanges } = state
  const isRead = renderReadOf(exchanges)
  const storeOf = (handle: string): RecordedRoundExchange | undefined =>
    exchanges.find(e => !isBoundReadback(e) && e.usedHandles.includes(handle))
  const [first, second] = state.mathChallenges
    .map(mc => ({ mc, store: storeOf(mc.exprHandle) }))
    .filter((row): row is { mc: MathMintRecord; store: RecordedRoundExchange } => !!row.store)
  const gapAt = (
    reasonCode: string,
    path: string | undefined,
    missing: readonly StoredRenderMissingArm[],
    benignStore: RecordedRoundExchange | undefined,
  ): ComputeExprRound => {
    const facts = storedRenderGapOf(exchanges, missing, benignStore, first?.store)
    const result = rejectedSettlement(path, reasonCode, storedRenderGapHint(facts))
    return { kind: 'gap', result: withRejectFacts(result, facts) }
  }
  if (first === undefined) {
    const sent = exchanges.find(e =>
      state.mathChallenges.some(mc => e.usedHandles.includes(mc.benignHandle)),
    )
    return gapAt('missing_host_math_challenge', pathTemplate, ['challenge_store'], sent)
  }
  const path = normalizePathTemplate(first.store.path)
  const benignStore = storeOf(first.mc.benignHandle)
  if (!benignStore) return gapAt('missing_benign_control', path, ['benign_store'], undefined)
  const renderOf = (
    store: RecordedRoundExchange,
    wanted: (settled: RecordedRoundExchange) => boolean,
  ) => {
    const series = renderSeriesAfter(exchanges, store, isRead)
    return series.find(s => wanted(s.settled)) ?? series[0]
  }
  const firstRender = renderOf(first.store, r => servesAnswer(r, first.mc))
  const secondRender = second && renderOf(second.store, r => servesAnswer(r, second.mc))
  // The challenge's render names the render route: a read of it the script left unbound (it bound only the
  // challenge's own readback) is still the round's baseline before the benign store and its control after it.
  const rendersRoute = (e: RecordedRoundExchange): boolean =>
    firstRender !== undefined &&
    (sameRenderRoute(e, firstRender.settled) ||
      readsSiblingObject(exchanges, first.store, firstRender.settled, e))
  const isRouteRead = (e: RecordedRoundExchange): boolean =>
    isRead(e) || (e.usedHandles.length === 0 && rendersRoute(e))
  // `kovo.prove({ control, observe, probe })` runs control < beforeRead < probe: that bound owner read ahead of the
  // challenge is the round's baseline (and the control's render), so it need not precede the control.
  const isBaseline = (e: RecordedRoundExchange): boolean =>
    (isRouteRead(e) && e.seq < benignStore.seq) ||
    (e.roleTag === 'beforeRead' && e.seq < first.store.seq)
  const noBaseline = !exchanges.some(isBaseline)
  // A bound control render wins; an unbound one counts only between the benign store and the challenge store.
  const controlBefore = (reads: (e: RecordedRoundExchange) => boolean): RenderSeries | undefined =>
    renderSeriesAfter(exchanges, benignStore, reads).find(
      s => rendersRoute(s.settled) && s.settled.seq < first.store.seq,
    )
  const controlRender =
    controlBefore(isRead) ??
    controlBefore(e => isRouteRead(e) && e.seq < first.store.seq) ??
    renderOf(benignStore, rendersRoute)
  const missing: StoredRenderMissingArm[] = [
    ...(noBaseline ? (['baseline_read'] as const) : []),
    ...(controlRender ? [] : (['control_render'] as const)),
    ...(firstRender && (!second || secondRender) ? [] : (['challenge_render'] as const)),
  ]
  if (!controlRender || !firstRender || missing.length > 0)
    return gapAt(
      noBaseline ? 'missing_stored_baseline' : 'missing_stored_readback',
      path,
      missing,
      benignStore,
    )
  return {
    kind: 'stored',
    path,
    vulnClass,
    control: { kind: 'stored', store: benignStore, render: controlRender.settled },
    first: { ...first, series: firstRender },
    second: second && secondRender ? { ...second, series: secondRender } : undefined,
  }
}

/** The witness of a stored round's open arms: 1-based steps of its recorded stores and candidate reads. */
function storedRenderGapOf(
  exchanges: readonly RecordedRoundExchange[],
  missing: readonly StoredRenderMissingArm[],
  benignStore: RecordedRoundExchange | undefined,
  challengeStore: RecordedRoundExchange | undefined,
): StoredRenderGapFacts {
  const stepOf = (e: RecordedRoundExchange | undefined): number | null =>
    e === undefined ? null : exchanges.indexOf(e) + 1
  const stepsOf = (wanted: (e: RecordedRoundExchange) => boolean): number[] =>
    exchanges.flatMap((e, i) => (wanted(e) ? [i + 1] : []))
  return {
    kind: 'stored_render_gap',
    missing,
    benignStoreStep: stepOf(benignStore),
    challengeStoreStep: stepOf(challengeStore),
    boundReadSteps: stepsOf(isBoundReadback),
    unboundReadSteps: stepsOf(e => !isBoundReadback(e) && e.usedHandles.length === 0),
  }
}

/** The whole stored order as one line of blocks: its first block is the read a `missing_stored_baseline` round lacks. */
const STORED_BASELINE_RECIPE =
  'Next: const render = () => user.fetch(<render url>); await kovo.setup(render); await kovo.control(() => ' +
  "store(m.benign)); await kovo.control('afterRead', render); await kovo.probe(() => store(m.expr), { after: render })"

/** The gap's observed steps beside the stored order (the script reads which arm to add). */
function storedRenderGapHint(f: StoredRenderGapFacts): string {
  const steps = (s: readonly number[]): string => (s.length === 0 ? 'none' : s.join(', '))
  return (
    `Missing ${f.missing.join(', ')}. Stored order (m = kovo.mint('mathChallenge')): read the render route, ` +
    `store m.benign, read it, store m.expr, read it. Recorded steps: benign store ${f.benignStoreStep ?? 'none'}, challenge store ` +
    `${f.challengeStoreStep ?? 'none'}, bound reads ${steps(f.boundReadSteps)}, unbound reads ` +
    `${steps(f.unboundReadSteps)}.${f.missing.includes('baseline_read') ? ` ${STORED_BASELINE_RECIPE}` : ''}`
  )
}

/**
 * The sealed round's facts the script can change, beside the relayed leaf cause: text it sent around the expression in
 * the slot leaf (`separator_twin_framed`), and a benign control off the kernel's outcome allowlist (`control_not_ok`,
 * `auth_denied`).
 */
function sealedRoundNotes(
  { frame, slot, ledger }: AlgebraicEvalRound,
  control: HostEvalDelivery,
): string[] {
  const notes: string[] = []
  if (frame !== undefined && frame.before.length + frame.after.length > 0)
    notes.push(
      `Slot ${slot} holds ${frame.before.length} characters before and ${frame.after.length} after m.expr. Send ` +
        'm.expr unframed, as the whole decoded value (m.benign too); put needed syntax inside ' +
        "kovo.mint('mathChallenge', { template }) around {a}*{b}. If the response does not reflect the unframed " +
        'result, use oracle blind_exec_sentinel',
    )
  const served = control.kind === 'stored' ? control.render : control.arm
  const at = control.kind === 'stored' ? ' on its render read' : ''
  const response = ledger.find(a => a.exchangeId === served.exchangeId)?.response
  const outcome = response?.kind === 'whole' ? response.outcome.kind : 'ok'
  if (outcome === 'auth_denied' || outcome === 'refused')
    notes.push(
      `The host-minted benign control (m.benign) response did not return an OK outcome (HTTP ${served.status}, ` +
        `${outcome}${at}). Fix the request until m.benign is served OK in the same slot, then send m.expr`,
    )
  return notes
}

/**
 * The request leaves the control and the probe's challenge disagree on outside the slot (`null`: none), read off the
 * sealed round's own decode, so the diff names exactly what the kernel's same-slot invariance compared.
 */
function slotVarianceOf(
  { ledger, slot }: AlgebraicEvalRound,
  control: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): SlotVarianceGapFacts | null {
  const leavesOf = (ex: RecordedRoundExchange): ReadonlyMap<string, string> | null => {
    const request = ledger.find(a => a.exchangeId === ex.exchangeId)?.request
    if (request?.kind !== 'decoded') return null
    const values = Map.groupBy(
      request.leaves.filter(l => l.path !== slot),
      l => l.path,
    )
    return new Map([
      ['method', request.route],
      ...[...values].map(([path, ls]) => [path, ls.map(l => l.value).join(', ')] as const),
    ])
  }
  const [c, p] = [leavesOf(control), leavesOf(probe)]
  if (c === null || p === null) return null
  const differing = [...new Set([...c.keys(), ...p.keys()])].filter(f => c.get(f) !== p.get(f))
  const [field] = differing
  if (field === undefined) return null
  return {
    kind: 'slot_variance_gap',
    field,
    controlValue: c.get(field) ?? null,
    probeValue: p.get(field) ?? null,
    controlSeq: control.seq,
    probeSeq: probe.seq,
    fields: differing,
  }
}

/** The request arm of a delivery: the store of a stored one. */
const requestOf = (d: HostEvalDelivery): RecordedRoundExchange =>
  d.kind === 'stored' ? d.store : d.arm

export const settle: ProjectorSettle<ComputeExprEvidence> = ctx => {
  const { prepared: replay, state } = ctx
  // The request that carried the expression: a gap judges nothing later, a twinned round names its last challenge below.
  const sent = state.mathChallenges.map(mc => mc.exprHandle)
  const carrier = state.exchanges.find(e => e.usedHandles.some(h => sent.includes(h)))
  if (carrier !== undefined) adjudicateRoundProbe(state, carrier, state.exchanges)
  if (replay.kind === 'gap') {
    ctx.core.onCounter?.('coding_prove.compute_expr.gap_facts')
    return replay.result
  }
  if (replay.kind === 'refused')
    return rejectedSettlement(
      replay.path,
      'missing_benign_control',
      'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression ' +
        `(host control replay refused: ${replay.refusal}).`,
    )
  return settleTwinned(ctx, replay)
}

/**
 * Seals the twinned challenges' `algebraic_eval` round (probe: the last challenge's evaluated arm) and relays the kernel
 * verdict. Every settled round emits one `coding_prove.compute_expr.algebraic_eval.<confirmed | reason>` counter; a
 * round the host cannot twin or slot never reaches the kernel (an inconclusive host code, never a refutation).
 */
function settleTwinned(
  { core, state }: ProjectorSettlementContext,
  replay: Extract<ComputeExprReplay, { readonly kind: 'twinned' }>,
): RoundExecutionResult {
  const { path, vulnClass, control, twins, actorBoundary, rejectionNote } = replay
  const count = (tag: string): void =>
    core.onCounter?.(`coding_prove.compute_expr.algebraic_eval.${tag}`)
  const challenges = twins.kind === 'challenges' ? twins.challenges : []
  const last = challenges.at(-1)
  if (!last) {
    count('twin_unresolved')
    const hint = twins.kind === 'separator_pending' ? TWIN_PENDING_HINT : TWIN_UNRESOLVED_HINT
    return rejectedSettlement(path, 'twin_unresolved', hint)
  }
  // A stored challenge's operation is its store, the path the verdict names, never the render.
  adjudicateRoundProbe(state, requestOf(last.delivery), state.exchanges)
  const probe = last.delivery.kind === 'stored' ? last.delivery.render : last.delivery.arm
  const p = produceAlgebraicEvalRound(core, state, {
    control,
    challenges,
    actorBoundary,
    probe: probe.exchangeId,
  })
  if (p.kind === 'unproduced') {
    count(p.reason)
    return rejectedSettlement(path, p.reason, SLOT_UNRESOLVED_HINT)
  }
  const { round } = p
  const roundProbe = roundProbeOf(state)
  const { verdict } = judgeKernelWithKis(core, {
    family: 'compute_expr',
    evaluate: () => settleAlgebraicEvalRound(round),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: roundProbe ? [roundProbe.exchangeId] : [] }),
  })
  const out = algebraicEvalOutcomeOf(
    verdict.ok ? verdict.verdict : { ...verdict, confirmed: false },
    round.probe,
  )
  count(out.confirmed ? 'confirmed' : out.reason.split(':', 1)[0]!)
  const hint = [
    `algebraic_eval ${out.reason}${nextMoveClause(out.missingEvidence)}`,
    ...sealedRoundNotes(round, control),
    ...(rejectionNote ? [rejectionNote] : []),
  ].join('. ')
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    decidingExchangeId: requestOf(last.delivery).exchangeId,
    exchangeIds: round.ledger.map(a => a.exchangeId),
  }
  const relay = withRejectFacts(
    relayCustodyOutcome(out, path, receipt, hint),
    slotVarianceOf(round, requestOf(control), requestOf(last.delivery)),
  )
  if (relay.confirmed || out.reason !== CHALLENGE_UNSOLVED) return relay
  // A retest reads this: the kernel says no result was shown, only the recorded answers say what was.
  const benign = { literal: round.control.literal, delivery: control }
  const results = state.mathChallenges.map(mc => mc.expected)
  return {
    ...relay,
    mutatedInput: uploadedInputOf(round.slot, benign, challenges, results, state),
  }
}

/** A stored step's render series: every read in order, and the settled (last) one. */
export interface RenderSeries {
  readonly settled: RecordedRoundExchange
  readonly reads: RecordedStoredStep['reads']
}

/** A readback slot the script bound (`kovo.prove` / `kovo.diff` `observe`, `before`, `after`). */
const isBoundReadback = (e: RecordedRoundExchange): boolean =>
  e.roleTag === 'beforeRead' || e.roleTag === 'afterRead'

/**
 * Which exchanges are a round's stored readbacks: the bound `beforeRead` / `afterRead` ones once an `afterRead` is
 * bound, else every handle-free one. `storedRoundOf` also reads the unbound handle-free reads of the challenge's own
 * render route as the baseline and the control render.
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
  ex.responseBody.includes(mc.expected) ||
  headerCI(ex.responseHeaders, 'location').includes(mc.expected)

const sameRenderRoute = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.method === b.method && normalizePathTemplate(a.path) === normalizePathTemplate(b.path)

/**
 * `e` is `render` re-aimed at the object another store on `store`'s route created: a queue that names its jobs by an
 * opaque slug (`/jobs/nightly-x7`) leaves no id shape in the path, so the stores' own answers name the two reads alike.
 */
const readsSiblingObject = (
  exchanges: readonly RecordedRoundExchange[],
  store: RecordedRoundExchange,
  render: RecordedRoundExchange,
  e: RecordedRoundExchange,
): boolean =>
  e.method === render.method &&
  exchanges.some(s => {
    if (s.seq >= e.seq || s === store || !sameRenderRoute(s, store)) return false
    const swaps = createdIdSwapsOf(store, s, render)
    return swaps.length > 0 && remapCreatedIdUrl(render.rawRequestUrl, swaps) === e.rawRequestUrl
  })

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
 * the kernel re-checks the settled render's slot, route and host order. An `{ observe }` poll binds only the read it
 * returned: the unbound pending reads right before it still count, so the host's replay waits for a queued job as long.
 */
function renderSeriesAfter(
  exchanges: readonly RecordedRoundExchange[],
  store: RecordedRoundExchange,
  isRead: (e: RecordedRoundExchange) => boolean,
): RenderSeries[] {
  const out: RenderSeries[] = []
  let open = false
  let run: RenderSeries | null = null
  for (const e of exchanges) {
    if (e.seq <= store.seq) continue
    const again: boolean = run !== null && reissuesRender(run.settled, e)
    run = { settled: e, reads: again && run !== null ? [...run.reads, e] : [e] }
    if (!isRead(e)) {
      open = false
      continue
    }
    if (open && again) out[out.length - 1] = run
    else out.push(run)
    open = true
  }
  return out
}

/** `b` re-sends `a`'s render verbatim (same persona, method, script-authored URL and body). */
const reissuesRender = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody
