/**
 * PGT-E4: the causal `mixed_op_race` host producer (`layer: verify`). The host assembles the id-addressed
 * `MixedOpRaceCausalRequest` (a `single_winner` invariant) from the round's `protocol_state` race choreography and its
 * own producers; the kernel's `evaluateCausalProof` (auth-lifecycle adapter over the race leaf) settles it:
 *  - runs in host seq order (`mixedRunsOf`): each `role:'freshState'` setup opens one, its race arms join it and its
 *    `role:'afterRead'` closes it; the run's `role:'beforeRead'` (after the setup, before the first arm) is its whole
 *    `baseline` readback and the `afterRead` its whole `settled` readback (a broker-cut body reads `truncated`);
 *  - the one `role:'parallel'` run is the burst: its arms must be exactly one `kovo.sync` release, whose host order
 *    tick is the `host_barrier` attestation; every `role:'serial'` run is a sequential single-winner twin;
 *  - each slot's `HostCanaryMint` is the ONE host `mutationCanary` mint (>= 128-bit uniform draw, `state.deltaMints`)
 *    its request carried beyond every run setup's handles; slot / readback ticks are the round's host order stamps;
 *  - every other write is the kernel floor's own reading of the round's ledger (`ledgerPoisonArms`, never model-picked):
 *    one whose whole sealed span lies outside every run's outer span is cited at its send stamp and request line; one
 *    inside a run (or unstamped) is left uncited, so the kernel's own floor refuses the window it intrudes on.
 * Every producer miss is an explicit `unarmed` reason; only the kernel settles a verdict.
 */
import { ledgerPoisonArms } from '../../kernel/causal/adapters/ledger-write-floor.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type {
  CanaryRaceSlot,
  HostCanaryMint,
  MixedOpRaceEffectInput,
  RaceReadback,
} from '../../kernel/causal/effects/event-plane-race-effect.ts'
import { sealLiveEvidenceView } from '../../kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { CausalProofFacadeResult, MixedOpRaceCausalRequest } from '../../kernel/index.ts'
import {
  foldSealedOutcome,
  projectFactEvidence,
  type CustodyArm,
} from '../../kernel/support/typed-outcome.ts'
import { burstReleasesOf, type BurstRelease } from './prove-burst.ts'
import { evaluateCausalProofWithKis } from './prove-causal-authz-settlement.ts'
import { toCodecDocument } from './prove-causal-codec-paths.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import {
  freshStateOf,
  mixedRunsOf,
  mutationCanariesOf,
  type MixedRun,
} from './prove-protocol-race-settlement.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** The round facts the producer reads (every field host-recorded). */
export interface RaceCausalRound {
  readonly exchanges: readonly RecordedRoundExchange[]
  /** The round's complete fact ledger, host order stamps included. */
  readonly ledger: readonly RawFactExchangeInput[]
  /** The round's host delta mints by handle (a `mutationCanary` honest uniform draw). */
  readonly canaryMints: ReadonlyMap<string, HostDeltaMint>
  readonly releases: readonly BurstRelease[]
  /** The fresh-state identity a run setup minted (`null`: unbound). */
  readonly freshStateOf: (
    fresh: RecordedRoundExchange,
    arms: readonly RecordedRoundExchange[],
  ) => string | null
  readonly batchId: string
}

/** The causal arming of one race round: no race choreography, a named producer miss, or the kernel request. */
export type RaceCausalArming =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: MixedOpRaceCausalRequest }

/** A settled race round: no request, a named producer miss, or the kernel's verdict on the armed request. */
export type RaceCausalSettlement =
  | Exclude<RaceCausalArming, { readonly kind: 'armed' }>
  | {
      readonly kind: 'settled'
      readonly request: MixedOpRaceCausalRequest
      readonly result: CausalProofFacadeResult
    }

/** A producer miss (unwinds the run walk into one `unarmed` reason). */
class Unarmed extends Error {}

function hostOrderOf(fact: FactExchange): NonNullable<FactExchange['hostOrder']> {
  if (fact.hostOrder === null) throw new Unarmed('host_order_unstamped')
  return fact.hostOrder
}

/** A `kind: 'string'` host mint as the race leaf's canary (other mint kinds carry no uniform string draw). */
function canaryOf(mint: HostDeltaMint): HostCanaryMint | null {
  return mint.kind === 'string'
    ? { value: mint.value, alphabet: mint.alphabet, length: mint.length }
    : null
}

/**
 * Arms the causal request of a round with exactly one overlapping `kovo.sync` run and >= 1 sequential twin, every
 * slot carrying its own host canary mint.
 */
export function buildMixedOpRaceCausalRequest(round: RaceCausalRound): RaceCausalArming {
  const { runs, stray } = mixedRunsOf(round.exchanges)
  if (runs.length === 0) return { kind: 'not_applicable' }
  try {
    if (stray.length > 0) throw new Unarmed('race_arm_outside_run')
    const kindOf = (r: MixedRun) => {
      const tags = new Set(r.arms.map(a => a.roleTag))
      if (tags.size !== 1) throw new Unarmed('run_mixes_parallel_and_serial')
      return tags.has('parallel') ? 'parallel' : 'serial'
    }
    const burst = runs.filter(r => kindOf(r) === 'parallel')
    const twins = runs.filter(r => kindOf(r) === 'serial')
    const [par] = burst
    if (par === undefined || burst.length !== 1) throw new Unarmed('burst_run_not_unique')
    if (twins.length === 0) throw new Unarmed('sequential_twin_missing')
    const release = round.releases.find(
      r =>
        r.exchangeIds.length === par.arms.length &&
        par.arms.every(a => r.exchangeIds.includes(a.exchangeId)),
    )
    if (release === undefined) throw new Unarmed('burst_release_unattested')
    const graph = buildEvidenceFactGraph({ exchanges: round.ledger })
    const projection = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
    if (projection === null) throw new Unarmed('race_ledger_unsealed')
    const { view } = projection
    const armOf = (id: string): CustodyArm => {
      const fact = graph.exchangesById.get(id)
      const arm = fact === undefined ? null : projection.arm(fact)
      if (arm === null) throw new Unarmed('race_arm_unsealed')
      return arm
    }
    const requestBodyOf = ({ ref }: CustodyArm): string => {
      const body = view.rawBodyText(ref, 'request')
      if (!('kind' in body)) return view.read(body)
      if (body.suffix === 'envelope_absent') return ''
      throw new Unarmed('race_request_body_unsealed')
    }
    // The sealed request line (the kernel's own reading): `METHOD pathAndQuery`, then `\n<body>` only when bodied.
    const requestTextOf = (arm: CustodyArm): string => {
      const line = `${arm.fact.method.toUpperCase()} ${arm.fact.pathAndQuery}`
      const body = requestBodyOf(arm)
      return body === '' ? line : `${line}\n${body}`
    }
    const setupHandles = new Set(runs.flatMap(r => r.fresh.usedHandles))
    const slotOf = (ex: RecordedRoundExchange): CanaryRaceSlot => {
      const own = [...new Set(ex.usedHandles)].filter(
        h => round.canaryMints.has(h) && !setupHandles.has(h),
      )
      const canary = own.length === 1 ? canaryOf(round.canaryMints.get(own[0]!)!) : null
      if (canary === null) throw new Unarmed('slot_canary_unbound')
      const arm = armOf(ex.exchangeId)
      const { ref, fact } = arm
      const order = hostOrderOf(fact)
      const outcome = foldSealedOutcome(view, ref)
      if (outcome.kind === 'unsealed') throw new Unarmed('race_slot_outcome_unsealed')
      return {
        id: fact.exchangeId,
        operationKey: fact.operationKey,
        sentTick: order.sent,
        doneTick: order.done,
        outcome: outcome.outcome,
        requestText: requestBodyOf(arm),
        canary,
      }
    }
    const readbackOf = (
      ex: RecordedRoundExchange | undefined,
      at: 'sent' | 'done',
    ): Exclude<RaceReadback, { kind: 'unobserved' }> => {
      if (ex === undefined) throw new Unarmed('readback_missing')
      const arm = armOf(ex.exchangeId)
      const { ref, fact } = arm
      const id = fact.exchangeId
      const tick = hostOrderOf(fact)[at]
      const body = view.rawBodyText(ref, 'response')
      if ('kind' in body || fact.status === null) return { kind: 'truncated', id, tick }
      const document = toCodecDocument({
        status: fact.status,
        headers: fact.responseHeaders,
        body: { kind: 'complete', text: view.read(body) },
      })
      return document.kind === 'json'
        ? { kind: 'whole', id, tick, requestText: requestTextOf(arm), document }
        : { kind: 'truncated', id, tick }
    }
    const named = new Set<string>()
    const runOf = (r: MixedRun, i: number) => {
      const fresh = round.freshStateOf(r.fresh, r.arms)
      if (fresh === null) throw new Unarmed('fresh_state_unbound')
      const firstArm = Math.min(...r.arms.map(a => a.seq))
      const before = round.exchanges
        .filter(e => e.roleTag === 'beforeRead' && e.seq > r.fresh.seq && e.seq < firstArm)
        .at(-1)
      // Baseline: completed before any slot was sent; settled: sent after every slot completed.
      const baseline = readbackOf(before, 'done')
      const settled = readbackOf(r.after, 'sent')
      const slots = r.arms.map(slotOf)
      named.add(armOf(r.fresh.exchangeId).fact.exchangeId)
      for (const id of [baseline.id, ...slots.map(s => s.id), settled.id]) named.add(id)
      return {
        runId: `${round.batchId}:${i}`,
        freshStateId: fresh,
        baseline,
        slots,
        settled,
      }
    }
    const burstRun = runOf(par, 0)
    const sequential = twins.map((r, i) => runOf(r, i + 1))
    // A run's outer span is baseline sent .. settled done: a write inside it may be what the run's readbacks carry.
    const outerSpans = [burstRun, ...sequential].map(run => {
      const lo = hostOrderOf(armOf(run.baseline.id).fact).sent
      return [lo, hostOrderOf(armOf(run.settled.id).fact).done] as const
    })
    // An arm the seal did not admit is skipped here: the kernel refuses the whole ledger (`ledger_unsealed`).
    const ledgerArms = graph.exchanges.flatMap(fact => projection.arm(fact) ?? [])
    const otherWrites = ledgerPoisonArms(projection, ledgerArms, named).flatMap(arm => {
      const order = arm.fact.hostOrder
      if (order === null || outerSpans.some(([lo, hi]) => !(order.done < lo || order.sent > hi)))
        return []
      return [{ id: arm.fact.exchangeId, tick: order.sent, requestText: requestTextOf(arm) }]
    })
    const race: MixedOpRaceEffectInput = {
      invariant: { kind: 'single_winner', burst: burstRun, sequential },
      barrierOverlap: { kind: 'host_barrier', releaseTick: release.releaseTick },
      otherWrites,
    }
    const [first, second, ...rest] = burstRun.slots.map(s => s.id)
    if (first === undefined || second === undefined) throw new Unarmed('burst_run_not_unique')
    const request: MixedOpRaceCausalRequest = {
      family: 'mixed_op_race',
      ledger: round.ledger,
      racers: [first, second, ...rest],
      twins: sequential.map(run => run.slots.map(s => s.id)),
      race,
      premises: [],
    }
    return { kind: 'armed', request }
  } catch (err) {
    if (err instanceof Unarmed) return { kind: 'unarmed', reason: err.message }
    throw err
  }
}

/**
 * Arms the round's causal race request from its host facts and settles it through `kernel.evaluateCausalProof`
 * (KIS-tapped). The kernel's result is returned verbatim; the host never decides a verdict.
 */
export function settleMixedOpRaceCausal(
  core: ProveHostCore,
  state: RoundState,
): RaceCausalSettlement {
  const canaries = mutationCanariesOf(state)
  const arming = buildMixedOpRaceCausalRequest({
    exchanges: state.exchanges,
    ledger: roundFactExchanges(core, state),
    canaryMints: state.deltaMints,
    releases: burstReleasesOf(state),
    freshStateOf: (fresh, arms) =>
      freshStateOf(fresh, arms, canaries, state.fork.scopes)?.id ?? null,
    batchId: `${core.runId}:r${state.round}:causal-race`,
  })
  switch (arming.kind) {
    case 'not_applicable':
      return arming
    case 'unarmed':
      core.onCounter?.(`coding_prove.causal_race.unarmed.${arming.reason}`)
      return arming
    case 'armed': {
      const result = evaluateCausalProofWithKis(core, arming.request)
      core.onCounter?.(
        result.ok
          ? 'coding_prove.causal_race.confirmed'
          : `coding_prove.causal_race.vetoed.${result.rejectCode}`,
      )
      return { kind: 'settled', request: arming.request, result }
    }
    default: {
      const unreachable: never = arming
      throw new TypeError(`unknown race causal arming ${JSON.stringify(unreachable)}`)
    }
  }
}
