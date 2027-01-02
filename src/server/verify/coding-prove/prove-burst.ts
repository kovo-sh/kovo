/**
 * The `kovo.sync` release barrier (`layer: verify`): one host-synchronized burst of brokered `kovo.http` arms captured
 * by the script's thunks, e.g. the two operations of a linearizability / use-limit race. Every arm is prepared (persona,
 * scope, mint handles, pre-probe anonymous control) and its origin's quiesce admission resolved BEFORE any arm is
 * released; the release then starts every send in one synchronous turn, so the host fact log records overlapping
 * wall-clock spans. Arms are recorded in index order. Quiesce: a proof round rides its round's exclusive
 * `EXCLUSIVE_PROVE` lease (held until round end, so it spans the parallel AND the serial twin); an explore round holds
 * a per-barrier exclusive lease on each origin, released in `finally` whatever the arms do. Fail closed: every origin
 * must ride a `round_lease` (`burst_not_quiesced`, checked before any send) and every answered arm must be free of
 * `5xx` / `429` jitter (`burst_arm_unstable`). PGT-E4: the release takes one host order tick strictly before any arm's
 * send stamp, recorded per round with the barrier's recorded arms (`burstReleasesOf`), so a causal race producer cites
 * a host-attested barrier (never a model claim). Two arms never carry one persona's valid step-up code: it is good
 * for one request, so the second arm would have to leave a time step later.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { TARGET_LOAD_POLICY_HARD_CEILINGS } from '../../run-safety-budgets.ts'
import type { NoOriginTurn } from '../../boundary/transport/origin-quiesce-barrier.ts'
import { err, isErr, mapResult, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { releaseRoundQuiesce, roundQuiesceHoldOf } from './prove-round-origin-lease.ts'
import { nextHostTick } from './prove-host-order.ts'
import {
  prepareExchange,
  recordPreparedExchange,
  sendPreparedExchange,
} from './prove-host-dispatch.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { admitRoundHop, heldAdmission, type ProveHopQuiesce } from './prove-round-quiesce.ts'
import { roundPlaneLanesOf } from './prove-state-plane-domain.ts'
import { UNPLANTED_HOP, type HopPlantProvenance } from './prove-quiet-window.ts'
import type { RoundState } from './prove-round-state.ts'
import type { FetchRedirectMode } from './prove-fetch-init.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'
import {
  type NoAnswer,
  noAnswerError,
  noTurnAnswer,
  proveSendFailureOf,
} from './prove-transport-error.ts'

const KOVO_SYNC_BARRIER_USAGE =
  'await kovo.sync([() => user.fetch(a, init), () => user.fetch(b, init), ...]) (each thunk issues exactly one request)'

/**
 * Registered physical ceiling on one burst's arms: the broker's hard per-origin in-flight ceiling. More arms than the
 * origin can hold in flight at once queue behind each other in the broker, so the burst would not be simultaneous.
 */
export const BURST_ARM_CEILING = TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight

/** One burst arm as the sandbox normalized it (the same normalizer as `kovo.http`'s object form). */
export interface ProveBurstArm {
  readonly persona: string
  readonly req: ProveHttpRequest
  readonly redirect: FetchRedirectMode
}

const syncFailure = (problem: string, code: ProveSandboxMisuseCode) =>
  new ProveSandboxApiMisuseError(`kovo.sync: ${problem}`, KOVO_SYNC_BARRIER_USAGE, code)

/** Per-round ordinal of explore bursts (each holds its own quiesce lease key). */
const burstOrdinalByRound = new WeakMap<RoundState, number>()

/** One host release barrier: its host order tick (before every arm's send stamp) and the arms it recorded. */
export interface BurstRelease {
  readonly releaseTick: number
  readonly exchangeIds: readonly string[]
}
/** Round-scoped: entries die with their `RoundState`. */
const releasesByRound = new WeakMap<RoundState, BurstRelease[]>()

/** The round's host-attested burst releases, in release order. */
export const burstReleasesOf = (state: RoundState): readonly BurstRelease[] =>
  releasesByRound.get(state) ?? []

/**
 * Prepare every arm, resolve every origin's quiesce admission, then release all sends in one synchronous turn. Every
 * answered arm is recorded (in index order) even when another arm fails; the first failure then rethrows.
 */
export async function dispatchBurst(
  core: ProveHostCore,
  state: RoundState,
  arms: readonly ProveBurstArm[],
): Promise<readonly RecordedProveExchange[]> {
  if (arms.length < 2 || arms.length > BURST_ARM_CEILING) {
    throw syncFailure(
      `a barrier needs 2..${BURST_ARM_CEILING} arms (got ${arms.length})`,
      'burst_over_ceiling',
    )
  }
  const prepared: PreparedExchange[] = []
  for (const arm of arms) {
    prepared.push(await prepareExchange(core, state, arm.persona, arm.req, false))
  }
  const factorPersonas = prepared.flatMap(p =>
    p.secrets.kind === 'carried' ? p.secrets.factorPersonas : [],
  )
  const shared = factorPersonas.find((persona, i) => factorPersonas.indexOf(persona) !== i)
  if (shared !== undefined) {
    core.onCounter?.('coding_prove.sync.factor_shared')
    throw syncFailure(
      `two arms carry the valid stepUpFactor code of "${shared}", which one request may send per time step; send it ` +
        'from one arm (no arm was released)',
      'sandbox_api_misuse',
    )
  }
  const signal = prepared[0]!.signal
  // Explore holds its own exclusive lease for the burst window only; a proof round's lease outlives the burst.
  const ordinal = (burstOrdinalByRound.get(state) ?? 0) + 1
  burstOrdinalByRound.set(state, ordinal)
  const leaseKey = state.explore ? `${state.session}:burst${ordinal}` : null
  try {
    const admission = new Map<string, ProveHopQuiesce>()
    const laneOf = (p: PreparedExchange): string =>
      roundPlaneLanesOf(core, p.resolvedUrl.origin, p.dial).lane
    // One global acquisition order (sorted lanes) so two multi-origin bursts can never deadlock on each other.
    for (const lane of [...new Set(prepared.map(laneOf))].sort()) {
      const arms = prepared.filter(p => laneOf(p) === lane)
      const admitted = await burstQuiesceOf(core, state, leaseKey, arms[0]!, signal, arms)
      if (isErr(admitted)) throw noAnswerError(noTurnAnswer(admitted.error, 'http'))
      admission.set(lane, admitted.value)
    }
    if ([...admission.values()].some(a => a.kind !== 'round_lease')) {
      core.onCounter?.('coding_prove.sync.not_quiesced')
      throw syncFailure('an origin lacks exclusive round-lease admission', 'burst_not_quiesced')
    }
    core.onCounter?.('coding_prove.burst.released')
    core.onCounter?.('coding_prove.burst.arms', prepared.length)
    // Every factor code is drawn before the release: a step spent since its arm was prepared refuses the whole barrier
    // here, and no released arm waits for a code.
    for (const p of prepared) if (p.secrets.kind === 'carried') p.secrets.draw(p)
    // The release barrier: every send starts here, in this one synchronous turn. Each arm re-enters the exclusive lease,
    // so the broker admits the live arms together on bounded token debt instead of pacing them 1/rps apart (which would
    // serialize the race at the target and read as a false `parallel_within_limit`).
    const releaseTick = nextHostTick(state)
    const settled = await Promise.allSettled(
      prepared.map(p => sendPreparedExchange(core, state, p, admission.get(laneOf(p))!)),
    )
    const recorded: RecordedProveExchange[] = []
    let failure: NoAnswer | undefined
    for (const [i, s] of settled.entries()) {
      const sent = s.status === 'fulfilled' ? s.value : err(proveSendFailureOf(s.reason, 'http'))
      if (isErr(sent)) failure ??= sent.error
      else
        recorded.push(
          unwrapOrThrow(
            recordPreparedExchange(core, state, prepared[i]!, sent.value),
            noAnswerError,
          ),
        )
    }
    const released = releasesByRound.get(state) ?? []
    released.push(Object.freeze({ releaseTick, exchangeIds: recorded.map(r => r.exchangeId) }))
    releasesByRound.set(state, released)
    if (failure !== undefined) {
      core.onCounter?.('coding_prove.burst.arm_failed')
      throw noAnswerError(failure)
    }
    const unstable = recorded.find(r => r.status >= 500 || r.status === 429)
    if (unstable !== undefined) {
      core.onCounter?.('coding_prove.sync.arm_unstable')
      throw syncFailure(
        `arm ${unstable.exchangeId} answered ${unstable.status}; a jittered arm voids the barrier`,
        'burst_arm_unstable',
      )
    }
    return recorded
  } finally {
    if (leaseKey !== null) releaseRoundQuiesce(core, leaseKey)
  }
}

/** One lane's arms share one admission: a host plant provenance only every arm there witnesses, else unplanted. */
function burstPlantOf(arms: readonly PreparedExchange[]): HopPlantProvenance {
  const [first] = arms
  return first !== undefined && arms.every(a => a.plant.kind === first.plant.kind)
    ? first.plant
    : UNPLANTED_HOP
}

/** A proof arm rides the round's admission; an explore arm the burst's own exclusive lease (else the per-hop lease). */
async function burstQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  leaseKey: string | null,
  { resolvedUrl: { origin }, dial }: PreparedExchange,
  signal: AbortSignal,
  arms: readonly PreparedExchange[],
): Promise<Result<ProveHopQuiesce, NoOriginTurn>> {
  if (leaseKey === null) return admitRoundHop(core, state, origin, signal, burstPlantOf(arms), dial)
  const round = { session: leaseKey, clock: state.clock, caller: state.caller }
  const hold = await roundQuiesceHoldOf(core, round, origin, signal, 'exclusive_prove', dial)
  return mapResult(hold, heldAdmission)
}
