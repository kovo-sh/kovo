/**
 * `kovo.burst` (`layer: verify`): one host-synchronized burst of brokered `kovo.http` arms — either N identical clones
 * (`kovo.burst(spec, count)`) or distinct requests (`kovo.burst([specA, specB, ...])`), e.g. the two operations of a
 * linearizability / use-limit race. Every arm is prepared (persona, scope, mint handles, pre-probe anonymous control)
 * and its origin's quiesce admission resolved BEFORE any arm is released; the release then starts every send in one
 * synchronous turn, so the host fact log records overlapping wall-clock spans. Arms are recorded in index order and the
 * framed responses return in index order. Quiesce: a proof round rides its round's exclusive `EXCLUSIVE_PROVE` lease
 * (held until round end, so it spans the parallel AND the serial twin); an explore round holds a per-burst exclusive
 * lease on each origin, released in `finally` whatever the arms do.
 */
import { TARGET_LOAD_POLICY_HARD_CEILINGS } from '../../run-safety-budgets.ts'
import { releaseRoundQuiesce, roundQuiesceLeaseOf, type ProveHostCore } from './prove-host-core.ts'
import {
  prepareExchange,
  recordPreparedExchange,
  sendPreparedExchange,
  type PreparedExchange,
} from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { roundHopQuiesceOf, type ProveHopQuiesce } from './prove-round-quiesce.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError, type ProveHttpRequest } from './prove-sandbox-api.ts'
import { proveSendFailureOf } from './prove-transport-error.ts'

export const KOVO_BURST_USAGE =
  'await kovo.burst([specA, specB, ...]) (distinct arms) or await kovo.burst(spec, count) (count identical ' +
  'clones); spec = { persona, url, method?, headers?, json?, body?, role? }; resolves to the responses in index order'

/**
 * Registered physical ceiling on one burst's arms: the broker's hard per-origin in-flight ceiling. More arms than the
 * origin can hold in flight at once queue behind each other in the broker, so the burst would not be simultaneous.
 */
export const BURST_ARM_CEILING = TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight

/** One burst arm as the sandbox normalized it (the same normalizer as `kovo.http`'s object form). */
export interface ProveBurstArm {
  readonly persona: string
  readonly req: ProveHttpRequest
  readonly followRedirects: boolean
}

export interface ProveBurstDeps {
  /** Normalize one spec exactly as `kovo.http({ persona, url, ... })` would (scope role forcing included). */
  readonly armOf: (spec: unknown) => ProveBurstArm
  /** Frame one recorded arm into the script-facing response (scrubbed, scope-recorded). */
  readonly frame: (recorded: RecordedProveExchange) => unknown
}

const burstMisuse = (problem: string) =>
  new ProveSandboxApiMisuseError(`kovo.burst: ${problem}`, KOVO_BURST_USAGE)

/** The burst's spec list from either call form; anything else (or a size outside 2..ceiling) fails closed. */
export function burstSpecsOf(args: readonly unknown[]): readonly unknown[] {
  let argc = args.length
  while (argc > 0 && args[argc - 1] === undefined) argc--
  const [first, second] = args
  let specs: readonly unknown[]
  if (Array.isArray(first)) {
    if (argc !== 1) throw burstMisuse(`the array form takes exactly one argument (got ${argc})`)
    specs = first
  } else {
    if (argc !== 2)
      throw burstMisuse(`expected (specs[]) or (spec, count) (got ${argc} argument(s))`)
    if (typeof second !== 'number' || !Number.isInteger(second)) {
      throw burstMisuse('count must be an integer')
    }
    if (second < 2 || second > BURST_ARM_CEILING) throw sizeMisuse(second)
    specs = Array.from({ length: second }, () => first)
  }
  if (specs.length < 2 || specs.length > BURST_ARM_CEILING) throw sizeMisuse(specs.length)
  return specs
}

function sizeMisuse(n: number): ProveSandboxApiMisuseError {
  return burstMisuse(
    `a burst needs 2..${BURST_ARM_CEILING} arms (got ${n}); the ceiling is the broker's per-origin in-flight ceiling`,
  )
}

/** `kovo.burst(...)`: parse, normalize every arm, dispatch them as one burst, frame the responses in index order. */
export async function runProveBurst(
  core: ProveHostCore,
  state: RoundState,
  args: readonly unknown[],
  deps: ProveBurstDeps,
): Promise<readonly unknown[]> {
  const arms = burstSpecsOf(args).map((spec, i) => {
    if (spec === null || typeof spec !== 'object' || Array.isArray(spec)) {
      throw burstMisuse(`spec ${i} must be a request object`)
    }
    const arm = deps.armOf(spec)
    if (arm.followRedirects)
      throw burstMisuse(`spec ${i}: followRedirects is not allowed in a burst`)
    return arm
  })
  const recorded = await dispatchBurst(core, state, arms)
  return Object.freeze(recorded.map(r => deps.frame(r)))
}

/** Per-round ordinal of explore bursts (each holds its own quiesce lease key). */
const burstOrdinalByRound = new WeakMap<RoundState, number>()

/**
 * Prepare every arm, resolve every origin's quiesce admission, then release all sends in one synchronous turn. Every
 * answered arm is recorded (in index order) even when another arm fails; the first failure then rethrows.
 */
export async function dispatchBurst(
  core: ProveHostCore,
  state: RoundState,
  arms: readonly ProveBurstArm[],
): Promise<readonly RecordedProveExchange[]> {
  if (arms.length < 2 || arms.length > BURST_ARM_CEILING) throw sizeMisuse(arms.length)
  const prepared: PreparedExchange[] = []
  for (const arm of arms) {
    prepared.push(await prepareExchange(core, state, arm.persona, arm.req, false))
  }
  const signal = prepared[0]!.signal
  // Explore holds its own exclusive lease for the burst window only; a proof round's lease outlives the burst.
  const ordinal = (burstOrdinalByRound.get(state) ?? 0) + 1
  burstOrdinalByRound.set(state, ordinal)
  const leaseKey = state.explore ? `${state.session}:burst${ordinal}` : null
  try {
    const admission = new Map<string, ProveHopQuiesce>()
    // One global acquisition order (sorted origins) so two multi-origin bursts can never deadlock on each other.
    for (const origin of [...new Set(prepared.map(p => p.resolvedUrl.origin))].sort()) {
      admission.set(origin, await burstQuiesceOf(core, state, leaseKey, origin, signal))
    }
    core.onCounter?.('coding_prove.burst.released')
    core.onCounter?.('coding_prove.burst.arms', prepared.length)
    // The release barrier: every send starts here, in this one synchronous turn. Each arm re-enters the exclusive lease,
    // so the broker admits the live arms together on bounded token debt instead of pacing them 1/rps apart (which would
    // serialize the race at the target and read as a false `parallel_within_limit`).
    const settled = await Promise.allSettled(
      prepared.map(p => sendPreparedExchange(core, state, p, admission.get(p.resolvedUrl.origin)!)),
    )
    const recorded: RecordedProveExchange[] = []
    let failure: PromiseRejectedResult | undefined
    for (const [i, s] of settled.entries()) {
      if (s.status === 'fulfilled')
        recorded.push(recordPreparedExchange(core, state, prepared[i]!, s.value))
      else failure ??= s
    }
    if (failure !== undefined) {
      core.onCounter?.('coding_prove.burst.arm_failed')
      throw proveSendFailureOf(failure.reason, 'http')
    }
    return recorded
  } finally {
    if (leaseKey !== null) releaseRoundQuiesce(core, leaseKey)
  }
}

/** A proof arm rides the round lease; an explore arm the burst's own exclusive lease (else the per-hop lease). */
async function burstQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  leaseKey: string | null,
  origin: string,
  signal: AbortSignal,
): Promise<ProveHopQuiesce> {
  if (leaseKey === null) return roundHopQuiesceOf(core, state, origin, signal)
  const leaseToken = await roundQuiesceLeaseOf(
    core,
    { session: leaseKey, clock: state.clock },
    origin,
    signal,
  )
  return leaseToken === null ? { kind: 'hop_lease' } : { kind: 'round_lease', leaseToken }
}
