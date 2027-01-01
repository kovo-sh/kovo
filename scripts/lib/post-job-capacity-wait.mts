/**
 * The post-job offload capacity wait shared by every caller of post-job-remote-offload.mts that cannot run local:
 * the R3-05 kernel checks (kernel-check-offload.mts), every job-done heavy child (job-done-offload.mts: salvage checks,
 * flake recheck, deliverable exit commands) and the merge train's generated-JSON row
 * tools (merge-train-manifest-conflict.mts `runOnRowHost`).
 *
 * An `unplaced` outcome with `cause: 'capacity'` (pool-headroom CAPACITY_WAIT_REASONS, e.g. `pick: pool_saturated`,
 * or `pick: priority_yield`) is a wait, not a verdict: the offload is re-run at the next released lease
 * (post-job-release-wake.mts), at the latest after POST_JOB_WAIT_PROBE_MS, until it places or the caller's own `timeoutMs` has passed since the first pick.
 * The deliverable check passes no limit (`Infinity`): it waits until a machine takes it or its process is stopped.
 * A spent wait stays `unplaced` (`cause: 'capacity'`, the reason names the budget); the caller fails closed. Only a
 * repo the pool serves (post-job-placement `poolServesRepo`) can ever be shipped to a remote, so a capacity miss on any
 * other repo (a temp fixture) is a routing miss at once: no later pick could place it.
 *
 * A `critical` pick that waits stands on the admission board (pool-critical-waiter.mts), so lower jobs yield to it. That
 * waiter stays between the picks and is gone however the wait ends: placed, spent, not served or thrown. So is the file
 * of a wait in any other lane. All picks of one wait carry its `OffloadWait`, which `offload` hands to its placement.
 *
 * Refused commands that ask for the same thing (the pick's job kind, left-out node, capability and stated cost, over the
 * same registry) stand in one line (post-job-pick-turn.mts): the first asks, and its refusal answers the others. A
 * command leaves the line once it has its machine, before it runs there, so the next one asks at once.
 */
import { endJobWait, newJobWait, openCriticalWait } from './pool-critical-waiter.mts'
import { placementLane } from './pool-scheduler-priority.mts'
import { joinPickLine, type PickLine } from './post-job-pick-turn.mts'
import { POST_JOB_WAIT_PROBE_MS, poolServesRepo, type WaitClock } from './post-job-placement.mts'
import { placeWake, placeWakeLine, type ReleaseMark } from './post-job-release-wake.mts'
import type { OffloadOutcome, OffloadWait } from './post-job-remote-offload.mts'

type Env = Record<string, string | undefined>

export interface CapacityWaitSpec {
  /** Telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The worktree the offloaded command ships (its repo decides whether the pool can serve it at all). */
  readonly cwd: string
  readonly env: Env
  /** The job kind `offload` picks for (its admission-board waiter's job). */
  readonly jobKind: string
  /** The budget of the capacity wait, from the first pick: the command's run timeout, or `Infinity` = until it places. */
  readonly timeoutMs: number
  /** The wait's clock (production: post-job-placement `wallClock`). */
  readonly clock: WaitClock
  readonly say: (line: string) => void
}

/** What this wait shares with its offload: the pick under way, and its place in the line once one was refused. */
interface Turn {
  asked: {
    readonly what: readonly string[]
    readonly mark: ReleaseMark
    readonly at: number
  } | null
  line: PickLine | null
}
/** What one pick, or a refusal another waiter got, answered; `mark`: the journal position that answer speaks for. */
type Answer =
  | { readonly kind: 'ended'; readonly out: OffloadOutcome }
  | { readonly kind: 'full'; readonly out: Unplaced; readonly mark: ReleaseMark }
type Unplaced = Extract<OffloadOutcome, { readonly where: 'unplaced' }>

/** `offload`, re-picked after each capacity miss until it places or `s.timeoutMs` has passed (module doc). */
export function offloadWithCapacityWait(
  s: CapacityWaitSpec,
  offload: (wait: OffloadWait) => OffloadOutcome,
): OffloadOutcome {
  const turn: Turn = { asked: null, line: null }
  const wait: OffloadWait = {
    ...newJobWait(s.jobKind, true),
    // The mark comes before the pick: a lease released while it runs ends the next wait at once.
    asking: what => void (turn.asked = { what, mark: s.clock.mark(s.env), at: s.clock.now() }),
    served: () => turn.line?.leave(),
  }
  // pickRemote leases (and so posts) as this process, on the board of the same env.
  const close = openCriticalWait(s.jobKind, process.pid, { env: s.env })
  try {
    return pickUntilPlaced(s, turn, () => offload(wait))
  } finally {
    turn.line?.leave()
    close()
    endJobWait(wait, { env: s.env })
  }
}

function pickUntilPlaced(
  s: CapacityWaitSpec,
  turn: Turn,
  offload: () => OffloadOutcome,
): OffloadOutcome {
  const start = s.clock.now()
  let answer = ownPick(s, turn, offload)
  for (let attempt = 1; ; attempt++) {
    if (answer.kind === 'ended') return answer.out
    const { out, mark } = answer
    const waited = s.clock.now() - start
    const budget = `waited_ms=${waited} budget_ms=${Number.isFinite(s.timeoutMs) ? s.timeoutMs : 'none'}`
    if (waited >= s.timeoutMs)
      return { ...out, reason: `${out.reason}; capacity wait spent (${budget})` }
    s.say(
      `POST_JOB_OFFLOAD_WAIT label=${s.label} reason=${JSON.stringify(out.reason)} attempt=${attempt} ${budget}`,
    )
    const shared = sharedAnswer(s, turn.line, mark, start + s.timeoutMs)
    answer =
      shared === null
        ? ownPick(s, turn, offload)
        : { kind: 'full', out: { ...out, reason: shared.reason }, mark: shared.mark }
  }
}

/** Run `offload`; a capacity miss joins the line (the first one) and answers those behind it. */
function ownPick(s: CapacityWaitSpec, turn: Turn, offload: () => OffloadOutcome): Answer {
  turn.asked = null
  const out = offload()
  if (out.where !== 'unplaced' || out.cause !== 'capacity') return { kind: 'ended', out }
  if (!poolServesRepo(s.cwd, s.env)) {
    const reason = `${out.reason}; repo-not-pool-served`
    return { kind: 'ended', out: { ...out, cause: 'routing', reason } }
  }
  const { asked } = turn as Turn // set by the pick inside `offload`
  if (asked === null) throw new Error(`${s.label}: the offload did not hand its wait to its pick`)
  turn.line ??= joinPickLine({
    env: s.env,
    group: ['offload', ...asked.what, s.env.KOVO_COMPUTE_POOL ?? ''],
    job: s.label,
    lane: placementLane(undefined, s.env as NodeJS.ProcessEnv),
    clock: s.clock,
    say: s.say,
  })
  turn.line?.refused(asked.mark, asked.at, { action: 'wait', reason: out.reason }, [])
  return { kind: 'full', out, mark: asked.mark }
}

/** Block until this wait must pick for itself (null), or the refusal of one ahead of it in the line answers it too. */
function sharedAnswer(
  s: CapacityWaitSpec,
  line: PickLine | null,
  since: ReleaseMark,
  stopAt: number,
): { readonly reason: string; readonly mark: ReleaseMark } | null {
  const t0 = s.clock.now()
  if (line === null) {
    placeWake(s.clock, s.say, s.label, since, Math.min(POST_JOB_WAIT_PROBE_MS, stopAt - t0))
    return null
  }
  const next = line.next(since, POST_JOB_WAIT_PROBE_MS, stopAt, () => false)
  const why = next.kind === 'probe' ? next.reason : 'shared_probe'
  s.say(placeWakeLine(s.label, why, s.clock.now() - t0))
  return next.kind === 'answered' ? { reason: String(next.decision.reason), mark: next.mark } : null
}
