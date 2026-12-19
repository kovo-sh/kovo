/**
 * Per-phase wall clock of one PRE_ENQUEUE_CHECK (`plan_ms setup_ms tsc_ms static_ms tests_ms` beside `elapsed_ms`).
 *
 *   - `plan`: the test-impact selection (the fanout planner on the coordinator, or the node's own graph selection).
 *   - `tsc`: the merged tree's incremental typecheck. `static`: the static ratchets, started beside tsc and settled
 *     after it (the two overlap: the checks' critical path is their max).
 *   - `tests`: the fast suites (a selected build-artifact consumer's bundle build included); a sharded check's is the
 *     fanout's wall (retries and the single-node remainder included) beyond shard 1's overlapped checks.
 *   - `setup`: the rest of `elapsed` (refs + merged commit + commit guards, scratch worktree / remote checkout, node
 *     placement), so the five phases account for the whole check: `plan + setup + max(tsc, static) + tests`.
 *     The coordinator measures its sub-phases where they run (`setupClock`): `place_wait` (waiting for a node),
 *     `checkout` (scratch worktree, or the remote checkout + sync around the node's tree check), `merge` (refs +
 *     merged commit), `guards` (commit guards). A sub-phase this check's path never ran is absent (never 0), and
 *     `setup_other` is the remainder, so `setup = sum(sub-phases) + setup_other`.
 *
 * Measured where each phase runs (the node's tree check reports its phases in its `PRE_ENQUEUE_RESULT` receipt);
 * the coordinator adds its own plan wall and derives `setup` once, from the final `elapsed`.
 */
import { conclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'

export interface PreEnqueuePhaseMs {
  readonly plan: number
  readonly setup: number
  readonly tsc: number
  readonly static: number
  readonly tests: number
}
type Phase = keyof PreEnqueuePhaseMs
const PHASES = ['plan', 'setup', 'tsc', 'static', 'tests'] as const satisfies readonly Phase[]

export const SETUP_PHASES = ['place_wait', 'checkout', 'merge', 'guards'] as const
export type SetupPhase = (typeof SETUP_PHASES)[number]
/** Setup's measured sub-phases (a key is present only when its sub-phase ran) and the unmeasured remainder. */
export interface SetupSplitMs {
  readonly measured: Readonly<Partial<Record<SetupPhase, number>>>
  readonly other: number
}
/** The coordinator's settled phases (`withSetupMs`): node-side phases plus the split of its own `setup`. */
export interface SettledPhaseMs extends PreEnqueuePhaseMs {
  readonly setupSplit: SetupSplitMs
}
/** Every `<field>_ms` the summary line can carry, in line order (the perf digest's matchers derive from it). */
export const PRE_ENQUEUE_PHASE_FIELDS = [
  'plan',
  'setup',
  ...SETUP_PHASES,
  'setup_other',
  'tsc',
  'static',
  'tests',
] as const

/** A receipt's `phasesMs` back into the record; null when absent or off-contract (the line then omits the fields). */
export function parsePhaseMs(v: unknown): PreEnqueuePhaseMs | null {
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  const ok = PHASES.every(p => typeof o[p] === 'number' && Number.isFinite(o[p]) && o[p] >= 0)
  if (!ok) return null
  return {
    plan: o.plan as number,
    setup: o.setup as number,
    tsc: o.tsc as number,
    static: o.static as number,
    tests: o.tests as number,
  }
}

/** Accumulating phase clock over an injectable monotonic `now` (ms). */
export function phaseClock(now: () => number = () => performance.now()) {
  const ms: Record<Phase, number> = { plan: 0, setup: 0, tsc: 0, static: 0, tests: 0 }
  return {
    /** Run `fn`, charging its wall to `phase` (a throw is charged too). */
    time<T>(phase: Phase, fn: () => T): T {
      const t0 = now()
      try {
        return fn()
      } finally {
        ms[phase] += now() - t0
      }
    },
    /** Start a phase that ends later (the static ratchets settle after tsc); the returned stop charges it once. */
    start(phase: Phase): () => void {
      const t0 = now()
      let stopped = false
      return () => {
        if (stopped) return
        stopped = true
        ms[phase] += now() - t0
      }
    },
    snapshot(): PreEnqueuePhaseMs {
      return {
        plan: Math.round(ms.plan),
        setup: Math.round(ms.setup),
        tsc: Math.round(ms.tsc),
        static: Math.round(ms.static),
        tests: Math.round(ms.tests),
      }
    },
  }
}

/** `phases` with `extra` ms added per phase. */
export function addPhaseMs(
  phases: PreEnqueuePhaseMs,
  extra: Partial<PreEnqueuePhaseMs>,
): PreEnqueuePhaseMs {
  return {
    plan: phases.plan + (extra.plan ?? 0),
    setup: phases.setup + (extra.setup ?? 0),
    tsc: phases.tsc + (extra.tsc ?? 0),
    static: phases.static + (extra.static ?? 0),
    tests: phases.tests + (extra.tests ?? 0),
  }
}

/** Coordinator-side setup sub-phase clock over the check's own `now` (ms); `snapshot` rounds what was charged. */
export function setupClock(now: () => number) {
  const ms: Partial<Record<SetupPhase, number>> = {}
  const charge = (phase: SetupPhase, d: number) => {
    ms[phase] = (ms[phase] ?? 0) + Math.max(0, d)
  }
  let mark = now()
  return {
    /** Charge the wall since the previous lap (or the clock's start) to `phase`. */
    lap(phase: SetupPhase): void {
      const t = now()
      charge(phase, t - mark)
      mark = t
    },
    /** Restart the lap without charging (the wall since the previous lap belongs to another phase). */
    mark(): void {
      mark = now()
    },
    /** The wall since the previous lap / mark, restarting there and charging nothing (`add` charges a part). */
    take(): number {
      const t = now()
      const d = t - mark
      mark = t
      return d
    },
    /** Charge an externally measured wall (the remote checkout: the gate spawn's wall beyond the node's check). */
    add(phase: SetupPhase, d: number): void {
      charge(phase, d)
    },
    snapshot(): SetupSplitMs['measured'] {
      return Object.fromEntries(
        SETUP_PHASES.flatMap(p => (p in ms ? [[p, Math.round(ms[p]!)]] : [])),
      )
    },
  }
}
export type SetupClock = ReturnType<typeof setupClock>

/**
 * `setup` = the check's `elapsedMs` not spent in plan, the overlapped checks, or the suites, split into the
 * `measured` sub-phases plus the `other` remainder (never negative: rounding slop past the remainder raises `setup`).
 */
export function withSetupMs(
  phases: PreEnqueuePhaseMs,
  elapsedMs: number,
  measured: SetupSplitMs['measured'],
): SettledPhaseMs {
  const checked = phases.plan + Math.max(phases.tsc, phases.static) + phases.tests
  const remainder = Math.max(0, Math.round(elapsedMs - checked))
  const split = Object.values(measured).reduce((a, b) => a + b, 0)
  const other = Math.max(0, remainder - split)
  return { ...phases, setup: split + other, setupSplit: { measured, other } }
}

/**
 * ` plan_ms=<n> setup_ms=<n> [<sub>_ms=<n> ... setup_other_ms=<n>] tsc_ms=<n> static_ms=<n> tests_ms=<n>`, or ''
 * with no recorded phases; the setup split only on settled phases, a sub-phase only when it was measured.
 */
export function formatPhaseFields(phases: PreEnqueuePhaseMs | SettledPhaseMs | undefined): string {
  if (!phases) return ''
  const split = 'setupSplit' in phases ? phases.setupSplit : null
  const fields: Partial<Record<(typeof PRE_ENQUEUE_PHASE_FIELDS)[number], number>> = {
    ...phases,
    ...split?.measured,
    ...(split ? { setup_other: split.other } : {}),
  }
  return PRE_ENQUEUE_PHASE_FIELDS.flatMap(f =>
    fields[f] === undefined ? [] : [` ${f}_ms=${fields[f]}`],
  ).join('')
}

/** `check`'s verdict with `select`'s wall (the node's test-scope selection, run first) charged to its `plan` phase. */
export function planTimed<S>(
  select: () => S,
  check: (scope: S) => InfraVerdict<PreEnqueueResult>,
): InfraVerdict<PreEnqueueResult> {
  const t0 = performance.now()
  const scope = select()
  const plan = Math.round(performance.now() - t0)
  const r = check(scope)
  if (r.kind !== 'conclusive' || !r.value.phasesMs) return r
  return conclusive({ ...r.value, phasesMs: addPhaseMs(r.value.phasesMs, { plan }) })
}
