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

/** `setup` = the check's `elapsedMs` not spent in plan, the overlapped checks, or the suites (never negative). */
export function withSetupMs(phases: PreEnqueuePhaseMs, elapsedMs: number): PreEnqueuePhaseMs {
  const measured = phases.plan + Math.max(phases.tsc, phases.static) + phases.tests
  return { ...phases, setup: Math.max(0, Math.round(elapsedMs - measured)) }
}

/** ` plan_ms=<n> setup_ms=<n> tsc_ms=<n> static_ms=<n> tests_ms=<n>`, or '' with no recorded phases. */
export function formatPhaseFields(phases: PreEnqueuePhaseMs | undefined): string {
  return phases ? PHASES.map(p => ` ${p}_ms=${phases[p]}`).join('') : ''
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
