/**
 * Pre-enqueue plan overlap: the fanout's test-impact plan runs on the primary node in the SAME remote checkout as
 * shard 1's checks (tsc + static ratchets), concurrently, instead of a separate remote round trip before the fanout.
 *
 * Node side (`runPlanOverlap`, the `pre-enqueue-remote-plan.mts --checks` CLI): spawns the `tree --checks-only` child
 * first, then the plan child (`pre-enqueue-remote-plan.mts` without `--checks`, with the coordinator's
 * `--gate-failures`: only the plan selects tests). Both children's stdout is relayed line by line (whole lines only, so the plan line and the checks receipt never interleave). The plan line is relayed
 * as soon as the plan child prints it; the checks keep running. A `null` plan (do not shard) or a plan child without a
 * plan line kills the checks (the coordinator then runs the ordinary single-node check). Otherwise the exit is the
 * checks child's: the log carries one plan line and the checks' `PRE_ENQUEUE_RESULT` receipt.
 *
 * Coordinator side (`awaitPlanLine`): tails the remote-gate log until the plan line arrives or the run exits.
 */
import { spawn as nodeSpawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { pipedChildExit } from './exit-settled-spawn.mts'
import { parseShardTestList } from './gate-batch-dispatch.mts'
import type { SentGateFailures } from './gate-failure-history.mts'
import { assertNever, type ChildExit, exitStatus } from './merge-infra-verdict.mts'
import {
  gateFailureArgs,
  gateFailureShellArgs,
  type GateFailureSource,
} from './pre-enqueue-gate-failures.mts'
import type { PreEnqueuePhaseMs } from './pre-enqueue-phase-ms.mts'

export const PLAN_MARKER = 'PRE_ENQUEUE_PLAN '
export const PLAN_SCRIPT = 'scripts/lib/pre-enqueue-remote-plan.mts'
const TREE_SCRIPT = 'scripts/lib/pre-enqueue-check.mts'
/** The plan child ended without a plan line: no verdict on this node (pre-enqueue `INFRA_FAULT_EXIT`). */
const PLAN_FAULT_EXIT = 75

export interface ShardPlan {
  readonly tests: string[]
  readonly selection: string
  /** Affected tests over the budget, for tests-only machines alone (pre-enqueue-extra-tests.mts); absent: none. */
  readonly extra?: readonly string[]
}
/** The `PRE_ENQUEUE_PLAN` body: the selection (null = do not shard) and the plan's own wall on the node. */
export interface PlanLine {
  readonly plan: ShardPlan | null
  readonly planMs: number
}

/** What one remote run of the fanout does: shard 1's plan + checks overlap, one half of it, or a test-only shard. */
export type TreeRole =
  | { readonly kind: 'plan' | 'plan-checks' | 'checks' }
  | { readonly kind: 'tests'; readonly files: readonly string[]; readonly stream: string | null }

/** The node command of `role`; a test shard's is `treeTestsCmd` (tests-only-gate.mts). */
export function treeCommand(
  req: { readonly main: string; readonly tip: string; readonly gateFailures: SentGateFailures },
  role: Exclude<TreeRole, { readonly kind: 'tests' }>,
): string {
  const range = `--main ${req.main} --tip ${req.tip}`
  switch (role.kind) {
    case 'plan':
      return `node ${PLAN_SCRIPT} ${range}${gateFailureShellArgs(req.gateFailures)}`
    case 'plan-checks':
      return `node ${PLAN_SCRIPT} ${range} --checks${gateFailureShellArgs(req.gateFailures)}`
    case 'checks':
      return `node ${TREE_SCRIPT} tree ${range} --checks-only`
    default:
      return assertNever(role.kind)
  }
}

export const formatPlanLine = (line: PlanLine): string => `${PLAN_MARKER}${JSON.stringify(line)}`

/** A plan line's body back into a PlanLine; a reason string when off-contract. */
export function parsePlanLine(text: string): PlanLine | string {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    return `plan line is not JSON (${String(err)})`
  }
  if (!v || typeof v !== 'object') return 'plan line is not an object'
  const o = v as Record<string, unknown>
  const planMs = o.planMs
  if (typeof planMs !== 'number' || !Number.isFinite(planMs) || planMs < 0)
    return 'plan line has no planMs'
  if (o.plan === null) return { plan: null, planMs }
  const p = o.plan as Record<string, unknown> | undefined
  const tests = p && typeof p === 'object' ? parseShardTestList(JSON.stringify(p.tests)) : null
  if (!tests || typeof p?.selection !== 'string') return 'plan line is off-contract'
  if (p.extra === undefined) return { plan: { tests, selection: p.selection }, planMs }
  const extra = parseShardTestList(JSON.stringify(p.extra))
  if (!extra) return 'plan line names unsafe extra files'
  return { plan: { tests, selection: p.selection, extra }, planMs }
}

/** One node-side child: its relayed stdout lines go to `onLine`; `done` is its end. */
export interface OverlapChild {
  readonly done: Promise<ChildExit>
  kill(): void
}
export type OverlapSpawn = (argv: readonly string[], onLine: (line: string) => void) => OverlapChild

/** The production child spawner: `node <argv>` in `cwd`, stdout relayed line by line, stderr inherited. */
export const overlapSpawn =
  (cwd: string, env: NodeJS.ProcessEnv): OverlapSpawn =>
  (argv, onLine) => {
    const child = nodeSpawn(process.execPath, [...argv], {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    let partial = ''
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => {
      const parts = (partial + chunk).split('\n')
      partial = parts.pop() ?? ''
      parts.forEach(onLine)
    })
    const done = pipedChildExit(child).then(exit => {
      if (partial) onLine(partial)
      return exit
    })
    const kill = () =>
      void (child.exitCode === null && child.signalCode === null && child.kill('SIGTERM'))
    return { done, kill }
  }

/** The node-side overlap (module doc): resolves to the process exit code. */
export async function runPlanOverlap(o: {
  readonly main: string
  readonly tip: string
  readonly gateFailures: GateFailureSource
  readonly out: (line: string) => void
  readonly spawn: OverlapSpawn
}): Promise<number> {
  const spawn = o.spawn
  const range = ['--main', o.main, '--tip', o.tip]
  // The checks start first: tsc + static never wait for the plan.
  const checks = spawn([TREE_SCRIPT, 'tree', ...range, '--checks-only'], o.out)
  let planned: PlanLine | string | null = null
  const plan = spawn([PLAN_SCRIPT, ...range, ...gateFailureArgs(o.gateFailures)], line => {
    if (!line.startsWith(PLAN_MARKER)) return o.out(line)
    planned = parsePlanLine(line.slice(PLAN_MARKER.length))
    o.out(line)
  })
  const stop = () => {
    checks.kill()
    plan.kill()
  }
  process.once('SIGTERM', stop)
  try {
    const planExit = await plan.done
    // A closure write (the line callback): TS narrows the `let` to its initializer here.
    const got = planned as PlanLine | string | null
    if (got === null || typeof got === 'string' || exitStatus(planExit) !== 0 || !got.plan) {
      checks.kill()
      await checks.done
      if (got !== null && typeof got !== 'string' && !got.plan) return 0
      o.out(
        `PRE_ENQUEUE_PLAN_FAULT exit=${exitStatus(planExit)} ${typeof got === 'string' ? got : ''}`,
      )
      return PLAN_FAULT_EXIT
    }
    return exitStatus(await checks.done)
  } finally {
    process.removeListener('SIGTERM', stop)
  }
}

export type PlanArrival =
  | { readonly kind: 'planned'; readonly plan: ShardPlan; readonly planMs: number }
  | { readonly kind: 'no-fanout'; readonly detail: string }

/** Tail `logPath` for the plan line until it arrives, the run exits (`exited`), or `signal` aborts. */
export async function awaitPlanLine(o: {
  readonly logPath: string
  readonly exited: () => boolean
  readonly signal: AbortSignal
  readonly pollMs: number
}): Promise<PlanArrival> {
  const read = (p: string) => readFileSync(p, 'utf8')
  for (;;) {
    // Exit observed before the read: a final read sees every line the run wrote.
    const ended = o.exited()
    const lines = read(o.logPath).split('\n')
    if (!ended) lines.pop() // a long plan line may still be written
    const line = lines.find(l => l.startsWith(PLAN_MARKER))
    if (line) {
      const parsed = parsePlanLine(line.slice(PLAN_MARKER.length))
      if (typeof parsed === 'string') return { kind: 'no-fanout', detail: parsed }
      if (!parsed.plan) return { kind: 'no-fanout', detail: 'the plan selected no fanout' }
      return { kind: 'planned', plan: parsed.plan, planMs: parsed.planMs }
    }
    if (ended) return { kind: 'no-fanout', detail: 'the plan run exited without a plan line' }
    if (o.signal.aborted) return { kind: 'no-fanout', detail: 'cancelled' }
    await delay(o.pollMs)
  }
}

/**
 * The fanout's critical-path phases: the plan overlaps shard 1's checks, so only its wall beyond
 * `max(tsc, static)` is charged to `plan`, and `tests` is the fanout wall beyond both (`plan + max(tsc, static) +
 * tests` = the fanout wall, the pre-enqueue-phase-ms.mts sum).
 */
export function overlapPhases(
  checks: { readonly tsc: number; readonly static: number },
  planMs: number,
  fanMs: number,
): { readonly plan: number; readonly tests: number } {
  const checked = Math.max(checks.tsc, checks.static)
  const plan = Math.max(0, Math.round(planMs - checked))
  return { plan, tests: Math.max(0, Math.round(fanMs - checked - plan)) }
}

/**
 * A started fanout's phase receipt at `fanMs`, the same for its pass and fail verdicts: shard 1's measured
 * `tsc` / `static` (its checks receipt, passing or failing) with {@link overlapPhases}' `plan` / `tests`. While
 * shard 1's checks have not settled (a test shard failed first) no tsc / static wall was measured: the plan's wall is
 * charged whole and `tests` is the rest of the fanout wall. A failing test-only shard's own receipt (plan = tsc =
 * static = 0) never stands in for it: that dumped the plan, the checks and the fanout wall into `setup_other`.
 */
export function fanoutPhases(
  checks: PreEnqueuePhaseMs | null,
  planMs: number,
  fanMs: number,
): PreEnqueuePhaseMs {
  if (checks) return { ...checks, ...overlapPhases(checks, planMs, fanMs) }
  const plan = Math.max(0, Math.round(planMs))
  return { plan, setup: 0, tsc: 0, static: 0, tests: Math.max(0, Math.round(fanMs - plan)) }
}

/** The fanout's `PRE_ENQUEUE_PLAN_OVERLAP` line (`outcome`: the verdict it settled with). */
export const formatPlanOverlapLine = (
  outcome: 'pass' | 'fail',
  planMs: number,
  fanMs: number,
  phases: PreEnqueuePhaseMs,
): string =>
  `PRE_ENQUEUE_PLAN_OVERLAP outcome=${outcome} plan_ms=${planMs} tsc_ms=${phases.tsc} ` +
  `static_ms=${phases.static} plan_exposed_ms=${phases.plan} fanout_ms=${fanMs}`
