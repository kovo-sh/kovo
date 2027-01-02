import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { preEnqueueCommand, runPreEnqueueSuites } from './gate-batch-dispatch.mts'
import {
  gateTscBudgetVerdict,
  preEnqueueTscSkip,
  runIncrementalTsc,
  TSC_BIN,
} from './incremental-tsc.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { cleanTwinFuzzFailure } from './pre-enqueue-clean-twin-fuzz.mts'
import { hostDepsFailure } from './pre-enqueue-host-deps.mts'
import { phaseClock } from './pre-enqueue-phase-ms.mts'
import { pinSignatureFailure } from './pre-enqueue-pin-signature-guard.mts'
import { proofGtReplayFailure } from './pre-enqueue-proof-gt-replay.mts'
import { recallRatchetFailure } from './pre-enqueue-recall-ratchet.mts'
import {
  assertNever,
  conclusive,
  inconclusive,
  type InfraVerdict,
  verdictExits,
} from './merge-infra-verdict.mts'
import { NODE_RUNTIME_MISMATCH, NODE_RUNTIME_MISMATCH_EXIT } from './node-runtime-pin.mts'
import type {
  PreEnqueueDeps,
  PreEnqueueFailure,
  PreEnqueueResult,
  PreEnqueueStats,
} from './pre-enqueue-check.mts'
import { startPreEnqueueStaticRatchets } from './pre-enqueue-static-ratchets.mts'
import { type CpuLimitOf, judgeTestCpu, withCpuVerdict } from './pre-enqueue-test-cpu.mts'
import type { CheckedTsc } from './pre-enqueue-tree-result.mts'
import {
  bundleMissingFor,
  dropForeignBundle,
  PRODUCTION_BUNDLE,
  stampBundle,
} from './production-bundle.mts'

type Env = NodeJS.ProcessEnv
export const PRE_ENQUEUE_TSC_TIMEOUT_MS = 120_000
const TSC_HEAP_MB = 8192
/** TypeScript's ExitStatus: 0 clean, 1 / 2 diagnostics (outputs skipped / generated), 3 invalid project, 4 ref cycle. */
const TSC_EXITS = verdictExits({
  0: 'clean',
  1: 'diagnostics',
  2: 'diagnostics',
  3: 'invalid-project',
  4: 'invalid-project',
})
/** `npm run build` (vite): 0 built, 1 build error; any other exit names no verdict. */
const BUILD_EXITS = verdictExits({ 0: 'built', 1: 'failed' })
/** run-fast-tests.sh: 0 pass, 1 FAIL, NODE_RUNTIME_MISMATCH_EXIT (78) off-pin node; 2 (usage) names no verdict. */
export const FAST_TEST_EXITS = verdictExits({
  0: 'pass',
  1: 'fail',
  [NODE_RUNTIME_MISMATCH_EXIT]: 'node-runtime',
})
const TAIL_LINES = 40
const TSC_ERROR_RE = /error TS\d+:/
/** `<file>(<line>,<col>): error TS…` (tsc `--pretty false`). */
const TSC_FILE_RE = /^(.+?)\(\d+,\d+\): error TS\d+:/
/** run-fast-tests.sh per-file FAIL rows: `  FAIL <file> (`, `  FAIL [<node>] <file> (`, `[affected-first] FAIL <file> at`. */
const RUNNER_FAIL_RE =
  /^\s*(?:\[affected-first\] )?FAIL (?:\[[^\]]+\] )?(\S.*?\.test\.[cm]?[jt]s) (?:\(|at \+)/
/** run-fast-tests.sh failing-case row under a FAIL file row. */
const RUNNER_CASE_RE = /^\s*- \[unlisted\] /
/** worker-gate.sh: its `--print-plan` lane classifier is the ONE docs-only decision (FAST_LANE=docs-only). */
const GATE = join('scripts', 'worker-gate.sh')
const DOCS_LANE = 'docs-only'

export const preEnqueueOutputTail = (text: string, n = TAIL_LINES): string =>
  String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
    .slice(-n)
    .join('\n')

const uniq = (xs: ReadonlyArray<string | undefined>): string[] => [
  ...new Set(xs.filter((x): x is string => Boolean(x))),
]

/** Failing files + the first failing case (else the first FAIL row / the last output line) of a runner run. */
function fastTestFailure(output: string): Pick<PreEnqueueFailure, 'failedFiles' | 'firstError'> {
  const lines = String(output ?? '').split('\n')
  const failedFiles = uniq(lines.map(l => RUNNER_FAIL_RE.exec(l)?.[1]))
  const first =
    lines.find(l => RUNNER_CASE_RE.test(l)) ??
    lines.find(l => RUNNER_FAIL_RE.test(l)) ??
    preEnqueueOutputTail(output, 1)
  return { failedFiles, firstError: first.trim() }
}

type TreeCheckDeps = PreEnqueueDeps & {
  git: NonNullable<PreEnqueueDeps['git']>
  warmBuildInfo?: string
  /** The suites to run, selected by the caller (pre-enqueue-test-scope.mts): this check never selects any. */
  tests: readonly string[]
  /** How much processor time a changed test file may use (pre-enqueue-test-cpu.mts). */
  cpuLimitOf: CpuLimitOf
  /**
   * `tests`: a test-only shard. `tsc-and-tests`: shard 1's checks; its suites run in a sibling `--test-only` process
   * (pre-enqueue-shard-cli.mts overlap), so this half gets an empty list and reports CHECKS_PASSED once green.
   */
  shard?: 'tests' | { kind: 'tsc-and-tests'; checksPassed: (tsc: CheckedTsc) => void }
}
type TreeStats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats

/** The merged tree's check; every verdict carries its node-side `phasesMs` (pre-enqueue-phase-ms.mts). */
export function checkMergedTree(
  wt: string,
  prep: { main: string; changedFiles: readonly string[] },
  stats: TreeStats,
  deps: TreeCheckDeps,
): InfraVerdict<PreEnqueueResult> {
  const clock = phaseClock()
  const r = checkMergedTreeTimed(wt, prep, stats, deps, clock)
  return r.kind === 'conclusive' ? conclusive({ ...r.value, phasesMs: clock.snapshot() }) : r
}

function checkMergedTreeTimed(
  wt: string,
  prep: { main: string; changedFiles: readonly string[] },
  stats: TreeStats,
  deps: TreeCheckDeps,
  clock: ReturnType<typeof phaseClock>,
): InfraVerdict<PreEnqueueResult> {
  // A parent `node --test` context would make children report into it (exit 0) instead of failing.
  // The gate runner selects the pinned node itself (scripts/lib/prefer-mise-node.sh), whatever node runs this check.
  // KOVO_MERGE_GATE: no child of this gate may open a live model provider (open-live-eval-provider.mts refuses).
  const { NODE_TEST_CONTEXT: _ctx, ...env } = ensureKovoTmpEnv(deps.env ?? process.env)
  const childEnv = { ...env, KOVO_MERGE_GATE: '1' }
  // An FP parity corpus case without its pin signature fails the pin suites in every train batch: refuse it here.
  const unpinned = pinSignatureFailure(wt, prep.changedFiles)
  if (unpinned) return conclusive({ ok: false, ...unpinned, ...stats(0, 0, 'parity-pin') })
  const spawn = deps.spawnSync ?? (spawnSync as NonNullable<PreEnqueueDeps['spawnSync']>)
  const run = preEnqueueCommand(wt, childEnv, spawn)
  const lane = deps.shard ? null : gateLane(prep.main, run)
  if (lane?.mode === DOCS_LANE)
    return conclusive({
      ok: true,
      tsc: `skipped:${DOCS_LANE}`,
      ...stats(0, 0, `${DOCS_LANE}: ${lane.reason}`),
    })
  // A host without the installed dependencies fails typed here, before tsc can misreport it as a tree error.
  const hostDeps = hostDepsFailure(wt)
  if (hostDeps) return conclusive({ ok: false, ...hostDeps, ...stats(0, 0, 'host-deps') })
  const tscSkip =
    deps.shard === 'tests'
      ? 'skipped:shard'
      : preEnqueueTscSkip(wt, files =>
          deps.git(wt, ['ls-tree', '--name-only', prep.main, '--', ...files]),
        )
  // The gate's static ratchets run beside the typecheck (the test-only shard leaves them to the tsc shard).
  const staticDone = clock.start('static')
  const statics =
    deps.shard === 'tests'
      ? conclusive(null)
      : startPreEnqueueStaticRatchets(wt, prep.main, childEnv, run, {
          // The gate's strict-scope skip rule (docs lanes returned above); no plan runs it (fail closed).
          strictScope: () => lane?.runStrictScope ?? true,
        })
  if (statics.kind === 'inconclusive') return statics
  let typecheckFailed: InfraVerdict<PreEnqueueResult> | null
  try {
    typecheckFailed = tscSkip
      ? null
      : clock.time('tsc', () => typecheck(wt, prep.main, childEnv, run, deps, stats))
  } catch (err) {
    statics.value?.cancel()
    throw err
  }
  if (typecheckFailed) {
    statics.value?.cancel()
    return typecheckFailed
  }
  const staticResult = statics.value?.settle() ?? conclusive(null)
  staticDone()
  if (staticResult.kind === 'inconclusive') return staticResult
  if (staticResult.value)
    return conclusive({ ok: false, ...staticResult.value, ...stats(0, 0, 'static') })
  // A kernel-lane branch replays the local Proof-GT cassettes --fail-on-fp (the test-only shard leaves it to shard 1).
  const replay = deps.shard === 'tests' ? null : proofGtReplay(wt, prep, childEnv, spawn, stats)
  if (replay) return replay
  // ...and runs the base's clean-twin fuzzer (+ the R3-05 mutator-link loop) over the merged tree's kernel.
  const fuzz =
    deps.shard === 'tests' ? null : cleanTwinFuzz(wt, prep, childEnv, spawn, deps.git, stats)
  if (fuzz) return fuzz
  // A `src` change is graded by the base's $0 recall graders (pre-enqueue-recall-ratchet.mts; not on the test shard).
  const recall =
    deps.shard === 'tests'
      ? conclusive(null)
      : recallRatchetFailure(wt, prep, { env: childEnv, spawn })
  if (recall.kind === 'inconclusive') return recall
  if (recall.value)
    return conclusive({ ok: false, ...recall.value, ...stats(0, 0, 'recall-ratchet') })
  if (typeof deps.shard === 'object' && tscSkip !== 'skipped:shard')
    deps.shard.checksPassed(tscSkip ?? 'ok')
  const tests = [...deps.tests]
  const selection = `pin-only: ${tests.length} file(s)`
  const tscState = tscSkip ?? 'ok'
  // An empty pass still attests its suite list: `ran: []` is shard 1's checks-only receipt (its handed files are none).
  if (tests.length === 0)
    return conclusive({ ok: true, tsc: tscState, ran: [], ...stats(0, 0, selection) })
  const done = { ...stats(tests.length, 0, selection), sharded: 0 }
  const testsDone = clock.start('tests')
  // A selected build-artifact consumer runs, never defers: build the bundle once first (a consumer such as the bundle
  // hash contract skips when it is missing, so it could not be attested otherwise). `bundleMissingFor` decides only this.
  dropForeignBundle(wt)
  if (bundleMissingFor(wt, tests)) {
    const build = run('npm', ['run', 'build'], {})
    const verdict = syncGateVerdict(build, 'production bundle build', BUILD_EXITS)
    if (verdict.kind === 'inconclusive') return verdict
    if (verdict.value !== 'built' || !existsSync(join(wt, PRODUCTION_BUNDLE))) {
      const output = [build.stderr, build.stdout].filter(Boolean).join('\n')
      const firstError = 'npm run build did not produce the production server bundle'
      return conclusive({
        ok: false,
        reason: 'fast-test',
        detail: preEnqueueOutputTail(output) || firstError,
        failedFiles: [],
        firstError,
        ...done,
      })
    }
    stampBundle(wt)
  }
  // The receipt parser normalizes status and may read partial output. Capture the original exit first.
  let runnerFault: Extract<InfraVerdict<never>, { kind: 'inconclusive' }> | undefined
  const t = runPreEnqueueSuites(
    wt,
    tests,
    prep.main,
    (...args) => {
      const child = run(...args)
      const verdict = syncGateVerdict(child, 'fast-test runner', FAST_TEST_EXITS)
      if (verdict.kind === 'conclusive') return child
      runnerFault = verdict
      return { ...child, stdout: '' }
    },
    !deps.spawnSync,
  )
  const { git, cpuLimitOf: limitOf } = deps
  const rows = (!runnerFault && t.rows) || []
  const cpu = judgeTestCpu({ wt, main: prep.main, rows, limitOf, git, env: childEnv, spawn })
  testsDone()
  if (runnerFault) return runnerFault
  const ended = {
    ...done,
    ...(t.slowTests ? { slowTests: t.slowTests } : {}),
    ...(t.suites ? { suites: t.suites } : {}),
  }
  const result: PreEnqueueResult =
    t.status === 0 ? { ok: true, tsc: tscState, ran: tests, ...ended } : suitesFailure(t, ended)
  return conclusive(withCpuVerdict(result, rows, cpu))
}

/** A red suite run's branch failure: an off-pin node is `node-runtime`, anything else the failing suites. */
export function suitesFailure(
  { status, output }: { readonly status: number | null; readonly output: string },
  stats: PreEnqueueStats,
): Extract<PreEnqueueResult, { ok: false }> {
  const offPin = output.split('\n').find(l => l.startsWith(NODE_RUNTIME_MISMATCH))
  if (status === NODE_RUNTIME_MISMATCH_EXIT && offPin) {
    return {
      ok: false,
      reason: 'node-runtime',
      detail: offPin,
      failedFiles: [],
      firstError: offPin,
      ...stats,
    }
  }
  return {
    ok: false,
    reason: 'fast-test',
    detail: preEnqueueOutputTail(output),
    ...fastTestFailure(output),
    ...stats,
  }
}

/**
 * The merged tree's gate typecheck (the merge gate's exact check: `--diagnostics` run + check-tsc-budget ceilings, so a
 * PASS here is the gate's memoized PASS): null when it passed, else its failure or fault.
 */
function typecheck(
  wt: string,
  main: string,
  childEnv: Env,
  run: ReturnType<typeof preEnqueueCommand>,
  deps: { warmBuildInfo?: string },
  stats: (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats,
): InfraVerdict<PreEnqueueResult> | null {
  const tsc = runIncrementalTsc({
    root: wt,
    env: childEnv,
    base: main,
    warmBuildInfo: deps.warmBuildInfo,
    gate: true,
    run: args =>
      run(
        process.execPath,
        [`--max-old-space-size=${TSC_HEAP_MB}`, TSC_BIN, ...args],
        {},
        PRE_ENQUEUE_TSC_TIMEOUT_MS,
      ),
  })
  const verdict = syncGateVerdict(tsc, 'typecheck', TSC_EXITS)
  if (verdict.kind === 'inconclusive') return verdict
  if (verdict.value === 'clean') {
    const budget = gateTscBudgetVerdict(tsc)
    switch (budget.kind) {
      case 'pass':
        return null
      case 'unjudged': // an unreadable compiler identity or a host-load wall-time overrun: no verdict on the tree
        return inconclusive('no_verdict', `typecheck: ${budget.line}`)
      case 'over-budget':
        return conclusive({
          ok: false,
          reason: 'tsc',
          detail: budget.line,
          failedFiles: [],
          firstError: budget.line,
          ...stats(0, 0, 'typecheck'),
        })
      default:
        return assertNever(budget)
    }
  }
  const output = [tsc.stdout, tsc.stderr].filter(Boolean).join('\n')
  const lines = output.split('\n').filter(line => TSC_ERROR_RE.test(line))
  const detail =
    preEnqueueOutputTail(lines.length ? lines.join('\n') : output) || `tsc exited ${tsc.status}`
  return conclusive({
    ok: false,
    reason: 'tsc',
    detail,
    failedFiles: uniq(lines.map(l => TSC_FILE_RE.exec(l)?.[1])),
    firstError: lines[0] ?? detail.split('\n')[0] ?? '',
    ...stats(0, 0, 'typecheck'),
  })
}

/**
 * worker-gate.sh's lane for `main...HEAD` of the merged tree (`--print-plan` JSON), so a docs-only diff takes
 * the gate's docs lane here too. Null when the plan is unavailable: the check then runs the full tsc + graph
 * selection (fail closed to the heavier lane). `fastTestMode` feeds the enqueue's gate-lane hint
 * (merge-train-lane-hint.mts `gateLaneHintOfPlan`).
 */
export function gateLane(
  main: string,
  run: (cmd: string, args: string[], env: Env) => SpawnSyncReturns<string>,
): { mode: string; reason: string; fastTestMode: unknown; runStrictScope: boolean } | null {
  const r = run('bash', [GATE, '--print-plan'], { KOVO_GATE_BASE_REF: main })
  if (r.status !== 0) return null
  let plan: unknown
  try {
    plan = JSON.parse(String(r.stdout ?? '').trim())
  } catch {
    return null // off-contract plan output: no lane, the full check runs
  }
  if (!plan || typeof plan !== 'object') return null
  const { mode, reason, fastTestMode, runStrictScope } = plan as Record<string, unknown>
  // Only the plan's explicit `false` skips the strict-scope phase (worker-gate.sh RUN_STRICT_SCOPE=0).
  return typeof mode === 'string' && typeof reason === 'string'
    ? { mode, reason, fastTestMode, runStrictScope: runStrictScope !== false }
    : null
}

/** Is `plan` (gateLane) the gate's docs-only lane? */
export const isDocsPlan = (plan: { readonly mode: string } | null): boolean =>
  plan?.mode === DOCS_LANE

export function isDocsLane(main: string, run: Parameters<typeof gateLane>[1]): boolean {
  return isDocsPlan(gateLane(main, run))
}

/**
 * The merged tree's Proof-GT replay verdict (pre-enqueue-proof-gt-replay.mts): null = passed / not applicable; an
 * inconclusive replay (spawn fault, kill, timeout, infra exit) stays inconclusive, never a blame.
 */
export function proofGtReplay(
  wt: string,
  prep: { main: string; changedFiles: readonly string[] },
  env: Env,
  spawn: NonNullable<PreEnqueueDeps['spawnSync']>,
  stats: TreeStats,
): InfraVerdict<PreEnqueueResult> | null {
  const verdict = proofGtReplayFailure(wt, prep, { env, spawn })
  if (verdict.kind === 'inconclusive') return verdict
  const fail = verdict.value
  return fail && conclusive({ ok: false, ...fail, ...stats(0, 0, 'proof-gt-replay') })
}

/**
 * The merged tree's base-pinned clean-twin fuzz verdict (pre-enqueue-clean-twin-fuzz.mts): null = passed / not
 * applicable; an inconclusive run stays inconclusive, never a blame.
 */
export function cleanTwinFuzz(
  wt: string,
  prep: { main: string; changedFiles: readonly string[] },
  env: Env,
  spawn: NonNullable<PreEnqueueDeps['spawnSync']>,
  git: NonNullable<PreEnqueueDeps['git']>,
  stats: TreeStats,
): InfraVerdict<PreEnqueueResult> | null {
  const verdict = cleanTwinFuzzFailure(wt, prep, { env, spawn, git })
  if (verdict.kind === 'inconclusive') return verdict
  const fail = verdict.value
  return fail && conclusive({ ok: false, ...fail, ...stats(0, 0, 'clean-twin-fuzz') })
}
