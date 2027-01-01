/**
 * The merge gate's static ratchets on the pre-enqueue merged tree, in parallel with its typecheck. The check list is
 * worker-gate.sh's own registry (`--print-static-checks --with-unwired`, the same specs the gate launches), so the
 * two cannot drift. The gate's strict-scope phase runs beside the lanes (pre-enqueue-strict-scope.mts). Like the gate (`scripts/lib/gate-static.sh`), STATIC_LANE_CONCURRENCY parallel
 * `scripts/run-static-checks.ts --shard k/n` lanes run them, each on its own shared per-tree program cache, split by the
 * runner's one longest-first partitioner (`static-check-lanes.mts`), beside one parse of the branch's changed scripts
 * through the node-local gate daemon (`gate-daemon-client.mts`: warm blob ASTs, its own cold fallback on liveness
 * timeout / checker skew). A parse diagnostic is a static failure. `settle` blocks on a FIFO every launch signals on
 * exit (no polling), bounded by a deadline derived from the per-check `--check-timeout-ms` (the longest lane's checks,
 * plus one unit for runner boot and the daemon parse). The bound is required: an in-process check cannot be
 * pre-empted, the daemon client's cold fallback has no timer, and a SIGKILLed launch never signals
 * (`launch-signal-wait.mts`); past it the run is `inconclusive('timeout')`, never a hang.
 *
 * A failing check is a verdict on the branch, carrying the check's own output. A crash, a timeout, a group that
 * names no per-check result, or an unreadable registry is `inconclusive` (merge-infra-verdict.mts): the merge gate
 * decides, the branch is never blamed.
 */
import {
  spawnSync,
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
} from 'node:child_process'
import {
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { GateDaemonRun } from './gate-daemon-client.mts'
import { waitForLaunchSignals } from './launch-signal-wait.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  assertNever,
  conclusive,
  gateVerdict,
  inconclusive,
  INFRA_FAULT_EXIT,
  type InfraVerdict,
  STATIC_CHECK_EXITS,
  verdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { openGateMemo, staticMemoCheck } from './gate-memo.mts'
import { killGroup, launch, type TogetherEnd, togetherArgv } from './pre-enqueue-static-launch.mts'
import * as strictScope from './pre-enqueue-strict-scope.mts'
import {
  GATE_SPECS_TIMEOUT_MS,
  parseStaticCheckSpecs,
  specId,
  type StaticCheckSpec,
} from './static-check-specs.mts'
import {
  STATIC_LANE_CONCURRENCY,
  STATIC_LANE_HEAP_ARG,
  staticCheckLanes,
} from './static-check-lanes.mts'
import { hostParked } from './host-parked.mts'
import { KERNEL_GUARD_CHECK_IDS, KERNEL_GUARD_SUITES } from './pre-enqueue-guard-suites.mts'

type Env = NodeJS.ProcessEnv
type Run = (cmd: string, args: string[], env: Env, timeout?: number) => SpawnSyncReturns<string>

const GATE = join('scripts', 'worker-gate.sh')
const RUNNER = join('scripts', 'run-static-checks.ts')
/** The registry's check-unwired spec (its gate phase is `unwired-export ratchet`, not a `static:` phase). */
const UNWIRED_CHECK_ID = 'check-unwired'
/**
 * Registry checks pre-enqueue does not run here: provider secrets + the two commit-trailer guards already ran on the
 * coordinator before placement (in a worker session scripts/worker-self-check.sh runs check-contract-change itself,
 * unconditionally, via scripts/self-check-kernel-parity.sh: never skipped there).
 */
const PRE_ENQUEUE_STATIC_SKIP: ReadonlySet<string> = new Set([
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
])
/**
 * The runtime-image check reads sources, the lockfile and the Dockerfile here: a file the image lacks bounces before the
 * queue. The bundle's own imports stay with the gate, which builds; a pool slot's `build/` is another tree's.
 */
const withoutBuild = (s: StaticCheckSpec): StaticCheckSpec =>
  specId(s) === 'check-prod-deps' ? { ...s, args: [...s.args, '--no-build'] } : s
/** Per-check wall clock inside the runner (run-static-checks `--check-timeout-ms`). */
const CHECK_TIMEOUT_MS = 60_000
const TAIL_LINES = 40
/** Operator opt-out (`0`): fixture repos whose `scripts/` is a symlink to a real checkout. */
const OPT_OUT_ENV = 'KOVO_PRE_ENQUEUE_STATIC_CHECKS'
/** This host's gate-daemon client: a stable checker identity across scratch worktrees keeps the daemon warm. */
const DAEMON_CLIENT = resolve(dirname(fileURLToPath(import.meta.url)), 'gate-daemon-client.mts')
const DAEMON_LABEL = 'gate-daemon parse of the changed scripts'
const SCRIPT_PATH_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/

/** The static ratchets run unless the operator opted out (`KOVO_PRE_ENQUEUE_STATIC_CHECKS=0`). */
const preEnqueueStaticRatchetsEnabled = (env: Env): boolean => env[OPT_OUT_ENV] !== '0'

/** The forbid-local-heavy refusal token (scripts/lib/forbid-local-heavy.mts), here as a deferral, never an exit. */
const LOCAL_HEAVY_TAG = 'LOCAL_DISABLED_FORBID_HEAVY'

/**
 * Why `what` (a static-ratchet / fast-guard run) must not start on this host, or null when it may: the
 * compute-pool registry parks `local` and this process is no placed pool node (kovo-paths `remotePrelude` exports
 * `KOVO_POOL_REMOTE=1`). The registry is read with the pool-off override stripped (as dispatch-local-lock.mts):
 * `KOVO_POOL_OFF=1` never re-opens a parked `local` for heavy checks. `KOVO_ALLOW_LOCAL_HEAVY=1` is the
 * operator break-glass. An unreadable registry refuses too. Callers return their own inconclusive / fault verdict
 * (the merge gate decides), never a local run.
 */
export function localHeavyDeferral(what: string, env: Env): string | null {
  const host = hostParked(env)
  switch (host.kind) {
    case 'open':
      return null
    case 'unreadable':
      return `${LOCAL_HEAVY_TAG} ${what}: compute-pool registry unreadable (${host.why}); deferred, not run here`
    case 'parked':
      return (
        `${LOCAL_HEAVY_TAG} ${what}: the compute-pool registry parks \`local\` and this is no placed pool node; ` +
        'deferred, not run here'
      )
    default:
      return assertNever(host)
  }
}

type StaticRatchetFailure = PreEnqueueFailure & { reason: 'static' | 'unwired' }
type CheckFailure = { spec: StaticCheckSpec; output: string }

/** One background launch: `bash` records its command's status into `<dir>/rc` and signals the FIFO on exit. */
interface Launch {
  dir: string
  pid: number
}

interface StaticRatchetRun {
  /** Wait for every launch; failures in registry order. Always disposes the run. */
  settle: () => InfraVerdict<StaticRatchetFailure | null>
  /** Kill every launch and remove its scratch directory (the typecheck already failed). */
  cancel: () => void
  checks: number
}

const readText = (p: string) => (existsSync(p) ? readFileSync(p, 'utf8') : null)
/** A recorded shell status; null when the file is missing or torn (never read as exit 0). */
const readRc = (p: string): number | null => {
  const text = readText(p)?.trim() ?? ''
  return /^\d+$/.test(text) ? Number(text) : null
}
const tail = (text: string) =>
  text
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
    .slice(-TAIL_LINES)

/** The gate's registry for `main...HEAD` of `wt` (`worker-gate.sh --print-static-checks --with-unwired`). */
export function gateStaticSpecs(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<StaticCheckSpec[]> {
  const args = [GATE, '--print-static-checks', '--with-unwired']
  const r = run('bash', args, { KOVO_GATE_BASE_REF: main }, GATE_SPECS_TIMEOUT_MS)
  const label = 'worker-gate.sh --print-static-checks'
  const printed = syncGateVerdict(
    r,
    label,
    verdictExitsReading([0], () => String(r.stdout ?? '')),
  )
  if (printed.kind === 'inconclusive') return printed
  try {
    return conclusive(parseStaticCheckSpecs(printed.value))
  } catch (err) {
    return inconclusive('no_verdict', `${label}: ${(err as Error).message}`)
  }
}

/** The gate's registry for `main...HEAD` of `wt`, minus PRE_ENQUEUE_STATIC_SKIP, each spec as it runs here. */
export function preEnqueueStaticSpecs(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<StaticCheckSpec[]> {
  const specs = gateStaticSpecs(wt, main, run)
  if (specs.kind === 'inconclusive') return specs
  const kept = specs.value.filter(s => !PRE_ENQUEUE_STATIC_SKIP.has(specId(s)))
  return conclusive(kept.map(withoutBuild))
}

/** The merged tree's changed script blobs (no deletions, no symlinks) the gate daemon parses, with the tree oid. */
function daemonParseRequest(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<{ tree: string; paths: string[] }> {
  const diffArgs = ['diff', '--name-only', '-z', '--no-renames', '--diff-filter=d', main, 'HEAD']
  const diff = run('git', diffArgs, {})
  const changed = syncGateVerdict(
    diff,
    'git diff (changed scripts)',
    verdictExitsReading([0], () => String(diff.stdout ?? '')),
  )
  if (changed.kind === 'inconclusive') return changed
  const rev = run('git', ['rev-parse', 'HEAD^{tree}'], {})
  const tree = syncGateVerdict(
    rev,
    'git rev-parse HEAD^{tree}',
    verdictExitsReading([0], () => String(rev.stdout ?? '').trim()),
  )
  if (tree.kind === 'inconclusive') return tree
  const paths = changed.value
    .split('\0')
    .filter(
      p =>
        SCRIPT_PATH_RE.test(p) &&
        !lstatSync(join(wt, p), { throwIfNoEntry: false })?.isSymbolicLink(),
    )
  return conclusive({ tree: tree.value, paths })
}

/**
 * Launch the static ratchets of the checkout `wt`: the `--shard k/n` runner lanes, the gate's strict-scope phase when
 * `plan.strictScope()` (the gate plan's skip rule, read only when the phase is due; pre-enqueue-strict-scope.mts), plus the gate-daemon parse of the
 * changed scripts. Returns null when there is nothing to run: operator opt-out, a tree without worker-gate.sh
 * (test-only repos; the real gate cannot run there either), or every check empty / memoized on the tree.
 */
export function startPreEnqueueStaticRatchets(
  wt: string,
  main: string,
  env: Env,
  run: Run,
  plan: { strictScope: () => boolean },
): InfraVerdict<StaticRatchetRun | null> {
  if (!preEnqueueStaticRatchetsEnabled(env) || !existsSync(join(wt, GATE))) return conclusive(null)
  const registry = preEnqueueStaticSpecs(wt, main, run)
  if (registry.kind === 'inconclusive') return registry
  // Content-addressed memo: a check that already passed on this exact tree (and base, for a base reader) is not re-run.
  const memo = openGateMemo(wt, main, env)
  const memoKind = (s: StaticCheckSpec) => staticMemoCheck(wt, s)
  const specs = registry.value.filter(s => !memo?.hit(memoKind(s)))
  const strict =
    strictScope.strictScopeShipped(wt) &&
    !memo?.hit(strictScope.STRICT_SCOPE_MEMO) &&
    plan.strictScope()
  if (specs.length === 0 && !strict) return conclusive(null)
  const parse = existsSync(DAEMON_CLIENT) ? daemonParseRequest(wt, main, run) : null
  if (parse?.kind === 'inconclusive') return parse
  const request = parse?.value.paths.length ? parse.value : null
  const root = mkdtempSync(join(env.TMPDIR || tmpdir(), 'kovo-pre-enqueue-static-'))
  const launches: Launch[] = []
  let signal: number | null = null
  const cancel = () => {
    for (const l of launches) if (!existsSync(join(l.dir, 'rc'))) killGroup(l.pid)
    if (signal !== null) closeSync(signal)
    signal = null
    rmSync(root, { recursive: true, force: true })
  }
  const fifo = join(root, 'done')
  const made = spawnSync('mkfifo', ['-m', '600', fifo], { encoding: 'utf8' })
  if (made.status !== 0) {
    cancel()
    return inconclusive(
      'spawn',
      `static ratchets: mkfifo failed: ${made.error?.message ?? made.stderr}`,
    )
  }
  // Held read-write until settled: a launch's exit byte survives even when it lands before `settle` reads it.
  signal = openSync(fifo, 'r+')
  const tsv = specs.map(s => [s.label, 'node', s.script, ...s.args].join('\t')).join('\n')
  writeFileSync(join(root, 'specs.tsv'), `${tsv}\n`)
  // Sibling lanes share one log dir: each check's files carry its registry index (`static-<i>.rc`).
  const logs = join(root, 'logs')
  const n = Math.min(STATIC_LANE_CONCURRENCY, specs.length)
  const laneOf = n ? staticCheckLanes(specs, n) : []
  const laneLen = laneOf.map(k => laneOf.filter(l => l === k).length)
  // The strict-scope phase runs beside the lanes as one more sequence of its own checks.
  const longestLane = Math.max(0, ...laneLen, strict ? strictScope.STRICT_SCOPE_CHECK_UNITS : 0)
  // Derived, not invented: a lane runs its checks sequentially, each bounded by CHECK_TIMEOUT_MS; one more unit covers
  // runner boot and the daemon parse beside the lanes.
  const budgetMs = (longestLane + 1) * CHECK_TIMEOUT_MS
  const deadline = Date.now() + budgetMs
  const lanes = Array.from({ length: n }, (_, k) => ({
    k: k + 1,
    dir: join(root, `lane-${k + 1}`),
  }))
  const runnerArgs = ['--specs', join(root, 'specs.tsv'), '--log-dir', logs]
  const timeout = ['--check-timeout-ms', String(CHECK_TIMEOUT_MS)]
  const laneNode = [process.execPath, STATIC_LANE_HEAP_ARG]
  const steps: Array<{ dir: string; argv: string[] }> = lanes.map(({ k, dir }) => ({
    dir,
    argv: [...laneNode, RUNNER, ...runnerArgs, '--shard', `${k}/${n}`, ...timeout],
  }))
  if (request) {
    const paths = request.paths.flatMap(p => ['--path', p])
    const argv = [process.execPath, DAEMON_CLIENT, '--repo', wt, '--tree', request.tree, ...paths]
    steps.push({ dir: join(root, 'daemon'), argv })
  }
  const strictDir = join(root, 'strict-scope')
  if (strict) steps.push({ dir: strictDir, argv: strictScope.strictScopeArgv() })
  for (const step of steps) {
    mkdirSync(step.dir, { recursive: true })
    const pid = launch(wt, step.dir, step.argv, signal, { ...env, KOVO_GATE_BASE_REF: main })
    if (pid === undefined) {
      cancel()
      return inconclusive('spawn', `static ratchets: cannot spawn bash for ${step.argv[1]}`)
    }
    launches.push({ dir: step.dir, pid })
  }
  return conclusive({
    checks: specs.length + Number(strict),
    cancel,
    settle: () => {
      try {
        const settled = settleLaunches(signal!, launches.length, deadline, budgetMs, () => [
          settleLanes(lanes, logs, specs, laneOf),
          request ? settleDaemonParse(join(root, 'daemon'), request) : conclusive([]),
          strict ? strictScope.settleStrictScope(strictDir) : conclusive([]),
        ])
        // Only a clean PASS of the whole run is memoized (a failing or inconclusive run records nothing).
        if (settled.kind === 'conclusive' && settled.value === null) {
          for (const s of specs) memo?.pass(memoKind(s))
          if (strict) memo?.pass(strictScope.STRICT_SCOPE_MEMO)
        }
        return settled
      } finally {
        cancel()
      }
    },
  })
}

/** Block (until the derived `deadline`) for `count` launch signals on the FIFO, then fold per-launch verdicts. */
function settleLaunches(
  fifo: number,
  count: number,
  deadline: number,
  budgetMs: number,
  verdicts: () => Array<InfraVerdict<CheckFailure[]>>,
): InfraVerdict<StaticRatchetFailure | null> {
  const wait = waitForLaunchSignals(fifo, count, deadline)
  if (wait.kind === 'timeout')
    return inconclusive('timeout', `static ratchets: no result within ${budgetMs}ms`)
  if (wait.kind === 'failed')
    return inconclusive('spawn', `static ratchets: launch signal wait failed: ${wait.detail}`)
  const failed: CheckFailure[] = []
  for (const v of verdicts()) {
    if (v.kind === 'inconclusive') return v
    failed.push(...v.value)
  }
  return conclusive(failed.length ? staticFailure(failed) : null)
}

/** Every lane's failing checks, in registry order; the first inconclusive lane names the run's fault. */
function settleLanes(
  lanes: ReadonlyArray<{ k: number; dir: string }>,
  logDir: string,
  specs: readonly StaticCheckSpec[],
  laneOf: readonly number[],
): InfraVerdict<CheckFailure[]> {
  const failed: Array<CheckFailure & { index: number }> = []
  for (const { k, dir } of lanes) {
    const lane = settleRunner(dir, logDir, { k, n: lanes.length }, specs, laneOf)
    if (lane.kind === 'inconclusive') return lane
    failed.push(...lane.value)
  }
  return conclusive(
    failed.sort((a, b) => a.index - b.index).map(({ spec, output }) => ({ spec, output })),
  )
}

/**
 * Lane `k`'s failing checks (the registry indices `laneOf` gives it): its exit and its per-check rc files must agree,
 * or the lane named no verdict.
 */
function settleRunner(
  dir: string,
  logDir: string,
  { k, n }: { k: number; n: number },
  specs: readonly StaticCheckSpec[],
  laneOf: readonly number[],
): InfraVerdict<Array<CheckFailure & { index: number }>> {
  const output = ['out.log', 'err.log'].map(f => readText(join(dir, f)) ?? '').join('\n')
  const out = tail(output).slice(-3).join(' | ')
  const label = `static ratchets lane ${k}/${n} (${out || 'no output'})`
  const rc = readRc(join(dir, 'rc'))
  if (rc === null) return inconclusive('no_verdict', `${label}: unreadable exit status`)
  const status = gateVerdict(rc, label, STATIC_CHECK_EXITS)
  if (status.kind === 'inconclusive') return status
  const failed: Array<CheckFailure & { index: number }> = []
  for (const [i, spec] of specs.entries()) {
    if (laneOf[i] !== k) continue
    const checkRc = readRc(join(logDir, `static-${i}.rc`))
    if (checkRc === null) return inconclusive('no_verdict', `static check ${spec.label}: no result`)
    const verdict = gateVerdict(checkRc, `static check ${spec.label}`, STATIC_CHECK_EXITS)
    if (verdict.kind === 'inconclusive') return verdict
    if (verdict.value === 'fail')
      failed.push({ index: i, spec, output: readText(join(logDir, `static-${i}.log`)) ?? '' })
  }
  if (failed.length > 0 !== (status.value === 'fail'))
    return inconclusive('no_verdict', `${label}: exit ${rc} disagrees with its per-check results`)
  return conclusive(failed)
}

/**
 * The gate-daemon parse verdict: one failure listing every parse diagnostic, or none. A client fault, or a reply that
 * is not exactly the requested tree's paths, is inconclusive. Logs `PRE_ENQUEUE_GATE_DAEMON` telemetry.
 */
function settleDaemonParse(
  dir: string,
  request: { tree: string; paths: readonly string[] },
): InfraVerdict<CheckFailure[]> {
  const stderr = readText(join(dir, 'err.log')) ?? ''
  const label = `${DAEMON_LABEL} (${tail(stderr).slice(-1).join('') || 'no output'})`
  const rc = readRc(join(dir, 'rc'))
  if (rc === null) return inconclusive('no_verdict', `${label}: unreadable exit status`)
  const status = gateVerdict(rc, label, verdictExits({ 0: 'replied' }))
  if (status.kind === 'inconclusive') return status
  let res: GateDaemonRun
  try {
    res = JSON.parse(readText(join(dir, 'out.log')) ?? '') as GateDaemonRun
  } catch (err) {
    return inconclusive('no_verdict', `${label}: unreadable reply: ${(err as Error).message}`)
  }
  const files = res.output?.files ?? []
  const want = [...new Set(request.paths)].sort().join('\0')
  if (res.output?.treeSha !== request.tree || files.map(f => f.relPath).join('\0') !== want)
    return inconclusive('no_verdict', `${label}: reply does not cover tree ${request.tree}`)
  const counters = res.counters
  const cold = res.path === 'cold' ? ` reason=${res.reason}` : ''
  process.stderr.write(
    `PRE_ENQUEUE_GATE_DAEMON path=${res.path}${cold} files=${files.length} ` +
      `blob_ast_hits=${counters['gate_daemon.blob_ast_hits']} ` +
      `blob_ast_misses=${counters['gate_daemon.blob_ast_misses']}\n`,
  )
  const rows = files.flatMap(f =>
    f.diagnostics.map(d => `${f.relPath}:${d.line}:${d.column} TS${d.code} ${d.message}`),
  )
  if (rows.length === 0) return conclusive([])
  const spec = { label: DAEMON_LABEL, script: 'scripts/lib/gate-daemon-client.mts', args: [] }
  return conclusive([{ spec, output: `${rows.join('\n')}\n` }])
}

/** The failing checks' own output in registry order; unwired names the reason (its gate phase outranks `static:`). */
function staticFailure(failed: readonly CheckFailure[]) {
  const unwired = failed.some(f => specId(f.spec) === UNWIRED_CHECK_ID)
  const sections = failed.flatMap(f => [
    `== ${f.spec.label} (${f.spec.script.endsWith('.sh') ? 'bash' : 'node'} ${[f.spec.script, ...f.spec.args].join(' ')})`,
    ...tail(f.output),
  ])
  const first = failed.find(f => specId(f.spec) === UNWIRED_CHECK_ID) ?? failed[0]!
  // The check's own headline (its first output line); `detail` carries the rest.
  const message = first.output.split('\n').find(l => l.trim()) ?? 'failed with no output'
  return {
    reason: unwired ? 'unwired' : 'static',
    detail: sections.join('\n'),
    failedFiles: [],
    firstError: `${first.spec.label}: ${message.trim()}`,
  } satisfies StaticRatchetFailure
}

/** Wall clock of one guard suite process (`node --test <suite>`). */
const KERNEL_GUARD_SUITE_TIMEOUT_MS = 120_000
type SpawnText = (
  cmd: string,
  args: string[],
  opts: SpawnSyncOptionsWithStringEncoding,
) => SpawnSyncReturns<string>
/** The reasons of a red guard, the one that names the failure first. */
export const KERNEL_GUARD_REASONS = [
  'provider-secret',
  'contract-change',
  'verdict-flip',
  'static',
  'fast-test',
] as const
type KernelGuardReason = (typeof KERNEL_GUARD_REASONS)[number]
/** The checks whose failure has a reason of its own; every other one is `static`. */
const GUARD_CHECK_REASONS: ReadonlyMap<string, KernelGuardReason> = new Map([
  ['check-provider-secrets', 'provider-secret'],
  ['check-contract-change', 'contract-change'],
  ['check-verdict-flip', 'verdict-flip'],
])
export type KernelFastGuardVerdict =
  /** No gate registry, or neither a guard check nor a guard suite in the tree (fixture repos): nothing to run. */
  | { readonly kind: 'not-applicable' }
  | { readonly kind: 'pass'; readonly checks: number; readonly suites: number }
  | { readonly kind: 'fail'; readonly failure: PreEnqueueFailure & { reason: KernelGuardReason } }
  /** A crash / timeout / unreadable registry: no verdict on the branch (the merge gate stays the authority). */
  | { readonly kind: 'fault'; readonly detail: string }

/**
 * Top-level tests of a `--test-reporter=tap` run of `file`: a file that registers no test is reported as ONE test
 * named by its own path, which never counts.
 */
function guardSuiteTestCount(output: string, file: string): number {
  return [...output.matchAll(/^# Subtest: (.+)$/gm)].filter(m => !m[1]!.endsWith(file)).length
}

/** `steps` side by side through one `run` child, their ends in order (each as `spawnSync` would report it). */
function runTogether(
  steps: ReadonlyArray<{ readonly argv: string[]; readonly timeout: number }>,
  run: Run,
): InfraVerdict<Array<TogetherEnd & { error?: Error }>> {
  const label = 'kernel fast guard'
  const argv = togetherArgv(steps.map(s => ({ argv: s.argv, timeoutMs: s.timeout })))
  const r = run(process.execPath, argv, {}) // each step has its own wall clock
  const printed = syncGateVerdict(
    r,
    label,
    verdictExitsReading([0], () => String(r.stdout ?? '')),
  )
  if (printed.kind === 'inconclusive') return printed
  try {
    const ends = JSON.parse(printed.value) as TogetherEnd[]
    if (ends.length !== steps.length) throw new Error(`${ends.length} of ${steps.length} steps`)
    return conclusive(
      ends.map(e =>
        e.fault ? { ...e, error: Object.assign(new Error(e.fault), { code: e.fault }) } : e,
      ),
    )
  } catch (err) {
    return inconclusive('no_verdict', `${label}: ${(err as Error).message}`)
  }
}

/**
 * The kernel fast guard on the checkout `wt`: the KERNEL_GUARD_CHECK_IDS of the gate registry (args exactly as
 * the gate runs them, `base` = its `KOVO_GATE_BASE_REF`) + one `node --test` process per KERNEL_GUARD_SUITES file, all
 * side by side: it takes as long as its longest one (`kernel-parity-pin`, which grows with the corpus). A step without a
 * verdict makes the run a `fault`, unless another step failed: that failure is a verdict of its own.
 * Shared by the R3-05 pre-review guard (kovo-dispatch-kernel-overlap) and the post-review reviewer check.
 */
export function runKernelFastGuard(
  wt: string,
  base: string,
  env: Env,
  spawn: SpawnText,
): KernelFastGuardVerdict {
  if (!existsSync(join(wt, GATE))) return { kind: 'not-applicable' }
  const parked = localHeavyDeferral('kernel fast guard', env)
  if (parked) return { kind: 'fault', detail: parked }
  // A parent `node --test` context would make the suites report into it (exit 0) instead of failing.
  const { NODE_TEST_CONTEXT: _parent, ...childEnv } = env
  const run: Run = (cmd, args, extra, timeout) =>
    spawn(cmd, args, {
      cwd: wt,
      env: { ...childEnv, ...extra, KOVO_GATE_BASE_REF: base },
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
      maxBuffer: 64 << 20,
    })
  const registry = gateStaticSpecs(wt, base, run)
  if (registry.kind === 'inconclusive') return { kind: 'fault', detail: registry.detail }
  const specs = registry.value.filter(s => KERNEL_GUARD_CHECK_IDS.has(specId(s)))
  const suites = KERNEL_GUARD_SUITES.filter(t => existsSync(join(wt, t)))
  if (specs.length === 0 && suites.length === 0) return { kind: 'not-applicable' }
  const failed: Array<{ label: string; reason: KernelGuardReason; file?: string; output: string }> =
    []
  let fault: string | null = null
  const steps = [
    ...specs.map(s => ({
      label: s.label,
      reason: GUARD_CHECK_REASONS.get(specId(s)) ?? ('static' as const),
      argv: [s.script, ...s.args],
      timeout: CHECK_TIMEOUT_MS,
    })),
    ...suites.map(t => ({
      label: t,
      reason: 'fast-test' as const,
      argv: ['--test', '--test-reporter=tap', t],
      timeout: KERNEL_GUARD_SUITE_TIMEOUT_MS,
    })),
  ]
  const ends = runTogether(steps, run)
  if (ends.kind === 'inconclusive') return { kind: 'fault', detail: ends.detail }
  for (const [i, step] of steps.entries()) {
    const r = ends.value[i]!
    const label = `kernel fast guard: ${step.label}`
    // Static checks and `node --test` suites alike: 0 pass, 1 fail; any other exit names no verdict.
    const verdict = syncGateVerdict(r, label, STATIC_CHECK_EXITS)
    const output = `${r.stdout}\n${r.stderr}`
    if (verdict.kind === 'inconclusive') {
      const last = tail(output).pop()?.trim()
      fault ??= last ? `${verdict.detail}: ${last}` : verdict.detail
      continue
    }
    const suite = step.reason === 'fast-test' ? step.label : undefined
    // A suite exiting 0 after running no test is no evidence (e.g. an inherited test-runner context).
    if (verdict.value === 'pass' && suite && guardSuiteTestCount(output, suite) === 0)
      fault ??= `${label}: exit 0 with no test run`
    if (verdict.value === 'pass') continue
    failed.push({ label: step.label, reason: step.reason, file: suite, output })
  }
  if (failed.length === 0 && fault !== null) return { kind: 'fault', detail: fault }
  if (failed.length === 0) return { kind: 'pass', checks: specs.length, suites: suites.length }
  const first = KERNEL_GUARD_REASONS.flatMap(r => failed.filter(f => f.reason === r))[0]!
  const headline = (f: (typeof failed)[number]) =>
    tail(f.output).find(l => /\bfail|✖|not ok|error/i.test(l)) ?? tail(f.output).pop() ?? 'failed'
  return {
    kind: 'fail',
    failure: {
      reason: first.reason,
      detail: failed.flatMap(f => [`== ${f.label}`, ...tail(f.output)]).join('\n'),
      failedFiles: failed.flatMap(f => (f.file ? [f.file] : [])),
      firstError: `${first.label}: ${headline(first).trim()}`,
    },
  }
}

/**
 * Worker self-check CLI (`scripts/worker-self-check.sh`): the pre-enqueue static ratchets of the checkout `--root`
 * against `--base`, through the same `startPreEnqueueStaticRatchets` registry + runner, so a coding worker sees a
 * ratchet failure in-session instead of after a remote pre-enqueue bounce. Exit 0 = pass (or nothing to run), 1 = a
 * ratchet failed (its own output is printed), INFRA_FAULT_EXIT = inconclusive (fail closed). The tree memo is keyed on
 * HEAD's tree, so untracked files (not in that tree) disable it for this run.
 */
function selfCheckMain(argv: readonly string[], env: Env): number {
  const arg = (flag: string) => {
    const at = argv.indexOf(flag)
    return at >= 0 ? argv[at + 1] : undefined
  }
  const root = arg('--root')
  const base = arg('--base')
  if (!root || !base) {
    process.stderr.write('usage: pre-enqueue-static-ratchets.mts --root <checkout> --base <ref>\n')
    return 2
  }
  const parked = localHeavyDeferral('static ratchets', env)
  if (parked) {
    process.stdout.write(`static ratchets: INCONCLUSIVE (setup): ${parked}\n`)
    return INFRA_FAULT_EXIT
  }
  const { NODE_TEST_CONTEXT: _parent, ...childEnv } = env
  const run: Run = (cmd, args, extra, timeout) =>
    spawnSync(cmd, args, {
      cwd: root,
      env: { ...childEnv, ...extra },
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
      maxBuffer: 64 << 20,
    })
  const untracked = run('git', ['ls-files', '--others', '--exclude-standard'], {})
  if (untracked.status !== 0) {
    process.stdout.write(
      `static ratchets: INCONCLUSIVE: git ls-files failed: ${untracked.stderr}\n`,
    )
    return INFRA_FAULT_EXIT
  }
  const runEnv = untracked.stdout.trim() ? { ...childEnv, KOVO_GATE_NO_MEMO: '1' } : childEnv
  // The worker's checkout always runs the strict-scope phase: the gate plan only ever skips it, never adds it.
  const started = startPreEnqueueStaticRatchets(root, base, runEnv, run, {
    strictScope: () => true,
  })
  const settled =
    started.kind === 'inconclusive' ? started : (started.value?.settle() ?? conclusive(null))
  const checks = started.kind === 'conclusive' ? (started.value?.checks ?? 0) : 0
  if (settled.kind === 'inconclusive') {
    process.stdout.write(`static ratchets: INCONCLUSIVE (${settled.fault}): ${settled.detail}\n`)
    return INFRA_FAULT_EXIT
  }
  if (settled.value === null) {
    process.stdout.write(
      `static ratchets: PASS (${checks} run; memoized / opted-out checks skipped)\n`,
    )
    return 0
  }
  process.stdout.write(
    `static ratchets: FAILED: ${settled.value.firstError}\n${settled.value.detail}\n`,
  )
  return 1
}

const argv1 = process.argv[1]
if (argv1 && existsSync(argv1) && realpathSync(argv1) === fileURLToPath(import.meta.url))
  process.exitCode = selfCheckMain(process.argv.slice(2), process.env)
