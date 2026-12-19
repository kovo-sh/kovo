/**
 * The merge gate's static ratchets on the pre-enqueue merged tree, in parallel with its typecheck. The check list is
 * worker-gate.sh's own registry (`--print-static-checks --with-unwired`, the same specs the gate launches), so the
 * two cannot drift. One background `scripts/run-static-checks.ts` process runs them all on one shared per-tree
 * program cache, beside one parse of the branch's changed scripts through the node-local gate daemon
 * (`gate-daemon-client.mts`: warm blob ASTs, its own cold fallback on liveness timeout / checker skew). A parse
 * diagnostic is a static failure. `settle` blocks on a FIFO the two launches signal on exit (bounded, no polling).
 *
 * A failing check is a verdict on the branch, carrying the check's own output. A crash, a timeout, a group that
 * names no per-check result, or an unreadable registry is `inconclusive` (merge-infra-verdict.mts): the merge gate
 * decides, the branch is never blamed.
 */
import {
  spawn,
  spawnSync,
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
} from 'node:child_process'
import { createHash } from 'node:crypto'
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
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  gateVerdict,
  inconclusive,
  INFRA_FAULT_EXIT,
  type InfraVerdict,
} from './merge-infra-verdict.mts'
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { openGateMemo } from './pre-enqueue-tree-attestation.mts'
import { selectPreEnqueueTests } from './preflight-test-select.ts'
import { SCRIPTS_JSON_TEST_ROUTING } from './test-impact.ts'
import {
  GATE_SPECS_TIMEOUT_MS,
  parseStaticCheckSpecs,
  specId,
  type StaticCheckSpec,
} from './static-check-specs.mts'

type Env = NodeJS.ProcessEnv
type Run = (cmd: string, args: string[], env: Env, timeout?: number) => SpawnSyncReturns<string>

const GATE = join('scripts', 'worker-gate.sh')
const RUNNER = join('scripts', 'run-static-checks.ts')
/** The registry's check-unwired spec (its gate phase is `unwired-export ratchet`, not a `static:` phase). */
const UNWIRED_CHECK_ID = 'check-unwired'
/**
 * Registry checks pre-enqueue does not run here: `check-prod-deps` installs `npm ci --omit=dev` (minutes), and
 * provider secrets + the three commit-trailer guards already ran on the coordinator before placement.
 */
const PRE_ENQUEUE_STATIC_SKIP: ReadonlySet<string> = new Set([
  'check-prod-deps',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
  'check-fix-provenance',
])
/**
 * Ratchets appended only when the tree's `worker-gate.sh` registry lacks their spec id (a registry before the Tenet #2
 * registration, or a stand-in gate) and the tree carries the script and its inputs. The live gate registers the
 * bl-heuristic ratchet itself, so on current trees this dedups to nothing (KERNEL-REFACTOR-SPEED-AB).
 */
const PRE_ENQUEUE_EXTRA_SPECS: ReadonlyArray<StaticCheckSpec & { inputs: readonly string[] }> = [
  {
    label: 'bl-heuristic regex/wordlist ratchet (pre-enqueue)',
    script: 'scripts/check-bl-heuristic-ratchet.mts',
    args: [],
    inputs: ['scripts/bl-heuristic-baseline.json', 'src/server'],
  },
]
/** Wall clock of the whole static phase (one shared-program runner beside the gate-daemon parse). */
const PRE_ENQUEUE_STATIC_TIMEOUT_MS = 180_000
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
export const preEnqueueStaticRatchetsEnabled = (env: Env): boolean => env[OPT_OUT_ENV] !== '0'

type StaticRatchetFailure = PreEnqueueFailure & { reason: 'static' | 'unwired' }
type CheckFailure = { spec: StaticCheckSpec; output: string }

/** One background launch: `bash` records its command's status into `<dir>/rc` and signals the FIFO on exit. */
interface Launch {
  dir: string
  pid: number
}

interface StaticRatchetRun {
  /** Wait for both launches; failures in registry order. Always disposes the run. */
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

/** The gate's registry for `main...HEAD` of `wt` plus the PRE_ENQUEUE_EXTRA_SPECS the tree can run. */
export function gateStaticSpecs(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<StaticCheckSpec[]> {
  const args = [GATE, '--print-static-checks', '--with-unwired']
  const r = run('bash', args, { KOVO_GATE_BASE_REF: main }, GATE_SPECS_TIMEOUT_MS)
  const label = 'worker-gate.sh --print-static-checks'
  const printed = syncGateVerdict(r, label, code => (code === 0 ? String(r.stdout ?? '') : null))
  if (printed.kind === 'inconclusive') return printed
  try {
    const specs = parseStaticCheckSpecs(printed.value)
    const ids = new Set(specs.map(specId))
    const extra = PRE_ENQUEUE_EXTRA_SPECS.filter(
      e => !ids.has(specId(e)) && [e.script, ...e.inputs].every(p => existsSync(join(wt, p))),
    ).map(({ label, script, args }) => ({ label, script, args: [...args] }))
    return conclusive([...specs, ...extra])
  } catch (err) {
    return inconclusive('no_verdict', `${label}: ${(err as Error).message}`)
  }
}

/** The gate's registry for `main...HEAD` of `wt`, minus PRE_ENQUEUE_STATIC_SKIP. */
function preEnqueueStaticSpecs(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<StaticCheckSpec[]> {
  const specs = gateStaticSpecs(wt, main, run)
  if (specs.kind === 'inconclusive') return specs
  return conclusive(specs.value.filter(s => !PRE_ENQUEUE_STATIC_SKIP.has(specId(s))))
}

// --- Confirmation-kernel lane + its fast guard (KERNEL-REFACTOR-SPEED-AB) ---------------------------------------
export const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const KERNEL_DIR_PREFIX = 'src/server/kernel/'
/** The merge train's `special` predicate (merge-train-queue.mjs `isKernelPath`): must stay identical to it. */
export const isTrainSpecialPath = (p: string): boolean =>
  p === KERNEL_MANIFEST_REL || p.startsWith(KERNEL_DIR_PREFIX)
/** Sorted kernel-lane paths: manifest-listed files ∪ `src/server/kernel/**` ∪ the manifest itself. */
export function kernelLaneFilesTouched(
  changed: readonly string[],
  kernel: ReadonlySet<string>,
): string[] {
  const lane = (p: string) => kernel.has(p) || isTrainSpecialPath(p)
  return [...new Set(changed.map(p => p.trim()).filter(p => p && lane(p)))].sort()
}
/**
 * The fast kernel guard suites (~3s together): the frequent one-case breaks of kernel branches. A kernel-lane
 * branch runs them before enqueue, the R3-05 reviewer before it exits, and the host before and after the review.
 */
/**
 * The TP scenario parity suite (`tests/parity/tp-scenarios/*.json`, both twins through the real seam + untouched
 * kernel): the recall twin of the FP pins.
 */
export const TP_SCENARIOS_PARITY_SUITE = 'tests/tp-scenarios-parity.test.ts'
export const KERNEL_GUARD_SUITES: readonly string[] = [
  'tests/bl-factory-ranker-and-ratchet.test.ts',
  'tests/kernel-evidence-binding-coverage.test.ts',
  'tests/kernel-parity-pin.test.ts',
  TP_SCENARIOS_PARITY_SUITE,
]
/** R3-05 reviewer lines for the TP scenario recall floor (C103): FP tightening must keep every `active` TP. */
export function tpScenariosReviewLines(): string[] {
  return [
    `   \`${TP_SCENARIOS_PARITY_SUITE}\` must pass beside \`tests/kernel-parity-pin.test.ts\` (0 active TP regressions,`,
    '   0 clean-twin FPs); state in your verdict summary whether the diff promotes any non-`active` case to `active`.',
  ]
}
/** Registry checks of the kernel fast guard (spec ids): the static hits R3-05 reviewer edits have introduced. */
export const KERNEL_GUARD_CHECK_IDS: ReadonlySet<string> = new Set([
  'check-bl-heuristic-ratchet',
  'check-layer-boundaries',
  'check-status-literals',
  'check-provider-secrets',
])
/** Impacted suites a kernel-lane branch runs pre-enqueue: the kernel suites + the path-parity corpus. */
const KERNEL_IMPACTED_SUITE_RE = /^tests\/(?:kernel-[^/]+|path-parity)\.test\.ts$/

/** The manifest members of `root` (empty without a manifest: the path rule alone); a corrupt manifest throws. */
function kernelManifestFiles(root: string): Set<string> {
  const text = readText(join(root, KERNEL_MANIFEST_REL))
  if (text === null) return new Set()
  const files = (JSON.parse(text) as { files?: unknown }).files
  if (!Array.isArray(files) || files.some(f => typeof f !== 'string'))
    throw new Error(`${KERNEL_MANIFEST_REL}: "files" must be a string array`)
  return new Set(files as string[])
}

/** The kernel-lane paths of `changed` under `root`'s manifest (`kernelLaneFilesTouched`). */
export function kernelLaneOf(root: string, changed: readonly string[]): string[] {
  return kernelLaneFilesTouched(changed, kernelManifestFiles(root))
}

/**
 * Pre-enqueue suites of a kernel-lane branch (null when `changed` touches no kernel-lane path of `root`'s
 * manifest): the impacted kernel / path-parity suites of the graph selection ∪ the KERNEL_GUARD_SUITES in `root`.
 */
export function kernelGuardTests(
  root: string,
  changed: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): { tests: string[]; lane: string[] } | null {
  const lane = kernelLaneOf(root, changed)
  if (lane.length === 0) return null
  const impacted = selectPreEnqueueTests(root, changed, env).tests
  const guards = KERNEL_GUARD_SUITES.filter(t => existsSync(join(root, t)))
  const kernel = impacted.filter(t => KERNEL_IMPACTED_SUITE_RE.test(t))
  return { tests: [...new Set([...kernel, ...guards])].sort(), lane }
}

// --- Script contract suites (THROUGHPUT-5X-B-PRE-ENQUEUE-CONTRACT-AUTOFIX) ---------------------------------------
const isDirectScriptsChild = (p: string, prefix: string) =>
  p.startsWith(prefix) && !p.slice('scripts/'.length).includes('/')
const CHECK_SCRIPT_EXTS: readonly string[] = ['.ts', '.mts', '.mjs']
interface ScriptContractRule {
  readonly why: string
  readonly trigger: (path: string) => boolean
  readonly suites: readonly string[]
}

/** Fixed script contract rules. Data-backed checker rules come from the JSON routing table. */
export const SCRIPT_CONTRACT_SUITES: readonly ScriptContractRule[] = [
  {
    why: 'worker-gate.sh / scripts/check-*',
    trigger: p =>
      p === 'scripts/worker-gate.sh' ||
      (isDirectScriptsChild(p, 'scripts/check-') && CHECK_SCRIPT_EXTS.some(e => p.endsWith(e))),
    suites: ['tests/cluster-static-runner-and-signal-ledger.test.ts'],
  },
  {
    why: 'Flash orchestration model ban',
    trigger: p =>
      p === 'scripts/check-no-flash-orchestrator.mts' ||
      p === 'tests/check-no-flash-orchestrator.test.ts',
    suites: ['tests/check-no-flash-orchestrator.test.ts'],
  },
  {
    why: 'kernel manifest generator / file SCC / layer map',
    trigger: p =>
      p === 'scripts/gen-kernel-manifest.ts' ||
      p === 'scripts/lib/file-scc.ts' ||
      p === 'scripts/layer-map.json',
    suites: ['tests/layering-and-static-analysis-architecture.test.ts'],
  },
  {
    why: 'path-move ledger / path aliases',
    trigger: p =>
      p === 'scripts/path-moves.json' ||
      p.startsWith('scripts/path-moves.d/') ||
      p === 'scripts/lib/path-aliases.ts',
    suites: ['tests/arch-w4d-closeout.test.ts', 'tests/conserved-mass-live-shim-split.test.ts'],
  },
  {
    why: 'new / removed scripts/*.json (selector routing must classify it)',
    trigger: p => isDirectScriptsChild(p, 'scripts/') && p.endsWith('.json'),
    suites: ['tests/scripts-json-selector-coverage.test.ts'],
  },
]
const SCRIPT_CONTRACT_RULES: readonly ScriptContractRule[] = [
  ...SCRIPT_CONTRACT_SUITES,
  ...Object.entries(SCRIPTS_JSON_TEST_ROUTING).flatMap(([baseline, route]) => {
    if (route.mode !== 'scoped' || route.preEnqueueChecker === null) return []
    const checker = route.preEnqueueChecker
    return [
      {
        why: `${checker} / ${baseline}`,
        trigger: (path: string) => path === checker || path === baseline,
        suites: route.tests,
      },
    ]
  }),
]
const ALL_CONTRACT_SUITES: ReadonlySet<string> = new Set(
  SCRIPT_CONTRACT_RULES.flatMap(r => r.suites),
)

/**
 * The contract suites `changed` triggers that exist under `root` (sorted), plus the changed paths that triggered
 * them (`triggers`, sorted). Empty `tests` when the branch touches no mapped script.
 */
export function scriptContractSuites(
  root: string,
  changed: readonly string[],
): { tests: string[]; triggers: string[] } {
  const paths = changed.map(p => p.trim()).filter(Boolean)
  const hits = SCRIPT_CONTRACT_RULES.map(r => ({ r, by: paths.filter(r.trigger) })).filter(
    h => h.by.length,
  )
  const tests = hits.flatMap(h => h.r.suites).filter(t => existsSync(join(root, t)))
  return {
    tests: [...new Set(tests)].sort(),
    triggers: [...new Set(hits.flatMap(h => h.by))].sort(),
  }
}

/** Structured contract-suite failure of a pre-enqueue verdict: what a bounded fix-up pass is handed. */
export interface PreEnqueueContractFailure {
  /** Failing script contract suites, sorted. */
  failedContractSuites: string[]
  /** Compact fix-up diagnostics: one header line per failing suite + the runner's first failing case. */
  diagnostics: string[]
}

/**
 * The script contract suites a failed pre-enqueue verdict names (null when it is not a fast-test failure of one).
 * Derived from `failedFiles` alone, so a remote `tree` verdict line needs no new wire field.
 */
export function preEnqueueContractFailure(
  r: Pick<PreEnqueueFailure, 'reason' | 'failedFiles' | 'firstError'>,
): PreEnqueueContractFailure | null {
  if (r.reason !== 'fast-test') return null
  const failedContractSuites = [...new Set(r.failedFiles.filter(f => ALL_CONTRACT_SUITES.has(f)))]
  if (failedContractSuites.length === 0) return null
  failedContractSuites.sort()
  const why = (suite: string) =>
    SCRIPT_CONTRACT_RULES.filter(x => x.suites.includes(suite))
      .map(x => x.why)
      .join('; ')
  const first = r.firstError.replace(/\s+/g, ' ').trim()
  return {
    failedContractSuites,
    diagnostics: [
      ...failedContractSuites.map(s => `contract suite ${s} (script contract: ${why(s)})`),
      ...(first ? [`first failing case: ${first}`] : []),
      `fix-up: run \`node --test ${failedContractSuites.join(' ')}\` and fix the branch (edit a pin only for an intended contract change)`,
    ],
  }
}

/** The merged tree's changed script blobs (no deletions, no symlinks) the gate daemon parses, with the tree oid. */
function daemonParseRequest(
  wt: string,
  main: string,
  run: Run,
): InfraVerdict<{ tree: string; paths: string[] }> {
  const diffArgs = ['diff', '--name-only', '-z', '--no-renames', '--diff-filter=d', main, 'HEAD']
  const diff = run('git', diffArgs, {})
  const changed = syncGateVerdict(diff, 'git diff (changed scripts)', c =>
    c === 0 ? String(diff.stdout ?? '') : null,
  )
  if (changed.kind === 'inconclusive') return changed
  const rev = run('git', ['rev-parse', 'HEAD^{tree}'], {})
  const tree = syncGateVerdict(rev, 'git rev-parse HEAD^{tree}', c =>
    c === 0 ? String(rev.stdout ?? '').trim() : null,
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
 * Launch the static ratchets of the checkout `wt`: one shared-program runner, plus the gate-daemon parse of the
 * changed scripts. Returns null when there is nothing to run: operator opt-out, a tree without worker-gate.sh
 * (test-only repos; the real gate cannot run there either), an empty registry, or every check memoized on the tree.
 */
export function startPreEnqueueStaticRatchets(
  wt: string,
  main: string,
  env: Env,
  run: Run,
): InfraVerdict<StaticRatchetRun | null> {
  if (!preEnqueueStaticRatchetsEnabled(env) || !existsSync(join(wt, GATE))) return conclusive(null)
  const registry = preEnqueueStaticSpecs(wt, main, run)
  if (registry.kind === 'inconclusive' || registry.value.length === 0)
    return registry.kind === 'inconclusive' ? registry : conclusive(null)
  // Content-addressed memo: a check that already passed on this exact (tree, base) is not re-run.
  const memo = openGateMemo(wt, main, env)
  const memoKind = (s: StaticCheckSpec) =>
    `static:${specId(s)}:${createHash('sha256')
      .update(JSON.stringify([s.script, ...s.args]))
      .digest('hex')
      .slice(0, 12)}`
  const specs = registry.value.filter(s => !memo?.hit(memoKind(s)))
  if (specs.length === 0) return conclusive(null)
  const parse = existsSync(DAEMON_CLIENT) ? daemonParseRequest(wt, main, run) : null
  if (parse?.kind === 'inconclusive') return parse
  const request = parse?.value.paths.length ? parse.value : null
  const deadline = Date.now() + PRE_ENQUEUE_STATIC_TIMEOUT_MS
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
  const runnerDir = join(root, 'g0')
  mkdirSync(runnerDir)
  const tsv = specs.map(s => [s.label, 'node', s.script, ...s.args].join('\t')).join('\n')
  writeFileSync(join(runnerDir, 'specs.tsv'), `${tsv}\n`)
  const runnerArgs = ['--specs', join(runnerDir, 'specs.tsv'), '--log-dir', join(runnerDir, 'logs')]
  const timeout = ['--check-timeout-ms', String(CHECK_TIMEOUT_MS)]
  const steps: Array<{ dir: string; argv: string[] }> = [
    { dir: runnerDir, argv: [process.execPath, RUNNER, ...runnerArgs, ...timeout] },
  ]
  if (request) {
    const paths = request.paths.flatMap(p => ['--path', p])
    const argv = [process.execPath, DAEMON_CLIENT, '--repo', wt, '--tree', request.tree, ...paths]
    steps.push({ dir: join(root, 'daemon'), argv })
  }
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
    checks: specs.length,
    cancel,
    settle: () => {
      try {
        const settled = settleLaunches(signal!, launches.length, deadline, () => [
          settleRunner(runnerDir, specs),
          request ? settleDaemonParse(join(root, 'daemon'), request) : conclusive([]),
        ])
        // Only a clean PASS of the whole run is memoized (a failing or inconclusive run records nothing).
        if (settled.kind === 'conclusive' && settled.value === null)
          for (const s of specs) memo?.pass(memoKind(s))
        return settled
      } finally {
        cancel()
      }
    },
  })
}

/**
 * `bash` runs `argv` (stdout `out.log`, stderr `err.log`), records its status into `rc` (written last, atomically),
 * then writes one byte to the inherited FIFO fd 3 on exit. `argv` never inherits fd 3: a daemon it spawns must not
 * hold the signal open.
 */
function launch(
  wt: string,
  dir: string,
  argv: string[],
  fifo: number,
  env: Env,
): number | undefined {
  const script =
    "trap 'printf x >&3' EXIT\n" +
    '"$@" >"$D/out.log" 2>"$D/err.log" 3>&-; echo "$?" >"$D/rc.tmp" && mv "$D/rc.tmp" "$D/rc"'
  const child = spawn('bash', ['-c', script, 'pre-enqueue-static', ...argv], {
    cwd: wt,
    env: { ...env, D: dir },
    detached: true,
    stdio: ['ignore', 'ignore', 'ignore', fifo],
  })
  // A spawn failure leaves `pid` undefined (the caller's inconclusive 'spawn'); its later async 'error' event
  // carries nothing new and must not crash the host process as an unhandled event.
  child.once('error', () => undefined)
  child.unref()
  return child.pid
}

function killGroup(pid: number): void {
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (err) {
    // ESRCH: the group already exited. Anything else (EPERM) is a real fault.
    if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
  }
}

/** Block (bounded by `deadline`) until `count` launches signalled the FIFO, then fold their per-launch verdicts. */
function settleLaunches(
  fifo: number,
  count: number,
  deadline: number,
  verdicts: () => Array<InfraVerdict<CheckFailure[]>>,
): InfraVerdict<StaticRatchetFailure | null> {
  const wait = spawnSync('head', ['-c', String(count)], {
    stdio: [fifo, 'pipe', 'ignore'],
    encoding: 'utf8',
    timeout: Math.max(1, deadline - Date.now()),
    killSignal: 'SIGKILL',
  })
  if (wait.error || wait.status !== 0 || wait.stdout.length !== count) {
    const ms = PRE_ENQUEUE_STATIC_TIMEOUT_MS
    return inconclusive('timeout', `static ratchets: no result within ${ms}ms`)
  }
  const failed: CheckFailure[] = []
  for (const v of verdicts()) {
    if (v.kind === 'inconclusive') return v
    failed.push(...v.value)
  }
  return conclusive(failed.length ? staticFailure(failed) : null)
}

/** The runner's failing checks; its exit and per-check rc files must agree, or the run named no verdict. */
function settleRunner(
  dir: string,
  specs: readonly StaticCheckSpec[],
): InfraVerdict<CheckFailure[]> {
  const logs = ['out.log', 'err.log'].map(f => readText(join(dir, f)) ?? '').join('\n')
  const out = tail(logs).slice(-3).join(' | ')
  const label = `static ratchets group 0 (${out || 'no output'})`
  const rc = readRc(join(dir, 'rc'))
  if (rc === null) return inconclusive('no_verdict', `${label}: unreadable exit status`)
  const status = gateVerdict(rc, label, code => (code === 0 || code === 1 ? code : null))
  if (status.kind === 'inconclusive') return status
  const failed: CheckFailure[] = []
  for (const [i, spec] of specs.entries()) {
    const checkRc = readRc(join(dir, 'logs', `static-${i}.rc`))
    if (checkRc === null) return inconclusive('no_verdict', `static check ${spec.label}: no result`)
    const verdict = gateVerdict(checkRc, `static check ${spec.label}`, code => code)
    if (verdict.kind === 'inconclusive') return verdict
    if (verdict.value !== 0)
      failed.push({ spec, output: readText(join(dir, 'logs', `static-${i}.log`)) ?? '' })
  }
  if (failed.length > 0 !== (status.value === 1))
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
  const status = gateVerdict(rc, label, code => (code === 0 ? code : null))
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
    `== ${f.spec.label} (node ${[f.spec.script, ...f.spec.args].join(' ')})`,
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

/** Wall clock of one guard suite process (`node --test <suite>`; each measured < 3s alone). */
const KERNEL_GUARD_SUITE_TIMEOUT_MS = 120_000
type SpawnText = (
  cmd: string,
  args: string[],
  opts: SpawnSyncOptionsWithStringEncoding,
) => SpawnSyncReturns<string>
type KernelGuardReason = 'static' | 'provider-secret' | 'fast-test'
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

/**
 * The kernel fast guard on the checkout `wt` (~6s): the KERNEL_GUARD_CHECK_IDS of the gate registry (args exactly as
 * the gate runs them, `base` = its `KOVO_GATE_BASE_REF`) + one `node --test` process per KERNEL_GUARD_SUITES file.
 * Shared by the R3-05 pre-review guard (kovo-dispatch-kernel-overlap) and the post-review reviewer check.
 */
export function runKernelFastGuard(
  wt: string,
  base: string,
  env: Env,
  spawn: SpawnText,
): KernelFastGuardVerdict {
  if (!existsSync(join(wt, GATE))) return { kind: 'not-applicable' }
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
  const steps = [
    ...specs.map(s => ({ label: s.label, argv: [s.script, ...s.args], timeout: CHECK_TIMEOUT_MS })),
    ...suites.map(t => ({
      label: t,
      argv: ['--test', '--test-reporter=tap', t],
      timeout: KERNEL_GUARD_SUITE_TIMEOUT_MS,
    })),
  ]
  for (const step of steps) {
    const r = run(process.execPath, step.argv, {}, step.timeout)
    const label = `kernel fast guard: ${step.label}`
    const verdict = syncGateVerdict(r, label, code => code)
    if (verdict.kind === 'inconclusive') return { kind: 'fault', detail: verdict.detail }
    const output = `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    const suite = step.argv[0] === '--test' ? step.label : undefined
    // A suite exiting 0 after running no test is no evidence (e.g. an inherited test-runner context).
    if (verdict.value === 0 && suite && guardSuiteTestCount(output, suite) === 0)
      return { kind: 'fault', detail: `${label}: exit 0 with no test run` }
    if (verdict.value === 0) continue
    const secret = step.argv[0]?.endsWith('check-provider-secrets.mts')
    const reason = suite ? 'fast-test' : secret ? 'provider-secret' : 'static'
    failed.push({ label: step.label, reason, file: suite, output })
  }
  if (failed.length === 0) return { kind: 'pass', checks: specs.length, suites: suites.length }
  const reasons: readonly KernelGuardReason[] = ['provider-secret', 'static', 'fast-test']
  const first = reasons.flatMap(r => failed.filter(f => f.reason === r))[0]!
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
  const started = startPreEnqueueStaticRatchets(root, base, runEnv, run)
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
