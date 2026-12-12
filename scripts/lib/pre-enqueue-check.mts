/**
 * Pre-enqueue check (zero LLM), the ONE check every enqueue path runs before a branch enters the shared merge
 * train: kovo-dispatch job-done (`preEnqueueCheckJob`) and `merge-train-queue.mjs enqueue` (`preEnqueueCheckCli`).
 *
 *   1. changed = files of `merge-base(main, tip)..tip` (renames split into delete + add);
 *   2. merged  = `git merge-tree --write-tree main tip` committed as a detached merge (a conflict fails here),
 *      then the gate's commit-message guards (contract-change, verdict-flip, fix provenance) over the branch's own commits in a
 *      scratch worktree of `merged` (`pre-enqueue-trailer-guards.mts`, gate labels; a missing trailer fails here);
 *   3. in a scratch worktree of `merged` (borrowed node_modules + a COPY of the warm tsc buildinfo):
 *      incremental `tsc --noEmit`, then the fail-closed reverse-import-graph selector (`test-impact.ts`, the
 *      selector behind `worker-gate.sh --scope=graph`) over `changed` picks every fast test that can observe
 *      the change, including untouched tests that import changed modules and tests main added since the fork;
 *   4. the selection runs through the gate's runner (`scripts/run-fast-tests.sh`: affected-first ordering,
 *      isolated contention-flake retry). FULL selector mode runs the whole fast inventory; nothing is sampled.
 *      Build-artifact consumers are deferred to the merge gate (no vite prebuild here), as in gate preflight.
 *
 * Placement (`runPlacedPreEnqueueCheck`): steps 1-2 run on the calling host (cheap git); steps 3-4 run on a
 * load-aware pool node (post-job-placement.mts, kind `pre-enqueue-check`) via `pool-scheduler.mjs remote-gate`,
 * which runs this module's `tree` mode in the node's worktree of the merged commit; locally only when no remote
 * is eligible (`POST_JOB_PLACEMENT ... reason=no_remote_eligible`). `runPreEnqueueCheck` is the host-local run.
 *
 * Every result reports `selected=<n> elapsed_ms=<ms>` so the per-branch cost stays visible. A failure is
 * rendered in worker-gate FAILED_PHASES format (`formatPreEnqueueFailure`) so `--auto-repair` resumes the
 * stream with the exact tail; a merge conflict is rendered as a conflict bounce (rebase repair).
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  NODE_RUNTIME_MISMATCH,
  NODE_RUNTIME_MISMATCH_EXIT,
  nodeRuntimeMismatch,
} from './node-runtime-pin.mts'
import {
  logPostJobFallback,
  POST_JOB_KIND,
  postJobGateSpec,
  remoteFallbackReason,
  withPostJobPlacement,
  type PostJobDeps,
} from './post-job-placement.mts'
import {
  runCommitTrailerGuards,
  trailerGuardPhase,
  type CommitTrailerReason,
} from './pre-enqueue-trailer-guards.mts'
import { computeImpactedTests, listFastTests } from './test-impact.ts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

/** A warm incremental tsc is ~5s; past this the merge-train gate is the faster verdict. */
export const PRE_ENQUEUE_TSC_TIMEOUT_MS = 120_000
/** One placed remote check (shipping + tsc + impacted tests); the `pre-enqueue-check` lease TTL covers it. */
export const PRE_ENQUEUE_REMOTE_TIMEOUT_MS = 20 * 60_000
const TSC_HEAP_MB = 8192
const TAIL_LINES = 40
const TSC_BIN = join('node_modules', 'typescript', 'bin', 'tsc')
const TSC_BUILDINFO = join('.kovo', 'tsc.tsbuildinfo')
const TSC_ERROR_RE = /error TS\d+:/
/** `<file>(<line>,<col>): error TS…` (tsc `--pretty false`). */
const TSC_FILE_RE = /^(.+?)\(\d+,\d+\): error TS\d+:/
/** run-fast-tests.sh per-file FAIL rows: `  FAIL <file> (`, `  FAIL [<node>] <file> (`, `[affected-first] FAIL <file> at`. */
const RUNNER_FAIL_RE =
  /^\s*(?:\[affected-first\] )?FAIL (?:\[[^\]]+\] )?(\S.*?\.test\.[cm]?[jt]s) (?:\(|at \+)/
/** run-fast-tests.sh failing-case row under a FAIL file row. */
const RUNNER_CASE_RE = /^\s*- \[unlisted\] /
/** Files named on one `failed=` field before `,+<n>` (the dispatch log line stays one readable line). */
const FAILED_FILES_SHOWN = 6
const FIRST_ERROR_CHARS = 160
const MAIN_REF = 'refs/heads/main'
const RUNNER = join('scripts', 'run-fast-tests.sh')
/** worker-gate.sh: its `--print-plan` lane classifier is the ONE docs-only decision (FAST_LANE=docs-only). */
const GATE = join('scripts', 'worker-gate.sh')
const DOCS_LANE = 'docs-only'
const SELECTION_FILE = join('.kovo', 'pre-enqueue-tests.txt')
/** This module, run by the pool node inside its checkout of the merged commit (`tree` mode). */
const TREE_SCRIPT = 'scripts/lib/pre-enqueue-check.mts'
/** The `tree` mode's verdict line prefix (JSON PreEnqueueResult follows). */
const RESULT_MARKER = 'PRE_ENQUEUE_RESULT '
const SHA_RE = /^[0-9a-f]{40}$/
/** Same predicate as `test_needs_build` in worker-gate.sh: suites that read build/ or boot the built server. */
const BUILD_PATH_RE = /^tests\/(?:ui\/|ux-|ui-|e2e-)/
const BUILD_TEXT_RE = /build\/(?:server|client)|npm run build|['"]build['"]/

/** `node-runtime`: the check ran under a node other than the mise.toml pin (infra, never auto-repaired). */
export type PreEnqueueFailReason =
  | 'tsc'
  | 'fast-test'
  | 'conflict'
  | 'node-runtime'
  | CommitTrailerReason
export interface PreEnqueueStats {
  elapsedMs: number
  /** Fast tests handed to the runner (0 when skipped). */
  selected: number
  /** Selected build-artifact consumers left to the merge gate. */
  deferredBuild: number
  /** Selector mode + reason, or the skip reason. */
  selection: string
}
export type PreEnqueueResult =
  | ({ ok: true; skipped?: string; tsc: string } & PreEnqueueStats)
  | ({ ok: false } & PreEnqueueFailure & PreEnqueueStats)
export interface PreEnqueueFailure {
  reason: PreEnqueueFailReason
  detail: string
  /** Failing files: fast-test files, files with tsc errors, or conflicting paths (may be empty; none for trailers). */
  failedFiles: string[]
  /** The first error line of the failing step (a failing test case / tsc error / the conflict). */
  firstError: string
}
export interface PreEnqueueInput {
  /** Checkout owning the refs (the coordinator repo, or any worktree of it). */
  repoRoot: string
  branch: string
  /** Branch head to check (default `refs/heads/<branch>`). */
  sha?: string | null
  skip: boolean
  /** Warm `.kovo/tsc.tsbuildinfo` to copy into the scratch worktree (default `<repoRoot>/.kovo/...`). */
  warmBuildInfo?: string | null
}
type Env = Record<string, string | undefined>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
/** The node running the check (default: this process); asserted against the mise.toml pin. */
export interface NodeRuntime {
  version: string
  execPath: string
}
export interface PreEnqueueDeps {
  git?: Git
  spawnSync?: SpawnText
  env?: Env
  now?: () => number
  runtime?: NodeRuntime
}
export interface PreEnqueueJob {
  stream: string
  branch: string | null
  localWorktree?: string | null
  noPreEnqueueCheck?: boolean
  /** The dispatch `--pool` (`local` pins post-job work to the dispatcher host). */
  postJobPool?: string
}

/** worker-gate.sh phase labels (merge-gate-phases.mts maps them to the `tsc` / `fast-test` reasons). */
const PHASE_LABEL: Record<Exclude<PreEnqueueFailReason, 'conflict' | 'node-runtime'>, string> = {
  tsc: 'typecheck',
  'fast-test': 'fast behavioral suites (pre-enqueue impacted tests)',
  'contract-change': trailerGuardPhase('contract-change'),
  'verdict-flip': trailerGuardPhase('verdict-flip'),
  'fix-provenance': trailerGuardPhase('fix-provenance'),
}

const defaultGit: Git = (cwd, args, timeout) => {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
    maxBuffer: 32 << 20,
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

const skippedResult = (why: string, elapsedMs = 0): PreEnqueueResult => ({
  ok: true,
  skipped: why,
  tsc: 'skipped',
  elapsedMs,
  selected: 0,
  deferredBuild: 0,
  selection: why,
})

const tailOf = (text: string, n = TAIL_LINES): string =>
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
    tailOf(output, 1)
  return { failedFiles, firstError: first.trim() }
}

const processRuntime = (): NodeRuntime => ({
  version: process.version,
  execPath: process.execPath,
})

/** The `node-runtime` failure of a check running off the pin, else null (no git / child process first). */
function runtimeFailure(
  runtime: NodeRuntime,
  env: Env,
): (PreEnqueueFailure & { reason: 'node-runtime' }) | null {
  const mismatch = nodeRuntimeMismatch({ ...runtime, env })
  if (!mismatch) return null
  return { reason: 'node-runtime', detail: mismatch, failedFiles: [], firstError: mismatch }
}

const timedOut = (r: SpawnSyncReturns<string>): boolean =>
  (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT' ||
  (r.status === null && r.signal !== null)

function needsBuild(worktreeDir: string, rel: string): boolean {
  if (BUILD_PATH_RE.test(rel)) return true
  return BUILD_TEXT_RE.test(readFileSync(join(worktreeDir, rel), 'utf8'))
}

/**
 * Fast tests of the merged tree that can observe `changedFiles`: the graph selector's scoped set, or the whole
 * fast inventory when it fails closed to FULL; build-artifact consumers are split out as `deferred`.
 */
export function selectPreEnqueueTests(
  worktreeDir: string,
  changedFiles: readonly string[],
  env: Env = {},
): { tests: string[]; deferred: string[]; selection: string } {
  const impact = computeImpactedTests(worktreeDir, changedFiles, { env })
  const picked =
    impact.mode === 'scoped' ? impact.selectedTests : listFastTests(worktreeDir).universe
  const tests: string[] = []
  const deferred: string[] = []
  for (const t of picked) (needsBuild(worktreeDir, t) ? deferred : tests).push(t)
  return { tests, deferred, selection: `${impact.mode}: ${impact.reason}` }
}

/** Detached merge commit of `tip` onto `main` (the tip itself when it already contains main). */
function mergedCommit(
  git: Git,
  repoRoot: string,
  main: string,
  tip: string,
): { sha: string } | { conflict: string[] } {
  if (git(repoRoot, ['merge-base', '--is-ancestor', main, tip]).code === 0) return { sha: tip }
  const merge = git(repoRoot, [
    'merge-tree',
    '--write-tree',
    '--name-only',
    '--no-messages',
    main,
    tip,
  ])
  const [tree, ...conflicts] = merge.stdout.split('\n').filter(Boolean)
  if (merge.code === 1) return { conflict: [...new Set(conflicts)] }
  if (merge.code !== 0 || !tree) throw new Error(`git merge-tree ${main} ${tip} failed`)
  const ident = ['-c', 'user.name=kovo-pre-enqueue', '-c', 'user.email=pre-enqueue@localhost']
  const commit = git(repoRoot, [
    ...ident,
    'commit-tree',
    tree,
    '-p',
    main,
    '-p',
    tip,
    '-m',
    'pre-enqueue merge',
  ])
  if (commit.code !== 0 || !commit.stdout) throw new Error(`git commit-tree ${tree} failed`)
  return { sha: commit.stdout }
}

/** Refs of one check: `main` / `tip` SHAs, the branch's own changes, and the detached merged commit. */
interface Prepared {
  main: string
  tip: string
  changedFiles: string[]
  merged: string
}
type Stats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats

/**
 * Resolve the refs and build the merged commit on THIS host (cheap git only), then hand the merged tree to
 * `checkPrepared`. Skips and merge conflicts settle here. Throws when the refs cannot be resolved.
 */
function runPrepared(
  { repoRoot, branch, sha, skip }: PreEnqueueInput,
  deps: PreEnqueueDeps,
  checkPrepared: (prep: Prepared, stats: Stats) => PreEnqueueResult,
): PreEnqueueResult {
  const git = deps.git ?? defaultGit
  const now = deps.now ?? Date.now
  const started = now()
  const stats: Stats = (selected, deferredBuild, selection) => ({
    elapsedMs: now() - started,
    selected,
    deferredBuild,
    selection,
  })
  const skipped = (why: string): PreEnqueueResult => skippedResult(why, now() - started)
  if (skip) return skipped('disabled')
  const env = deps.env ?? process.env
  const offPin = runtimeFailure(deps.runtime ?? processRuntime(), env)
  if (offPin) return { ok: false, ...offPin, ...stats(0, 0, 'node-runtime') }
  const rev = (ref: string) =>
    git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main = rev(MAIN_REF)
  const tip = rev(sha || `refs/heads/${branch}`)
  if (main.code !== 0 || tip.code !== 0)
    throw new Error(`pre-enqueue: cannot resolve ${MAIN_REF} or ${sha || branch} in ${repoRoot}`)
  const changedFiles = branchChanges(git, repoRoot, main.stdout, tip.stdout)
  if (changedFiles.length === 0) return skipped('no-changes')
  const merged = mergedCommit(git, repoRoot, main.stdout, tip.stdout)
  if ('conflict' in merged) {
    const files = merged.conflict.join(' ')
    const detail = `merge conflict with main ${main.stdout.slice(0, 12)}: ${files}`
    const fail = {
      reason: 'conflict',
      detail,
      failedFiles: merged.conflict,
      firstError: detail,
    } as const
    return { ok: false, ...fail, ...stats(0, 0, 'merge-conflict') }
  }
  // The gate's commit-message guards on the same merged commit (cheap git + manifest reads, this host).
  const trailerDeps = { git, env, spawnSync: deps.spawnSync }
  const trailers = runCommitTrailerGuards(
    { repoRoot, main: main.stdout, merged: merged.sha },
    trailerDeps,
  )
  if (trailers)
    return { ok: false, ...trailers, failedFiles: [], ...stats(0, 0, 'commit-trailers') }
  const prep = { main: main.stdout, tip: tip.stdout, changedFiles, merged: merged.sha }
  return { ...checkPrepared(prep, stats), elapsedMs: now() - started }
}

/** Files of `merge-base(main, tip)..tip` (renames split into delete + add). */
function branchChanges(git: Git, cwd: string, main: string, tip: string): string[] {
  const base = git(cwd, ['merge-base', main, tip])
  if (base.code !== 0) throw new Error(`pre-enqueue: no merge-base of main ${main} and ${tip}`)
  const diff = git(cwd, ['diff', '--name-only', '--no-renames', '-z', base.stdout, tip])
  if (diff.code !== 0)
    throw new Error(`pre-enqueue: cannot diff ${tip} against its main fork point`)
  return diff.stdout.split('\0').filter(Boolean)
}

/** The merged tree's check in a scratch worktree of `prep.merged` on THIS host. */
function checkInScratch(
  repoRoot: string,
  prep: Prepared,
  stats: Stats,
  deps: PreEnqueueDeps & { warmBuildInfo: string },
): PreEnqueueResult {
  const { git = defaultGit, env = process.env } = deps
  const result = withScratchWorktree(
    { repoRoot, sha: prep.merged, env, git, prefix: 'kovo-pre-enqueue-' },
    (wt, runEnv): PreEnqueueResult => checkMergedTree(wt, prep, stats, { ...deps, env: runEnv }),
  )
  if ('failed' in result)
    throw new Error(`pre-enqueue: cannot open a scratch worktree of ${prep.merged}`)
  return result
}

/** Incremental tsc + the graph-selected fast tests in `wt`, a checkout of the merged commit. */
function checkMergedTree(
  wt: string,
  prep: Pick<Prepared, 'main' | 'changedFiles'>,
  stats: Stats,
  deps: PreEnqueueDeps & { warmBuildInfo: string },
): PreEnqueueResult {
  const spawnSync = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  // A parent `node --test` context would make children report into it (exit 0) instead of failing.
  const { NODE_TEST_CONTEXT: _parentTestContext, ...tmpEnv } = ensureKovoTmpEnv(
    deps.env ?? process.env,
  )
  // Children (the gate runner's `node`) resolve the same pinned binary as this check.
  const nodeDir = dirname((deps.runtime ?? processRuntime()).execPath)
  const childEnv = { ...tmpEnv, PATH: [nodeDir, tmpEnv.PATH].filter(Boolean).join(delimiter) }
  const run = (cmd: string, args: string[], extraEnv: Env, timeout?: number) =>
    spawnSync(cmd, args, {
      cwd: wt,
      env: { ...childEnv, ...extraEnv },
      encoding: 'utf8',
      timeout,
      killSignal: 'SIGKILL',
      maxBuffer: 64 << 20,
    })
  const lane = gateLane(prep.main, run)
  if (lane?.mode === DOCS_LANE)
    return { ok: true, tsc: `skipped:${DOCS_LANE}`, ...stats(0, 0, `${DOCS_LANE}: ${lane.reason}`) }
  mkdirSync(join(wt, '.kovo'), { recursive: true })
  const tsc = typecheck(wt, deps.warmBuildInfo, run)
  if ('error' in tsc) {
    const lines = tsc.error.split('\n')
    const failedFiles = uniq(lines.map(l => TSC_FILE_RE.exec(l)?.[1]))
    const fail = {
      reason: 'tsc',
      detail: tsc.error,
      failedFiles,
      firstError: lines[0] ?? '',
    } as const
    return { ok: false, ...fail, ...stats(0, 0, 'typecheck') }
  }
  const { tests, deferred, selection } = selectPreEnqueueTests(wt, prep.changedFiles, childEnv)
  if (tests.length === 0)
    return { ok: true, tsc: tsc.state, ...stats(0, deferred.length, selection) }
  writeFileSync(join(wt, SELECTION_FILE), `${tests.join('\n')}\n`)
  const runnerArgs = ['--suites-only', '--quarantine', 'tests/QUARANTINE.json']
  runnerArgs.push('--files-from', SELECTION_FILE)
  const t = run('bash', [RUNNER, ...runnerArgs], { KOVO_AFFECTED_BASE: prep.main })
  const done = stats(tests.length, deferred.length, selection)
  if (t.status === 0) return { ok: true, tsc: tsc.state, ...done }
  const output = [t.stdout, t.stderr, t.error?.message].filter(Boolean).join('\n')
  const offPin = output.split('\n').find(l => l.startsWith(NODE_RUNTIME_MISMATCH))
  if (t.status === NODE_RUNTIME_MISMATCH_EXIT && offPin) {
    return {
      ok: false,
      reason: 'node-runtime',
      detail: offPin,
      failedFiles: [],
      firstError: offPin,
      ...done,
    }
  }
  return {
    ok: false,
    reason: 'fast-test',
    detail: tailOf(output),
    ...fastTestFailure(output),
    ...done,
  }
}

/**
 * worker-gate.sh's lane for `main...HEAD` of the merged tree (`--print-plan` JSON), so a docs-only diff takes
 * the gate's docs lane here too. Null when the plan is unavailable: the check then runs the full tsc + graph
 * selection (fail closed to the heavier lane).
 */
function gateLane(
  main: string,
  run: (cmd: string, args: string[], env: Env) => SpawnSyncReturns<string>,
): { mode: string; reason: string } | null {
  const r = run('bash', [GATE, '--print-plan'], { KOVO_GATE_BASE_REF: main })
  if (r.status !== 0) return null
  let plan: unknown
  try {
    plan = JSON.parse(String(r.stdout ?? '').trim())
  } catch {
    return null // off-contract plan output: no lane, the full check runs
  }
  if (!plan || typeof plan !== 'object') return null
  const { mode, reason } = plan as Record<string, unknown>
  return typeof mode === 'string' && typeof reason === 'string' ? { mode, reason } : null
}

/**
 * Check `branch` merged with the CURRENT main on THIS host. Throws when the refs cannot be resolved (callers
 * fail closed). The enqueue entry points run it through `runPlacedPreEnqueueCheck` (pool placement).
 */
export function runPreEnqueueCheck(
  input: PreEnqueueInput,
  deps: PreEnqueueDeps = {},
): PreEnqueueResult {
  const warmBuildInfo = input.warmBuildInfo ?? join(input.repoRoot, TSC_BUILDINFO)
  return runPrepared(input, deps, (prep, stats) =>
    checkInScratch(input.repoRoot, prep, stats, { ...deps, warmBuildInfo }),
  )
}

/** Placement identity of one check: the job-done job, or the `merge-train-queue.mjs enqueue` branch. */
export interface PreEnqueuePlace {
  stream: string
  /** The dispatch `--pool` (`local` pins the check to this host); null = auto placement. */
  postJobPool: string | null
  say: (line: string) => void
}

/**
 * The enqueue paths' check, placed on the compute pool like other post-job work (`post-job-placement.mts`,
 * kind `pre-enqueue-check`): refs + the merged commit are built here (cheap git), the tsc + impacted-test run
 * goes to the load-aware node through `pool-scheduler.mjs remote-gate` (merged commit + main shipped, the
 * node runs this module's `tree` mode in its isolated worktree), locally only when no remote is eligible or
 * the remote was unreachable before the check ran. A remote that ran without a verdict throws (fail closed).
 */
export function runPlacedPreEnqueueCheck(
  input: PreEnqueueInput,
  place: PreEnqueuePlace,
  deps: PreEnqueueDeps = {},
): PreEnqueueResult {
  const spawn = deps.spawnSync ?? (nodeSpawnSync as SpawnText)
  const post: PostJobDeps = {
    repoRoot: input.repoRoot,
    env: deps.env ?? process.env,
    say: place.say,
    // Forward only an injected spawn: the default must stay unwrapped so placement sees no injected transport.
    ...(deps.spawnSync
      ? { spawnSync: (cmd, args, opts) => spawn(cmd, [...args], { ...opts }) }
      : {}),
  }
  const job = {
    stream: place.stream,
    branch: input.branch,
    localWorktree: input.repoRoot,
    ...(place.postJobPool ? { postJobPool: place.postJobPool } : {}),
  }
  const kind = POST_JOB_KIND.preEnqueue
  const warmBuildInfo = input.warmBuildInfo ?? join(input.repoRoot, TSC_BUILDINFO)
  return runPrepared(input, deps, (prep, stats) =>
    withPostJobPlacement(job, kind, post, p => {
      const local = () => checkInScratch(input.repoRoot, prep, stats, { ...deps, warmBuildInfo })
      if (p.where === 'local') return local()
      const gateCmd = `node ${TREE_SCRIPT} tree --main ${prep.main} --tip ${prep.tip}`
      const range = { head: prep.merged, base: prep.main, baseRef: 'main', gateCmd }
      const timeoutMs = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
      const spec = postJobGateSpec(p, { ...range, timeoutMs }, post)
      const r = spawn(spec.cmd, spec.args, { ...spec.opts })
      const why = remoteFallbackReason(r)
      if (why === null) return remoteVerdict(r, p.host)
      logPostJobFallback(job, kind, p, why, post)
      return local()
    }),
  )
}

/** The node's `PRE_ENQUEUE_RESULT` line (pool-scheduler `--json` streams the gate output to stderr). */
function remoteVerdict(r: SpawnSyncReturns<string>, host: string): PreEnqueueResult {
  const lines = String(r.stderr ?? '').split('\n')
  const line = lines.filter(l => l.startsWith(RESULT_MARKER)).pop()
  const v = line ? parseTreeResult(line.slice(RESULT_MARKER.length)) : null
  // A verdict only counts when the gate exit agrees with it (a green line under a failed exit is no verdict).
  if (v && v.ok === (r.status === 0)) return v
  const tail = tailOf(String(r.stderr ?? ''), 8)
  throw new Error(
    `pre-enqueue: remote check on ${host} returned no verdict (exit ${r.status ?? 'signal'}): ${tail}`,
  )
}

const FAIL_REASONS: readonly string[] = [
  'tsc',
  'fast-test',
  'conflict',
  'node-runtime',
  'contract-change',
  'verdict-flip',
  'fix-provenance',
] satisfies PreEnqueueFailReason[]
const isFailReason = (v: unknown): v is PreEnqueueFailReason =>
  typeof v === 'string' && FAIL_REASONS.includes(v)

/** A `tree`-mode result line back into a PreEnqueueResult; null when off-contract (the caller fails closed). */
export function parseTreeResult(text: string): PreEnqueueResult | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return null // a torn / non-JSON line is "no verdict": remoteVerdict throws
  }
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  const { elapsedMs, selected, deferredBuild, selection } = o
  if (typeof elapsedMs !== 'number' || typeof selected !== 'number') return null
  if (typeof deferredBuild !== 'number' || typeof selection !== 'string') return null
  const stats = { elapsedMs, selected, deferredBuild, selection }
  if (o.ok === true && typeof o.tsc === 'string') {
    const skipped = typeof o.skipped === 'string' ? { skipped: o.skipped } : {}
    return { ok: true, tsc: o.tsc, ...skipped, ...stats }
  }
  const { reason, detail, failedFiles, firstError } = o
  if (o.ok !== false || !isFailReason(reason) || typeof detail !== 'string') return null
  if (!Array.isArray(failedFiles) || !failedFiles.every(f => typeof f === 'string')) return null
  if (typeof firstError !== 'string') return null
  return { ok: false, reason, detail, failedFiles, firstError, ...stats }
}

/**
 * Pool-node entry: `node scripts/lib/pre-enqueue-check.mts tree --main <sha> --tip <sha>` with cwd = a
 * checkout of the merged commit (the remote-gate worktree). Prints one `PRE_ENQUEUE_RESULT <json>` line;
 * exit 0 pass, 1 fail, 2 usage. The warm buildinfo is the shipped host seed, else the node's main cache.
 */
export function runPreEnqueueTreeCli(
  argv: readonly string[],
  io: { cwd: string; env: Env; out: (line: string) => void },
): number {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const main = flag('--main')
  const tip = flag('--tip')
  if (argv[0] !== 'tree' || !SHA_RE.test(main) || !SHA_RE.test(tip)) {
    io.out('usage: pre-enqueue-check.mts tree --main <sha> --tip <sha>')
    return 2
  }
  const started = Date.now()
  const stats: Stats = (selected, deferredBuild, selection) => ({
    elapsedMs: Date.now() - started,
    selected,
    deferredBuild,
    selection,
  })
  const offPin = runtimeFailure(processRuntime(), io.env)
  if (offPin) {
    io.out(
      `${RESULT_MARKER}${JSON.stringify({ ok: false, ...offPin, ...stats(0, 0, 'node-runtime') })}`,
    )
    return 1
  }
  const changedFiles = branchChanges(defaultGit, io.cwd, main, tip)
  const cacheDir = io.env.KOVO_TSC_CACHE_DIR || join(homedir(), '.cache', 'kovo')
  const warmBuildInfo = io.env.KOVO_GATE_TSC_CACHE || join(cacheDir, 'main.tsbuildinfo')
  const r = checkMergedTree(io.cwd, { main, changedFiles }, stats, { env: io.env, warmBuildInfo })
  io.out(`${RESULT_MARKER}${JSON.stringify(r)}`)
  return r.ok ? 0 : 1
}

/** Incremental tsc in the scratch tree seeded from a COPY of the warm buildinfo (a cold compile is skipped). */
function typecheck(
  wt: string,
  warmBuildInfo: string,
  run: (cmd: string, args: string[], env: Env, timeout?: number) => SpawnSyncReturns<string>,
): { state: string } | { error: string } {
  if (!existsSync(join(wt, 'tsconfig.json'))) return { state: 'skipped:no-tsconfig' }
  if (!existsSync(join(wt, TSC_BIN))) return { state: 'skipped:tsc-unavailable' }
  if (!existsSync(warmBuildInfo)) return { state: 'skipped:tsc-cold-cache' }
  copyFileSync(warmBuildInfo, join(wt, TSC_BUILDINFO))
  const args = [`--max-old-space-size=${TSC_HEAP_MB}`, TSC_BIN, '--noEmit', '--incremental']
  args.push('--tsBuildInfoFile', TSC_BUILDINFO, '--pretty', 'false')
  const tsc = run(process.execPath, args, {}, PRE_ENQUEUE_TSC_TIMEOUT_MS)
  if (timedOut(tsc)) return { state: 'skipped:tsc-timeout' }
  if (tsc.status === 0) return { state: 'ok' }
  const errors = `${tsc.stdout ?? ''}\n${tsc.stderr ?? ''}`
    .split('\n')
    .filter(l => TSC_ERROR_RE.test(l))
  return errors.length === 0
    ? { state: 'skipped:tsc-indeterminate' }
    : { error: tailOf(errors.join('\n')) }
}

/** One summary line: `PRE_ENQUEUE_CHECK <who> ok=1 selected=<n> elapsed_ms=<ms> ...` or `PRE_ENQUEUE_FAIL ...`. */
export function formatPreEnqueueLine(who: string, r: PreEnqueueResult): string {
  const counts = `selected=${r.selected} elapsed_ms=${r.elapsedMs}`
  if (!r.ok) return `PRE_ENQUEUE_FAIL ${who} reason=${r.reason} ${counts}${failureFields(r)}`
  const extra = [
    r.skipped ? ` skipped=${r.skipped}` : ` tsc=${r.tsc}`,
    r.deferredBuild ? ` deferred_build=${r.deferredBuild}` : '',
    r.skipped ? '' : ` selection="${r.selection}"`,
  ].join('')
  return `PRE_ENQUEUE_CHECK ${who} ok=1 ${counts}${extra}`
}

/** ` failed=<f>[,<f>…][,+<n>] first_error="<line>"`: what failed, readable from the one log line. */
function failureFields(r: PreEnqueueFailure): string {
  const shown = r.failedFiles.slice(0, FAILED_FILES_SHOWN)
  const more = r.failedFiles.length - shown.length
  const failed = shown.length
    ? ` failed=${[...shown, ...(more ? [`+${more}`] : [])].join(',')}`
    : ''
  const line = r.firstError.replace(/\s+/g, ' ').replaceAll('"', "'").trim()
  const clipped =
    line.length > FIRST_ERROR_CHARS ? `${line.slice(0, FIRST_ERROR_CHARS - 1)}…` : line
  return `${failed}${clipped ? ` first_error="${clipped}"` : ''}`
}

/**
 * Merge-gate-shaped failure text of a failed check: a `worker-gate: FAILED_PHASES=` line plus the phase
 * tail, so `classifyMergeFailure` / `formatGatePhaseTails` treat it exactly like a gate bounce. A conflict
 * has no gate phase: its `merge conflict` line classifies as a rebase bounce.
 */
export function formatPreEnqueueFailure(
  stream: string,
  result: Extract<PreEnqueueResult, { ok: false }>,
): string {
  return [
    `[kovo-dispatch] ${formatPreEnqueueLine(`job=${stream}`, result)}`,
    failureBody(result),
  ].join('\n')
}

function failureBody(result: Extract<PreEnqueueResult, { ok: false }>): string {
  // No gate phase: a conflict is a rebase bounce; an off-pin runtime is infra (never a FAILED_PHASES repair).
  if (result.reason === 'conflict' || result.reason === 'node-runtime') return result.detail
  const label = PHASE_LABEL[result.reason]
  const tail = result.detail.split('\n')
  return [
    `worker-gate: FAILED_PHASES=${label}`,
    `-- FAIL ${label} (last ${tail.length} log lines)`,
    ...tail.map(l => `   | ${l}`),
  ].join('\n')
}

export function preEnqueueWarmBuildInfo(job: PreEnqueueJob, repoRoot: string): string | null {
  const local = job.localWorktree && join(job.localWorktree, TSC_BUILDINFO)
  if (local && existsSync(local)) return local
  const shared = join(repoRoot, TSC_BUILDINFO)
  return existsSync(shared) ? shared : null
}

/** job-done entry point: check the job's committed branch head merged with the current main. */
export function preEnqueueCheckJob(
  job: PreEnqueueJob,
  deps: {
    repoRoot: string
    git: Git
    say: (line: string) => void
    env: Env
    spawnSync?: SpawnText
    sha?: string
  },
): PreEnqueueResult {
  const { repoRoot, git, say, env, spawnSync, sha } = deps
  const place = { stream: job.stream, postJobPool: job.postJobPool ?? null, say }
  const r = job.branch
    ? runPlacedPreEnqueueCheck(
        {
          repoRoot,
          branch: job.branch,
          sha,
          skip: job.noPreEnqueueCheck === true,
          warmBuildInfo: preEnqueueWarmBuildInfo(job, repoRoot),
        },
        place,
        { git, env, spawnSync },
      )
    : skippedResult('no-branch')
  say(`[kovo-dispatch] ${formatPreEnqueueLine(`job=${job.stream}`, r)}`)
  return r
}

/** The branch's current merge-train ticket (`merge-train-queue.json` entry), null when it has none. */
export interface PreEnqueueTicket {
  sha: string
  state: string
}

/**
 * `merge-train-queue.mjs enqueue` entry point: true when the ticket may be written. `skip` (`--skip-check`,
 * already-gated tickets only) is logged; a re-enqueue of the SAME sha whose ticket is still queued / in flight
 * (a priority or metadata bump) skips the check (`skipped=same_sha_ticket`); a failure prints the full text.
 */
export function preEnqueueCheckCli(
  input: {
    repoRoot: string
    branch: string
    sha: string
    skip: boolean
    stream: string
    ticket: PreEnqueueTicket | null
  },
  say: (line: string) => void,
): boolean {
  const { repoRoot, branch, sha, skip, ticket } = input
  const who = `branch=${branch} sha=${String(sha).slice(0, 12)}`
  if (skip) {
    say(`PRE_ENQUEUE_CHECK ${who} skipped=--skip-check (already-gated ticket)`)
    return true
  }
  const live = ticket?.state === 'queued' || ticket?.state === 'in_flight'
  if (ticket && live && ticket.sha === sha) {
    say(`PRE_ENQUEUE_CHECK ${who} skipped=same_sha_ticket state=${ticket.state}`)
    return true
  }
  const place = { stream: input.stream, postJobPool: null, say }
  const r = runPlacedPreEnqueueCheck({ repoRoot, branch, sha, skip: false }, place)
  say(formatPreEnqueueLine(who, r))
  if (!r.ok) say(failureBody(r))
  return r.ok
}

/** Run as a script: the pool node's `tree` mode (symlinked checkouts resolve to this file's realpath). */
const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  process.exitCode = runPreEnqueueTreeCli(process.argv.slice(2), {
    cwd: process.cwd(),
    env: process.env,
    out: line => process.stdout.write(`${line}\n`),
  })
}
