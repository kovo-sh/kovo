#!/usr/bin/env node
/**
 * Daily shrink-only greening of `scripts/bl-heuristic-baseline.json` ($0, deterministic, no LLM).
 *
 * Parallel workers that delete heuristics leave the committed baseline above the live scan; the next worker that
 * tightens it with `--write-baseline` races every sibling doing the same (mid-run baseline drift bounces). This
 * script does that tightening ONCE per day on the coordinator, as one low-priority merge-train ticket:
 *
 *   1. Skip when a greening ticket is already live (`queued` / `in_flight`) in `<state>/merge-train-queue.json`
 *      (`already_queued`), or when today's branch already holds a ticket in any state (`already_ran_today`).
 *   2. Fetch `origin main` and add a detached worktree off `origin/main` under
 *      `$HOME/.cache/kovo/bl-baseline-green-wt/` (never `/tmp`, never the operator checkout).
 *   3. Run that tree's own `node scripts/check-bl-heuristic-ratchet.mts --write-baseline` and compare the committed
 *      baseline before vs after with `computeStrictBaselineShrink`: any file, subdir, or total count that ROSE
 *      refuses the run (exit 1, nothing committed); an unchanged count table is a no-op.
 *   4. On a strict shrink (and not `--dry-run`): commit ONLY the baseline on the greening branch, re-run the ratchet
 *      (must exit 0), and enqueue via `scripts/lib/merge-train-queue.mjs enqueue --priority p3 --skip-check`
 *      (the ticket is a ratchet-verified single-JSON shrink; the merged-tree gate still runs).
 *   The temporary worktree is always removed in `finally`; a greening branch this run created that never got a
 *   ticket is CAS-deleted at the tip this run wrote (`git update-ref -d`): another run's or writer's branch is kept.
 *   Both ratchet runs are heavy AST scans (lib/heavy-script-offload.mts `runHeavyScript`): a host whose compute-pool
 *   registry parks `local` (`disabled: true`) runs them on a pool node at the worktree's HEAD commit
 *   (`pool-scheduler.mjs remote-exec`; the rewritten baseline is copied back), never here; unplaced is exit 2.
 *
 *   node scripts/bl-baseline-daily-green.mts [--dry-run] [--json] [--repo-dir <path>] [--state-dir <path>]
 *                                            [--branch <name>]   # default agents/bl-baseline-daily-green-<YYYYMMDD>
 *
 * Exit: 0 skip / no_change / dry_run / enqueued, 1 regression refused, 2 usage / git / ratchet / enqueue failure.
 */
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { BL_HEURISTIC_BASELINE_REL } from './lib/bl-audit-debt.mts'
import type { BlHeuristicBaseline, BlHeuristicCounts } from './lib/bl-audit-debt.mts'
import { decodeBlHeuristicBaseline } from './lib/bl-baseline-format.mts'
import { casDeleteBranch, gitRunOf } from './lib/git-branch-cas.mts'
import { runHeavyScript } from './lib/heavy-script-offload.mts'
import { spawnPoolScheduler } from './lib/post-job-remote-offload.mts'
import { queuePath, readQueue } from './lib/merge-train-queue.mjs'

const USAGE =
  'Usage: node scripts/bl-baseline-daily-green.mts [--dry-run] [--json] [--repo-dir <path>] [--state-dir <path>] ' +
  '[--branch <name>]'
const BL_GREEN_BRANCH_PREFIX = 'agents/bl-baseline-daily-green-'
const RATCHET_REL = 'scripts/check-bl-heuristic-ratchet.mts'
/** pool-profiles kind of a remote ratchet run: a typecheck-sized whole-tree AST scan. */
const RATCHET_JOB_KIND = 'tsc'
/** A remote ratchet run's wall budget (its placement-lease hold): a daily job, far above a healthy scan. */
const RATCHET_REMOTE_TIMEOUT_MS = 30 * 60_000
const QUEUE_CLI = fileURLToPath(new URL('./lib/merge-train-queue.mjs', import.meta.url))
const METRICS = [
  'regexHits',
  'wordlistSets',
] as const satisfies readonly (keyof BlHeuristicCounts)[]
type Metric = (typeof METRICS)[number]

// ---- Pure shrink-only comparison ----

/** One count that ROSE between the committed baseline and the fresh scan (`scope` names which table). */
export interface BaselineRegression {
  readonly scope: 'root' | 'total' | 'subdir' | 'file'
  readonly key: string
  readonly metric: Metric | null
  readonly before: number
  readonly after: number
}
/** One per-file count that strictly dropped. */
export interface BaselineFileShrink {
  readonly file: string
  readonly metric: Metric
  readonly before: number
  readonly after: number
}
export type StrictBaselineShrink =
  | { readonly kind: 'no_change' }
  | { readonly kind: 'regression'; readonly regressions: readonly BaselineRegression[] }
  | {
      readonly kind: 'shrink'
      readonly totalReduced: number
      readonly changedFiles: readonly BaselineFileShrink[]
    }

const sortedKeys = (a: Record<string, unknown>, b: Record<string, unknown>) =>
  [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()

/**
 * Strict shrink-only diff of two decoded baselines: every total, subdir, and per-file count (a missing key counts 0)
 * must stay equal or drop. Any rise, or a different scan root, is a `regression` (the greening never raises a
 * ratchet ceiling, even one the subdir-level ratchet would accept); otherwise `shrink` lists every dropped file
 * count and `totalReduced` sums the dropped total across both metrics.
 */
export function computeStrictBaselineShrink(
  before: BlHeuristicBaseline,
  after: BlHeuristicBaseline,
): StrictBaselineShrink {
  const regressions: BaselineRegression[] = []
  if (before.root !== after.root)
    regressions.push({
      scope: 'root',
      key: `${before.root} -> ${after.root}`,
      metric: null,
      before: 0,
      after: 0,
    })
  const changedFiles: BaselineFileShrink[] = []
  let totalReduced = 0
  for (const metric of METRICS) {
    const b = before.total[metric]
    const a = after.total[metric]
    if (a > b) regressions.push({ scope: 'total', key: 'total', metric, before: b, after: a })
    else totalReduced += b - a
    for (const key of sortedKeys(before.subdirs, after.subdirs)) {
      const sb = before.subdirs[key]?.[metric] ?? 0
      const sa = after.subdirs[key]?.[metric] ?? 0
      if (sa > sb) regressions.push({ scope: 'subdir', key, metric, before: sb, after: sa })
    }
    const bf = before.files[metric]
    const af = after.files[metric]
    for (const file of sortedKeys(bf, af)) {
      const fb = bf[file] ?? 0
      const fa = af[file] ?? 0
      if (fa > fb) regressions.push({ scope: 'file', key: file, metric, before: fb, after: fa })
      else if (fa < fb) changedFiles.push({ file, metric, before: fb, after: fa })
    }
  }
  if (regressions.length > 0) return { kind: 'regression', regressions }
  if (changedFiles.length === 0 && totalReduced === 0) return { kind: 'no_change' }
  return { kind: 'shrink', totalReduced, changedFiles }
}

// ---- Execution ----

interface TicketView {
  readonly branch: string
  readonly sha: string
  readonly state: string
}
type DailyGreenReport =
  | {
      readonly action: 'skip'
      readonly reason: 'already_queued' | 'already_ran_today'
      readonly ticket: TicketView
    }
  | { readonly action: 'noop'; readonly reason: 'no_change'; readonly baseSha: string }
  | {
      readonly action: 'refuse'
      readonly reason: 'regression'
      readonly baseSha: string
      readonly regressions: readonly BaselineRegression[]
    }
  | {
      readonly action: 'dry_run' | 'enqueued'
      readonly baseSha: string
      readonly sha: string | null
      readonly totalReduced: number
      readonly changedFiles: readonly BaselineFileShrink[]
    }

interface GreenOptions {
  readonly repoDir: string
  readonly queueFile: string
  readonly stateDir: string | null
  readonly branch: string
  readonly dryRun: boolean
}

const fail = (message: string): never => {
  throw Object.assign(new Error(message), { exitCode: 2 })
}

function run(
  cmd: string,
  args: readonly string[],
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
) {
  const r = spawnSync(cmd, [...args], { cwd, env, encoding: 'utf8' })
  if (r.error) fail(`${cmd} ${args.join(' ')}: ${r.error.message}`)
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}
function git(cwd: string, ...args: string[]): string {
  const r = run('git', args, cwd)
  if (r.status !== 0) fail(`git ${args.join(' ')} exited ${r.status}: ${r.stderr.trim()}`)
  return r.stdout.trim()
}
function readBaseline(path: string, label: string): BlHeuristicBaseline {
  const decoded = decodeBlHeuristicBaseline(readFileSync(path, 'utf8'), label)
  if (decoded.kind === 'invalid_input') return fail(decoded.reason)
  return decoded.baseline
}

/** A live greening ticket (any day) or any ticket for today's branch, else null. */
function existingTicket(opts: GreenOptions): DailyGreenReport | null {
  const view = (e: TicketView): TicketView => ({ branch: e.branch, sha: e.sha, state: e.state })
  const entries = readQueue(opts.queueFile).entries
  const live = entries.find(
    e =>
      (e.branch === opts.branch || e.branch.startsWith(BL_GREEN_BRANCH_PREFIX)) &&
      (e.state === 'queued' || e.state === 'in_flight'),
  )
  if (live) return { action: 'skip', reason: 'already_queued', ticket: view(live) }
  const today = entries.find(e => e.branch === opts.branch)
  return today ? { action: 'skip', reason: 'already_ran_today', ticket: view(today) } : null
}

/** The worktree's ratchet resolves `typescript-*` from its own tree: share the operator checkout's install. */
function linkNodeModules(repoDir: string, wt: string): void {
  const src = join(repoDir, 'node_modules')
  if (existsSync(src) && !existsSync(join(wt, 'node_modules')))
    symlinkSync(realpathSync(src), join(wt, 'node_modules'))
}

/** The tree's own ratchet at `wt`'s HEAD: here, or on a pool node when `local` is disabled (module doc). */
function ratchet(wt: string, args: readonly string[]): void {
  const out = runHeavyScript({
    label: 'bl-heuristic-ratchet',
    cwd: wt,
    baseRef: git(wt, 'rev-parse', 'HEAD'),
    args: [RATCHET_REL, ...args],
    writes: args.includes('--write-baseline') ? [BL_HEURISTIC_BASELINE_REL] : [],
    jobKind: RATCHET_JOB_KIND,
    timeoutMs: RATCHET_REMOTE_TIMEOUT_MS,
    env: process.env,
    runLocal: (argv, cwd) => run(argv[0]!, argv.slice(1), cwd),
    scheduler: spawnPoolScheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
  if (out.where === 'unplaced')
    return fail(`${RATCHET_REL} ${args.join(' ')} not placed (${out.cause}): ${out.reason}`)
  const r = out.result
  if (r.status !== 0)
    fail(
      `${RATCHET_REL} ${args.join(' ')} exited ${r.status} on origin/main:\n${r.stderr.trim()}${r.stdout.trim()}`,
    )
}

/**
 * Commit the shrink on a NEW `opts.branch`. `own(sha)` records the tip this run wrote, called only after `switch -c`
 * succeeded (a branch another run created is never ours) and again after the commit moves it.
 */
function commitShrink(
  wt: string,
  opts: GreenOptions,
  baseSha: string,
  totalReduced: number,
  files: number,
  own: (sha: string) => void,
): string {
  git(wt, 'switch', '--quiet', '-c', opts.branch)
  own(baseSha)
  git(wt, 'add', '--', BL_HEURISTIC_BASELINE_REL)
  const staged = git(wt, 'diff', '--cached', '--name-only')
  if (staged !== BL_HEURISTIC_BASELINE_REL)
    fail(`refusing to commit unexpected staged paths: ${staged}`)
  const message =
    `chore(bl-ratchet): daily shrink-only baseline greening (-${totalReduced})\n\n` +
    `Tightens ${BL_HEURISTIC_BASELINE_REL} to the origin/main ${baseSha.slice(0, 12)} scan: ` +
    `${totalReduced} heuristic count(s) removed across ${files} file entr${files === 1 ? 'y' : 'ies'}.\n` +
    'Shrink-only: no file, subdir, or total count rose (scripts/bl-baseline-daily-green.mts).\n'
  git(wt, 'commit', '--quiet', '-m', message)
  own(git(wt, 'rev-parse', 'HEAD'))
  const touched = git(wt, 'diff', '--name-only', `${baseSha}..HEAD`)
  if (touched !== BL_HEURISTIC_BASELINE_REL)
    fail(`greening commit touches unexpected paths: ${touched}`)
  return git(wt, 'rev-parse', 'HEAD')
}

function enqueue(opts: GreenOptions, sha: string): void {
  const env =
    opts.stateDir === null ? process.env : { ...process.env, KOVO_STATE_DIR: opts.stateDir }
  const args = [
    QUEUE_CLI,
    'enqueue',
    '--branch',
    opts.branch,
    '--sha',
    sha,
    '--stream',
    'bl-baseline-daily-green',
  ]
  const r = run(
    process.execPath,
    [...args, '--repo', opts.repoDir, '--priority', 'p3', '--skip-check'],
    opts.repoDir,
    env,
  )
  if (r.status !== 0)
    fail(`merge-train enqueue exited ${r.status}: ${r.stderr.trim()} ${r.stdout.trim()}`)
}

/** One greening pass (see the module doc); throws `{ exitCode: 2 }` on any git / ratchet / enqueue failure. */
function runDailyGreen(opts: GreenOptions): DailyGreenReport {
  const skip = existingTicket(opts)
  if (skip) return skip
  if (git(opts.repoDir, 'branch', '--list', opts.branch) !== '')
    fail(`branch ${opts.branch} already exists`)
  git(opts.repoDir, 'fetch', '--quiet', 'origin', 'main')
  const baseSha = git(opts.repoDir, 'rev-parse', '--verify', 'origin/main^{commit}')
  const wtRoot = join(homedir(), '.cache', 'kovo', 'bl-baseline-green-wt')
  mkdirSync(wtRoot, { recursive: true })
  const wt = mkdtempSync(join(wtRoot, 'run-'))
  /** The tip this run last wrote to `opts.branch` (null until our own `switch -c` succeeded). */
  let ownedTip: string | null = null
  let enqueued = false
  try {
    git(opts.repoDir, 'worktree', 'add', '--quiet', '--detach', wt, baseSha)
    linkNodeModules(opts.repoDir, wt)
    const baselinePath = join(wt, BL_HEURISTIC_BASELINE_REL)
    const before = readBaseline(baselinePath, `origin/main:${BL_HEURISTIC_BASELINE_REL}`)
    ratchet(wt, ['--write-baseline'])
    const verdict = computeStrictBaselineShrink(
      before,
      readBaseline(baselinePath, 'rescanned baseline'),
    )
    switch (verdict.kind) {
      case 'no_change':
        return { action: 'noop', reason: 'no_change', baseSha }
      case 'regression':
        return { action: 'refuse', reason: 'regression', baseSha, regressions: verdict.regressions }
      case 'shrink':
        break
      default:
        return assertNever(verdict)
    }
    const { totalReduced, changedFiles } = verdict
    if (opts.dryRun) return { action: 'dry_run', baseSha, sha: null, totalReduced, changedFiles }
    const sha = commitShrink(wt, opts, baseSha, totalReduced, changedFiles.length, tip => {
      ownedTip = tip
    })
    ratchet(wt, [])
    enqueue(opts, sha)
    enqueued = true
    return { action: 'enqueued', baseSha, sha, totalReduced, changedFiles }
  } finally {
    run('git', ['worktree', 'remove', '--force', wt], opts.repoDir)
    rmSync(wt, { recursive: true, force: true })
    run('git', ['worktree', 'prune'], opts.repoDir)
    if (ownedTip !== null && !enqueued) dropOwnedBranch(opts, ownedTip)
  }
}

/** CAS-delete the un-ticketed greening branch only while it is still at `tip` (`git update-ref -d <ref> <tip>`). */
function dropOwnedBranch(opts: GreenOptions, tip: string): void {
  const gitRun = (args: readonly string[]) =>
    gitRunOf(spawnSync('git', [...args], { cwd: opts.repoDir, encoding: 'utf8' }), `git ${args[2]}`)
  const out = casDeleteBranch(gitRun, opts.branch, tip)
  switch (out.kind) {
    case 'deleted':
      return
    case 'moved':
      process.stderr.write(
        `bl-baseline-daily-green: kept ${opts.branch}: moved from ${tip} to ${out.tip} by another writer\n`,
      )
      return
    case 'infra_fault':
      process.stderr.write(
        `bl-baseline-daily-green: kept ${opts.branch} (${out.fault}): ${out.detail}\n`,
      )
      return
    default:
      assertNever(out)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled variant ${JSON.stringify(x)}`)
}

const utcStamp = (d: Date) => d.toISOString().slice(0, 10).replaceAll('-', '')

function formatReport(r: DailyGreenReport, branch: string): string {
  switch (r.action) {
    case 'skip':
      return `SKIP ${r.reason}: ${r.ticket.branch} (${r.ticket.state}, ${r.ticket.sha.slice(0, 12)})`
    case 'noop':
      return `NOOP bl-heuristic baseline already tight at origin/main ${r.baseSha.slice(0, 12)}`
    case 'refuse':
      return [
        `REFUSE bl-heuristic rescan raises counts at origin/main ${r.baseSha.slice(0, 12)} (nothing committed):`,
        ...r.regressions.map(
          g => `  ${g.scope} ${g.key}${g.metric ? ` ${g.metric}` : ''}: ${g.before} -> ${g.after}`,
        ),
      ].join('\n')
    case 'dry_run':
    case 'enqueued':
      return [
        `${r.action === 'dry_run' ? 'DRY-RUN would enqueue' : `ENQUEUED ${r.sha} on`} ${branch} (p3): ` +
          `-${r.totalReduced} across ${r.changedFiles.length} file entr${r.changedFiles.length === 1 ? 'y' : 'ies'}`,
        ...r.changedFiles.map(f => `  ${f.file} ${f.metric}: ${f.before} -> ${f.after}`),
      ].join('\n')
    default:
      return assertNever(r)
  }
}

function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      'dry-run': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      'repo-dir': { type: 'string', default: process.cwd() },
      'state-dir': { type: 'string' },
      branch: { type: 'string', default: `${BL_GREEN_BRANCH_PREFIX}${utcStamp(new Date())}` },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const stateDir = values['state-dir'] === undefined ? null : resolve(values['state-dir'])
  const opts: GreenOptions = {
    repoDir: resolve(values['repo-dir']),
    stateDir,
    queueFile: queuePath(
      stateDir === null ? process.env : { ...process.env, KOVO_STATE_DIR: stateDir },
    ),
    branch: values.branch,
    dryRun: values['dry-run'],
  }
  const report = runDailyGreen(opts)
  const out = values.json
    ? JSON.stringify({ branch: opts.branch, ...report })
    : formatReport(report, opts.branch)
  process.stdout.write(`${out}\n`)
  return report.action === 'refuse' ? 1 : 0
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    const code = (err as { exitCode?: number }).exitCode
    const message = (err as Error).message
    if (process.argv.includes('--json'))
      process.stdout.write(`${JSON.stringify({ action: 'error', reason: message })}\n`)
    process.stderr.write(`bl-baseline-daily-green: ${message}\n${USAGE}\n`)
    process.exitCode = typeof code === 'number' ? code : 2
  }
}
