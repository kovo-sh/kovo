#!/usr/bin/env node
/**
 * find-red-culprit: run test files on commits through the merge gate's runner, where ci-auto-heal puts its re-runs
 * (ci-heal-local-verify.mts): on this host one commit after the other, or on the pool side by side, each in a process of its
 * own. There it waits in line for a node like a check before queueing (post-job-placement.mts), in the lowest lane.
 *
 *   node scripts/lib/red-culprit-probe.mts '<JSON of root and run>'     (started by `probeCommits` only)
 */
import { execFile } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import {
  CI_ONLY_RERUN_TIMEOUT_MS,
  type Exec,
  type ExecResult,
  execVerdict,
  GATE_RUNNER,
  type HealPlacement,
  healVerifyPlacement,
  onPinnedNode,
  parseGateReport,
  PREFER_MISE_NODE,
  withHealRunner,
} from './ci-heal-local-verify.mts'
import { verdictExits } from './merge-infra-verdict.mts'
import { POST_JOB_KIND, withPostJobPlacement } from './post-job-placement.mts'
import { type Seen, short } from './red-culprit-judge.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

const { defaultExec, REMOTE_EXEC_TIMEOUT_MS } = (await import(
  new URL('../ci-auto-heal.mjs', import.meta.url).href
)) as { defaultExec: Exec; REMOTE_EXEC_TIMEOUT_MS: number }

export interface CommitRun {
  readonly sha: string
  readonly files: readonly string[]
}
/** What a run said of each of its files, in their order. */
type Ran = readonly Seen[]

const SELF = fileURLToPath(import.meta.url)
const MAX_BUFFER_BYTES = 64 * 1024 * 1024

const lost = ({ files }: CommitRun, why: string): Ran => files.map(() => ({ kind: 'lost', why }))

/** A file failed when the report lists it as failed; it passed only with a passing case. */
function readRun(run: CommitRun, r: ExecResult): Ran {
  const ended = execVerdict(r, 'the gate run', verdictExits({ 0: 0, 1: 1 }))
  if (ended.kind === 'inconclusive') return lost(run, ended.detail)
  const report = parseGateReport(r.stdout)
  if (report === null) return lost(run, `the runner ended with exit ${r.code} and no report`)
  const failed = new Set((report.failedFiles ?? []).map(f => f.file))
  const seenOf = (file: string): Seen => {
    const row = report.files?.find(f => f.file === file)
    if (failed.has(file)) return { kind: 'fail' }
    if (!row) return { kind: 'untold', why: 'the runner did not run it' }
    return row.ok && row.pass > 0
      ? { kind: 'pass' }
      : { kind: 'untold', why: `none of its ${row.tests} cases passed or failed` }
  }
  return run.files.map(seenOf)
}

const placementNow = () => healVerifyPlacement(process.env, REMOTE_EXEC_TIMEOUT_MS)

function runAt(root: string, run: CommitRun, placement: HealPlacement, exec: Exec): Ran {
  if (placement.kind === 'unplaced') return lost(run, placement.reason)
  const files = run.files.flatMap(f => ['--file', f])
  const argv = onPinnedNode(
    ['bash', ...GATE_RUNNER, '--json', ...files],
    PREFER_MISE_NODE[placement.kind],
  )
  const ctx = { exec, root, headSha: run.sha, placement }
  const at = (cwd: string) =>
    withHealRunner(ctx, go => ({ out: go(argv, cwd, CI_ONLY_RERUN_TIMEOUT_MS) }))
  const git = (cwd: string, args: string[]) => exec('git', ['-C', cwd, ...args])
  const scratch = { repoRoot: root, sha: run.sha, env: process.env, git, prefix: 'red-culprit-' }
  const r = placement.kind === 'remote' ? at(root) : withScratchWorktree(scratch, at)
  if ('failed' in r) return lost(run, `no checkout: ${r.stderr}`)
  return 'unplaced' in r.out ? lost(run, r.out.unplaced) : readRun(run, r.out)
}

/** Waits for a node and runs there: the healer's runner asks for one itself, and is told the one this run holds. */
function runOnPool(root: string, run: CommitRun): Ran {
  const stream = `red-culprit-${short(run.sha)}`
  const say = (line: string) => void process.stderr.write(`${line}\n`)
  const deps = { repoRoot: root, env: { ...process.env, KOVO_JOB_PRIORITY: 'low' }, say }
  const job = { stream, branch: run.sha, localWorktree: root }
  return withPostJobPlacement(job, POST_JOB_KIND.preEnqueue, deps, (p, step) => {
    if (p.where !== 'remote')
      return lost(run, `no free node: ${p.where === 'local' ? p.why : p.reason}`)
    const held = JSON.stringify({ action: 'place', node: p.node, host: p.host })
    const exec: Exec = (cmd, args, opts) =>
      args[1] === 'pick' ? { code: 0, stdout: held } : defaultExec(cmd, args, opts)
    const budgetMs = CI_ONLY_RERUN_TIMEOUT_MS + REMOTE_EXEC_TIMEOUT_MS
    return step(budgetMs, () => runAt(root, run, placementNow(), exec))
  })
}

async function runInProcess(root: string, run: CommitRun): Promise<Ran> {
  try {
    const argv = [SELF, JSON.stringify({ root, run })]
    const ran = promisify(execFile)(process.execPath, argv, { maxBuffer: MAX_BUFFER_BYTES })
    // Passed on as it comes, so a wait for a node is seen while it lasts.
    ran.child.stderr!.on('data', (said: Buffer) => process.stderr.write(said))
    return JSON.parse((await ran).stdout) as Ran
  } catch (err) {
    return lost(run, `its process failed: ${(err as Error).message.slice(-400)}`)
  }
}

/** One answer per run, in order. A run that no node took is `lost`, and the results of the others stand. */
export async function probeCommits(
  root: string,
  runs: readonly CommitRun[],
): Promise<readonly Ran[]> {
  const placement = placementNow()
  return placement.kind === 'remote'
    ? Promise.all(runs.map(run => runInProcess(root, run)))
    : runs.map(run => runAt(root, run, placement, defaultExec))
}

if (process.argv[1] && realpathSync(process.argv[1]) === SELF) {
  const { root, run } = JSON.parse(process.argv[2] ?? '') as { root: string; run: CommitRun }
  process.stdout.write(JSON.stringify(runOnPool(root, run)))
}
