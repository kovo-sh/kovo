#!/usr/bin/env node
/**
 * find-red-culprit: run test files on commits through the merge gate's runner, where ci-auto-heal puts its re-runs
 * (ci-heal-local-verify.mts), each in a process of its own: on this host one commit after the other, on the pool side by
 * side. There it waits in line for a node like a check before queueing (post-job-placement.mts), in the lowest lane.
 *
 *   node scripts/lib/red-culprit-probe.mts '<JSON of root and run>'     (started by `probeCommits` only)
 */
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { realpathSync } from 'node:fs'
import { constants } from 'node:os'
import { text } from 'node:stream/consumers'
import { fileURLToPath } from 'node:url'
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
import { REMOTE_RESCUE_GRACE_MS } from './kovo-dispatch-timeout-rescue.mjs'
import { verdictExits } from './merge-infra-verdict.mts'
import { renewPlacementLease } from './pool-leases.mjs'
import { POST_JOB_KIND, withPostJobPlacement } from './post-job-placement.mts'
import { reapGroup } from './process-group-reaper.mts'
import { type Seen, short } from './red-culprit-judge.mts'
import { dropScratchWorktreesOf, withScratchWorktree } from './with-scratch-worktree.mts'

const { defaultExec, REMOTE_EXEC_TIMEOUT_MS } = (await import(
  new URL('../ci-auto-heal.mjs', import.meta.url).href
)) as {
  defaultExec: (cmd: string, args: string[], opts: object) => ExecResult
  REMOTE_EXEC_TIMEOUT_MS: number
}
/** Each run is one process group, which `probeCommits` ends as a whole: nothing a run starts may leave it. */
const exec: Exec = (cmd, args, opts) => defaultExec(cmd, args, { ...opts, detached: false })
const git = (cwd: string, args: string[]) => exec('git', ['-C', cwd, ...args])

export interface CommitRun {
  readonly sha: string
  readonly files: readonly string[]
}
/** What a run said of each of its files, in their order. */
type Ran = readonly Seen[]

const SELF = fileURLToPath(import.meta.url)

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

function runAt(root: string, run: CommitRun, placement: HealPlacement, via = exec): Ran {
  if (placement.kind === 'unplaced') return lost(run, placement.reason)
  const files = run.files.flatMap(f => ['--file', f])
  const argv = onPinnedNode(
    ['bash', ...GATE_RUNNER, '--json', ...files],
    PREFER_MISE_NODE[placement.kind],
  )
  const ctx = { exec: via, root, headSha: run.sha, placement }
  const at = (cwd: string) =>
    withHealRunner(ctx, go => ({ out: go(argv, cwd, CI_ONLY_RERUN_TIMEOUT_MS) }))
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
    const via: Exec = (cmd, args, opts) =>
      args[1] === 'pick' ? { code: 0, stdout: held } : exec(cmd, args, opts)
    // Killed, this process is gone before the run over there is: the node stays taken until its whole group is.
    if (p.leaseId) renewPlacementLease(p.leaseId, { pgid: process.pid, env: deps.env })
    const budgetMs = CI_ONLY_RERUN_TIMEOUT_MS + REMOTE_EXEC_TIMEOUT_MS
    return step(budgetMs, () => runAt(root, run, placementNow(), via))
  })
}

/**
 * One answer per run, in order. A run that no node took is `lost`, and the results of the others stand. Told to stop, this
 * process first ends every run with all it started (one on the pool: over there too), and removes their checkouts.
 */
export async function probeCommits(
  root: string,
  runs: readonly CommitRun[],
): Promise<readonly Ran[]> {
  const live = new Map<number, Promise<Ran>>()
  let stopped: Promise<never> | null = null
  const endRuns = async (pids: readonly number[]) => {
    await Promise.all(pids.map(pid => reapGroup(pid, REMOTE_RESCUE_GRACE_MS)))
    await Promise.all(pids.map(pid => live.get(pid)))
    dropScratchWorktreesOf(pids, { repoRoot: root, env: process.env, git })
  }
  const onStop = (signal: NodeJS.Signals) => {
    process.stderr.write(`find-red-culprit: ${signal}: ending ${live.size} test run(s)\n`)
    stopped ??= endRuns([...live.keys()])
      .catch((err: Error) => void process.stderr.write(`find-red-culprit: ${err.message}\n`))
      .then(() => process.exit(128 + constants.signals[signal]))
  }
  const runInProcess = async (run: CommitRun): Promise<Ran> => {
    const child = spawn(process.execPath, [SELF, JSON.stringify({ root, run })], {
      detached: true,
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    const said = Promise.all([once(child, 'close'), text(child.stdout)])
      .then(([[code, signal], out]) => {
        if (code !== 0) throw new Error(signal ?? `exit ${code}`)
        return JSON.parse(out) as Ran
      })
      .catch((err: Error) => lost(run, `its process failed: ${err.message}`))
    const pid = child.pid ?? 0 // 0: it did not start
    live.set(pid, said)
    await said
    // Told to stop, each run gets one signal only: a second one cuts the line to the node before the run there has ended.
    if (!stopped) await endRuns([pid])
    live.delete(pid)
    return stopped ?? said
  }

  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const
  for (const signal of signals) process.on(signal, onStop)
  try {
    if (placementNow().kind === 'remote') return await Promise.all(runs.map(runInProcess))
    const all: Ran[] = []
    for (const run of runs) all.push(await runInProcess(run))
    return all
  } finally {
    for (const signal of signals) process.off(signal, onStop)
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === SELF) {
  const { root, run } = JSON.parse(process.argv[2] ?? '') as { root: string; run: CommitRun }
  const placement = placementNow()
  const ran = placement.kind === 'remote' ? runOnPool(root, run) : runAt(root, run, placement)
  process.stdout.write(JSON.stringify(ran))
}
