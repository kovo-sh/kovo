#!/usr/bin/env node
/**
 * find-red-culprit: run test files on commits through the merge gate's runner, where ci-auto-heal puts its re-runs
 * (ci-heal-local-verify.mts): on this host one commit after the other, or on the pool all at once, each in a process of its
 * own with its own node and lease. A commit that gets no node waits until one of the others is done.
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
  healVerifyPlacement,
  onPinnedNode,
  parseGateReport,
  PREFER_MISE_NODE,
  withHealRunner,
} from './ci-heal-local-verify.mts'
import { verdictExits } from './merge-infra-verdict.mts'
import type { Seen } from './red-culprit-judge.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

const { defaultExec, REMOTE_EXEC_TIMEOUT_MS } = (await import(
  new URL('../ci-auto-heal.mjs', import.meta.url).href
)) as { defaultExec: Exec; REMOTE_EXEC_TIMEOUT_MS: number }

export interface CommitRun {
  readonly sha: string
  readonly files: readonly string[]
}
/** What a run said of each of its files, in their order. */
type Ran =
  | { readonly kind: 'ran'; readonly seen: readonly Seen[] }
  | { readonly kind: 'unplaced'; readonly why: string }

const SELF = fileURLToPath(import.meta.url)
const MAX_BUFFER_BYTES = 64 * 1024 * 1024

const allOf = ({ files }: CommitRun, seen: Seen): Ran => ({
  kind: 'ran',
  seen: files.map(() => seen),
})
const lost = (run: CommitRun, why: string): Ran => allOf(run, { kind: 'lost', why })

/** A file failed when the report lists it as failed; it passed only with a passing case. */
function readRun(run: CommitRun, r: ExecResult): Ran {
  const ended = execVerdict(r, 'the gate run', verdictExits({ 0: 0, 1: 1 }))
  if (ended.kind === 'inconclusive' && ended.fault !== 'no_verdict') return lost(run, ended.detail)
  const report = ended.kind === 'conclusive' ? parseGateReport(r.stdout) : null
  if (report === null)
    return allOf(run, { kind: 'untold', why: `the runner ended with exit ${r.code} and no report` })
  const failed = new Set((report.failedFiles ?? []).map(f => f.file))
  const seenOf = (file: string): Seen => {
    const row = report.files?.find(f => f.file === file)
    if (failed.has(file)) return { kind: 'fail' }
    if (!row) return { kind: 'untold', why: 'the runner did not run it' }
    return row.ok && row.pass > 0
      ? { kind: 'pass' }
      : { kind: 'untold', why: `none of its ${row.tests} cases passed or failed` }
  }
  return { kind: 'ran', seen: run.files.map(seenOf) }
}

const placementNow = () => healVerifyPlacement(process.env, REMOTE_EXEC_TIMEOUT_MS)

function runHere(root: string, run: CommitRun): Ran {
  const placement = placementNow()
  if (placement.kind === 'unplaced') return { kind: 'unplaced', why: placement.reason }
  const files = run.files.flatMap(f => ['--file', f])
  const argv = onPinnedNode(
    ['bash', ...GATE_RUNNER, '--json', ...files],
    PREFER_MISE_NODE[placement.kind],
  )
  const ctx = { exec: defaultExec, root, headSha: run.sha, placement }
  const at = (cwd: string) =>
    withHealRunner(ctx, go => ({ out: go(argv, cwd, CI_ONLY_RERUN_TIMEOUT_MS) }))
  const git = (cwd: string, args: string[]) => defaultExec('git', ['-C', cwd, ...args])
  const scratch = { repoRoot: root, sha: run.sha, env: process.env, git, prefix: 'red-culprit-' }
  const r = placement.kind === 'remote' ? at(root) : withScratchWorktree(scratch, at)
  if ('failed' in r) return lost(run, `no checkout: ${r.stderr}`)
  return 'unplaced' in r.out ? { kind: 'unplaced', why: r.out.unplaced } : readRun(run, r.out)
}

async function runInProcess(root: string, run: CommitRun): Promise<Ran> {
  try {
    const argv = [SELF, JSON.stringify({ root, run })]
    const r = await promisify(execFile)(process.execPath, argv, { maxBuffer: MAX_BUFFER_BYTES })
    process.stderr.write(r.stderr)
    return JSON.parse(r.stdout) as Ran
  } catch (err) {
    return lost(run, `its process failed: ${(err as Error).message.slice(-400)}`)
  }
}

/** One answer per run, in order. A run that no node took is `lost`, and the results of the others stand. */
export async function probeCommits(
  root: string,
  runs: readonly CommitRun[],
): Promise<readonly (readonly Seen[])[]> {
  const results = new Map<CommitRun, Ran>()
  if (placementNow().kind === 'local') for (const run of runs) results.set(run, runHere(root, run))
  for (let waiting = runs.filter(r => !results.has(r)); waiting.length > 0;) {
    const round = await Promise.all(waiting.map(run => runInProcess(root, run)))
    waiting.forEach((run, i) => results.set(run, round[i]!))
    const without = waiting.filter(run => results.get(run)!.kind === 'unplaced')
    if (without.length === waiting.length) break // nobody got a node, and nobody is left to free one
    waiting = without
  }
  return runs.map(run => {
    const r = results.get(run)!
    return r.kind === 'ran'
      ? r.seen
      : run.files.map(() => ({ kind: 'lost', why: `no free node: ${r.why}` }))
  })
}

if (process.argv[1] && realpathSync(process.argv[1]) === SELF) {
  const { root, run } = JSON.parse(process.argv[2] ?? '') as { root: string; run: CommitRun }
  process.stdout.write(JSON.stringify(runHere(root, run)))
}
