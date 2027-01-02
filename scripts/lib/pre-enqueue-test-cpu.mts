/**
 * The pre-queue check refuses a test file that the branch adds or changes and that needs more processor time than a test
 * file may use (`FILE_LIMIT_MS` in run-fast-tests.sh, in every row of its report: there is no second number here). The
 * merge check stops such a file, but only on a machine that is busy enough, and then takes the whole group down with it.
 *
 * Refused is a file of which all of this is true:
 *   - the merged tree holds another content of it than main (a file that was only moved is not changed);
 *   - its run in the check was above the limit, and a second run, alone, is too;
 *   - main has no such file, main's version is not above the limit, or the branch made it slower: both runs took more
 *     than main's version, which runs alone in a checkout of main on the same machine. So a repair that is not enough lands.
 * A time that is missing, or that of a run which did not pass, refuses nothing: the file gets a line that says so.
 *
 * The time (`cpuMs`, fast-test-cpu-preload.mts and fast-test-runner-driver.mts) is user plus system time of the test
 * process and of every child it waited for, each with the children that one waited for, on Linux and on macOS. A nested
 * `node --test` and its files are therefore in it. Not in it: a child that still runs when the file ends, and one whose
 * parent ended without waiting for it. Such a file shows less than it used, so this can miss one but never adds time.
 */
import type { SpawnSyncReturns } from 'node:child_process'
import type { Git } from './fork-diff.mts'
import { preEnqueueCommand, type RunnerRow, runTestAlone } from './gate-batch-dispatch.mts'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { slowTestsField, TEST_TOO_SLOW } from './pre-enqueue-slow-tests.mts'
import { bundleMissingFor } from './production-bundle.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

/** How much processor time the file of `row` may use; null: it is not judged. */
export type CpuLimitOf = (row: RunnerRow) => number | null
/** The limit the runner itself reports: null for a browser suite. */
export const runnerCpuLimit: CpuLimitOf = row =>
  typeof row.cpuLimitMs === 'number' ? row.cpuLimitMs : null
/** For a run that is no pre-queue check: a landing's or a coding session's test files on a tests-only machine. */
export const noCpuLimit: CpuLimitOf = () => null
/** `tree --test-only`: this shard belongs to a pre-queue check, which judges its files with `runnerCpuLimit`. */
export const JUDGE_CPU_FLAG = '--judge-cpu'

/** What the processor times of one run say. */
export interface CpuVerdict {
  /** Refused file -> the line that says why. */
  readonly tooSlow: ReadonlyMap<string, string>
  /** File -> why it could not be judged. */
  readonly unjudged: ReadonlyMap<string, string>
}

type CpuTime =
  | { readonly kind: 'measured'; readonly ms: number }
  | { readonly kind: 'unknown'; readonly why: string }
const unknown = (why: string): CpuTime => ({ kind: 'unknown', why })

function timeOf(row: RunnerRow | null): CpuTime {
  if (!row) return unknown('the runner gave no result')
  if (typeof row.cpuMs !== 'number')
    return unknown('none reported: killed, a stored pass, or not readable on that machine')
  return row.ok ? { kind: 'measured', ms: row.cpuMs } : unknown('the run did not pass')
}

/** Changed file -> its path on main, null when main has none. */
function changedFromMain(git: Git, wt: string, main: string): Map<string, string | null> | null {
  const diff = git(wt, ['diff', '--name-status', '--find-renames', '-z', main, 'HEAD'])
  if (diff.code !== 0) return null
  const changed = new Map<string, string | null>()
  const fields = diff.stdout.split('\0')
  for (let i = 0; fields[i];) {
    const status = fields[i++]!
    const from = fields[i++]!
    if (status.startsWith('R')) {
      const to = fields[i++]!
      if (status !== 'R100') changed.set(to, from)
    } else changed.set(from, status === 'A' ? null : from)
  }
  return changed
}

const sec = (ms: number): string => `${(ms / 1000).toFixed(1)}s`

/** Judge the files of `rows`, the report of the run that just ended in `wt`, a checkout of the merged commit. */
export function judgeTestCpu(o: {
  readonly wt: string
  readonly main: string
  readonly rows: readonly RunnerRow[]
  readonly limitOf: CpuLimitOf
  readonly git: Git
  readonly env: NodeJS.ProcessEnv
  readonly spawn: (
    cmd: string,
    args: string[],
    opts: Record<string, unknown>,
  ) => SpawnSyncReturns<string>
}): CpuVerdict {
  const { wt, main, git, env } = o
  const tooSlow = new Map<string, string>()
  const unjudged = new Map<string, string>()
  const asked = o.rows.flatMap(row => {
    const limitMs = o.limitOf(row)
    const over = typeof row.cpuMs !== 'number' || (limitMs !== null && row.cpuMs > limitMs)
    return limitMs !== null && over ? [{ file: row.file, limitMs, inCheck: timeOf(row) }] : []
  })
  const changed = asked.length ? changedFromMain(git, wt, main) : new Map<string, string | null>()
  const alone = (root: string, file: string): CpuTime =>
    timeOf(runTestAlone(root, file, preEnqueueCommand(root, env, o.spawn)))
  const onMain = (file: string): CpuTime => {
    const at = { repoRoot: wt, sha: main, env, git, prefix: 'kovo-main-test-cpu-' }
    // Without the bundle such a file skips cases, and would look faster than it is.
    const time = withScratchWorktree(at, root =>
      bundleMissingFor(root, [file]) ? unknown('it needs a production bundle') : alone(root, file),
    )
    return 'failed' in time ? unknown(formatWorktreeAddFailure(time)) : time
  }
  for (const { file, limitMs, inCheck } of asked) {
    if (changed === null) {
      unjudged.set(file, 'git cannot tell whether the branch changed it')
      continue
    }
    const mainPath = changed.get(file)
    if (mainPath === undefined) continue
    if (inCheck.kind === 'unknown') {
      unjudged.set(file, inCheck.why)
      continue
    }
    const again = alone(wt, file)
    if (again.kind === 'unknown') {
      unjudged.set(file, `its run alone: ${again.why}`)
      continue
    }
    if (again.ms <= limitMs) continue
    const before = mainPath === null ? null : onMain(mainPath)
    if (before?.kind === 'unknown') {
      unjudged.set(file, `main's version: ${before.why}`)
      continue
    }
    if (before && before.ms > limitMs && Math.min(inCheck.ms, again.ms) <= before.ms) continue
    const onMainToo = before ? ` main=${sec(before.ms)}` : ''
    tooSlow.set(
      file,
      `${TEST_TOO_SLOW} file=${file} check=${sec(inCheck.ms)} alone=${sec(again.ms)} limit=${sec(limitMs)}${onMainToo} ` +
        'Too much processor time: make it faster or split it.',
    )
  }
  return { tooSlow, unjudged }
}

/**
 * `result`, the verdict of the run with the report `rows`, with what `cpu` found: a refusal is a failed `fast-test` file
 * like any other. The branch changed it, so no flake re-run of a failed file (kovo-dispatch-auto-merge.mts) lifts it.
 */
export function withCpuVerdict(
  result: PreEnqueueResult,
  rows: readonly RunnerRow[],
  { tooSlow, unjudged }: CpuVerdict,
): PreEnqueueResult {
  if (!tooSlow.size && !unjudged.size) return result
  const { slowTests: _warned, ...bare } = result
  // A refused file gets no warning as well.
  const kept = rows.filter(r => !tooSlow.has(r.file))
  const told = slowTestsField(kept.map(r => ({ ...r, unjudged: unjudged.get(r.file) })))
  const noted = { ...bare, ...told }
  if (!tooSlow.size || (!noted.ok && noted.reason !== 'fast-test')) return noted
  const suites = noted.suites?.map(s => {
    const reason = tooSlow.get(s.file)
    return reason === undefined ? s : { ...s, ok: false, skippedNames: null, reason }
  })
  const given = suites ? { suites } : {}
  const lines = [...tooSlow.values()]
  // Beside a failing test, which leads; the lines stay in the detail.
  if (!noted.ok) {
    const failedFiles = [...new Set([...noted.failedFiles, ...tooSlow.keys()])].sort()
    return { ...noted, ...given, failedFiles, detail: [noted.detail, ...lines].join('\n') }
  }
  const { ok: _ok, tsc: _tsc, ran: _ran, skipped: _skipped, ...stats } = noted
  return {
    ...{ ok: false, reason: 'fast-test', ...stats, ...given },
    ...{ detail: lines.join('\n'), failedFiles: [...tooSlow.keys()], firstError: lines[0]! },
  }
}
