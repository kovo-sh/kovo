#!/usr/bin/env node
// @keep-rare: a person runs it when main is red; nothing calls it on its own
/**
 * find-red-culprit: which landing broke main, from one red GitHub run of verify.yml. It only reads: no state, no repair, no
 * branch, no message, and nothing of the merge train. (scripts/ci-auto-heal.mjs, which repairs, does not use it.)
 *
 *   node scripts/find-red-culprit.mts --run <GitHub run id> [--json] [--root <checkout>]
 *
 * It takes the failing test files of the run and runs them on every landing since the last green run, on the pool (where
 * ci-auto-heal runs its own re-runs), then on the red head with the suspect taken out (lib/red-culprit-judge.mts says why).
 * For a named landing it also says whether `git revert` of it applies to main now. Failing jobs that name no test file
 * (typecheck, lint) or have no result (cancelled, out of time) are listed as not searched; the job that only repeats the other
 * jobs' results is left out.
 *
 * Exit: 0 every file has an answer, which may be "nobody" with the reason; 75 not every file has one: a run got no free
 * node or was lost, a job has no result or no log, or GitHub or git gave no answer: ask again; 2 wrong use.
 */
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { parseArgs as healDefaults } from './lib/ci-heal-args.mts'
import {
  type ExecResult,
  FAILED_CONCLUSIONS,
  isAggregatorJob,
  splitLogLine,
} from './lib/ci-heal-local-verify.mts'
import { classifyFailedLogRead } from './lib/ci-log-readability.mts'
import { redact } from './lib/log-redact.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { GATE_SUMMARY_RE, gateFailFile } from './lib/merge-train-red-lock.mts'
import { NoAnswer, repository, type Revert, type Run } from './lib/red-culprit-git.mts'
import { type Answer, judge, type Line, type Seen, short } from './lib/red-culprit-judge.mts'
import { type CommitRun, probeCommits } from './lib/red-culprit-probe.mts'

const { defaultExec, MAX_LOG_BYTES, REMOTE_EXEC_TIMEOUT_MS } = (await import(
  new URL('./ci-auto-heal.mjs', import.meta.url).href
)) as {
  defaultExec: (...args: Parameters<Run>) => ExecResult & { bufferExceeded: boolean }
  MAX_LOG_BYTES: number
  REMOTE_EXEC_TIMEOUT_MS: number
}

const USAGE =
  'Usage: node scripts/find-red-culprit.mts --run <GitHub run id> [--json] [--root <checkout>]'
const USAGE_EXIT = 2
class WrongUse extends Error {}

const { repo, branch, root: ownCheckout } = healDefaults([])

interface GhRun {
  readonly databaseId: number
  readonly headSha: string
  readonly headBranch: string
  readonly conclusion: string
  readonly createdAt: string
  readonly url: string
}
const RUN_FIELDS = 'databaseId,headSha,headBranch,conclusion,createdAt,url'

const gh = (what: 'view' | 'list', ...args: string[]) =>
  defaultExec(process.env.KOVO_GH_BIN || 'gh', ['run', what, '--repo', repo, ...args], {
    timeout: REMOTE_EXEC_TIMEOUT_MS,
  })
function ghJson(...args: Parameters<typeof gh>): unknown {
  const r = gh(...args)
  const why = redact(r.stderr?.trim().split('\n')[0] || `exit ${r.code}`)
  if (r.code !== 0 && why.includes('HTTP 404'))
    throw new WrongUse(`GitHub knows no such run: ${why}`)
  if (r.code !== 0) throw new NoAnswer(`gh run ${args[0]}: ${why}`)
  try {
    return JSON.parse(r.stdout)
  } catch (err) {
    throw new NoAnswer(`gh run ${args[0]}: ${(err as Error).message}`)
  }
}

interface NotSearched {
  readonly job: string
  readonly why: string
}
interface GhPart {
  readonly name: string
  readonly conclusion: string
  readonly steps?: readonly GhPart[]
}
/** Of the others only `failure` is a result; any other conclusion, also one that GitHub adds later, is none. */
const isFine = ({ conclusion }: GhPart) => conclusion === 'success' || conclusion === 'skipped'

/** The failing test files of a run, and its jobs that do not name all of theirs. */
function failuresOf(runId: string) {
  const jobsJson = ghJson('view', runId, '--json', 'jobs')
  const logRes = gh('view', runId, '--log-failed')
  const read = classifyFailedLogRead({ logRes, jobsJson, maxBytes: MAX_LOG_BYTES })
  if (read.kind === 'unreadable' && (read.reason === 'exit' || read.reason === 'truncated'))
    throw new NoAnswer(`gh run view --log-failed: the log is incomplete (${read.reason})`)
  const said = Map.groupBy(logRes.stdout.split('\n').map(splitLogLine), l => l.job)
  const files = new Set<string>()
  const notSearched: NotSearched[] = []
  const { jobs } = jobsJson as { jobs: readonly GhPart[] }
  let isPartial = false
  for (const { name: job, conclusion, steps = [] } of jobs.filter(j => !isFine(j))) {
    const failedSteps = steps.filter(s => !isFine(s)).map(s => s.name)
    const log = said.get(job)?.map(l => l.msg) ?? []
    const named = new Set(log.flatMap(m => gateFailFile(m) ?? []))
    if (isAggregatorJob({ failingTests: [...named], failedSteps })) continue
    for (const f of named) files.add(f)
    const failed = log.reduce((n, m) => n + Number(GATE_SUMMARY_RE.exec(m)?.[1] ?? 0), 0)
    const hasResult = conclusion === 'failure'
    isPartial ||= !hasResult || log.length === 0
    if (!hasResult) notSearched.push({ job, why: `has no result (${conclusion})` })
    else if (log.length === 0) notSearched.push({ job, why: 'GitHub has no log of it' })
    else if (named.size === 0) notSearched.push({ job, why: 'names no test file' })
    else if (named.size < failed)
      notSearched.push({ job, why: `names only ${named.size} of its ${failed} failed files` })
  }
  return { files: [...files].sort(), notSearched, isPartial }
}

function redRun(runId: string): GhRun {
  const run = ghJson('view', runId, '--json', RUN_FIELDS) as GhRun
  if (run.headBranch !== branch) throw new WrongUse(`run ${runId} is not a run of ${branch}`)
  if (!FAILED_CONCLUSIONS.has(run.conclusion)) throw new WrongUse(`run ${runId} is not red`)
  return run
}

/** The newest green run that was started before `red`, on a commit the red head contains. */
function lastGreenBefore(red: GhRun, isBelowRed: (sha: string) => boolean): GhRun | null {
  const list = ['--workflow', 'verify.yml', '--branch', branch, '--event', 'push']
  const before = ['--status', 'success', '--created', `<=${red.createdAt}`]
  const runs = ghJson('list', ...list, ...before, '--json', RUN_FIELDS) as GhRun[]
  return (
    runs
      .filter(r => r.conclusion === 'success' && r.createdAt < red.createdAt)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .find(r => r.headSha !== red.headSha && isBelowRed(r.headSha)) ?? null
  )
}

type SeenOn = ReadonlyMap<string, readonly Seen[]>
interface Found {
  readonly file: string
  readonly answer: Answer
  readonly seen: SeenOn
}

/** Judge every file, run what is still asked for, and again, until no file asks for more. */
async function search(
  root: string,
  files: readonly string[],
  line: Line,
  nameOn: (file: string) => (sha: string) => string | null,
): Promise<readonly Found[]> {
  const open = files.map(file => ({ file, on: nameOn(file), seen: new Map<string, Seen[]>() }))
  const note = (seen: Map<string, Seen[]>, sha: string, s: Seen) =>
    seen.set(sha, [...(seen.get(sha) ?? []), s])
  for (;;) {
    const steps = open.map(f => ({ ...f, step: judge(line, sha => f.seen.get(sha) ?? []) }))
    const asks = steps.flatMap(({ step, on, seen }) =>
      step.kind !== 'ask'
        ? []
        : [...Map.groupBy(step.shas, sha => sha)].flatMap(([sha, times]) =>
            times.map((_, nth) => ({ sha, nth, name: on(sha), seen })),
          ),
    )
    if (asks.length === 0)
      return steps.map(({ file, seen, step }) => ({ file, seen, answer: step as Answer }))
    for (const { sha, name, seen } of asks) if (name === null) note(seen, sha, { kind: 'absent' })
    // One run per commit for all files that ask for it; the second and third time each have their own.
    const shared = [
      ...Map.groupBy(
        asks.filter(a => a.name !== null),
        a => `${a.sha} ${a.nth}`,
      ).values(),
    ]
    const runs = shared.map((of): CommitRun => ({ sha: of[0]!.sha, files: of.map(a => a.name!) }))
    if (runs.length > 0) process.stderr.write(`find-red-culprit: ${runs.length} test run(s)\n`)
    const results = await probeCommits(root, runs)
    shared.forEach((of, i) => of.forEach((a, n) => note(a.seen, a.sha, results[i]![n]!)))
  }
}

const REVERT = (r: Revert): string =>
  r.kind === 'clean'
    ? 'applies cleanly'
    : r.kind === 'conflict'
      ? `conflicts in ${r.files.join(', ')}`
      : 'nothing of it is left'

function table(rows: readonly (readonly string[])[]): string[] {
  const widths = rows[0]!.map((_, i) => Math.max(...rows.map(r => r[i]!.length)))
  return rows.map(r =>
    r
      .map((cell, i) => cell.padEnd(widths[i]!))
      .join('   ')
      .trimEnd(),
  )
}

async function find(runId: string, root: string) {
  const red = redRun(runId)
  const { files, notSearched, isPartial } = failuresOf(runId)
  const { git, isAncestor, landings, nameOn, revertOn } = repository(defaultExec, root)
  const fetched = defaultExec('git', ['-C', root, 'fetch', '--quiet', 'origin', branch], {
    timeout: REMOTE_EXEC_TIMEOUT_MS,
  })
  if (fetched.code !== 0) throw new NoAnswer(`git fetch: ${redact(fetched.stderr?.trim() ?? '')}`)
  const main = git('rev-parse', '--verify', `origin/${branch}^{commit}`)
  const green = lastGreenBefore(red, sha => isAncestor(sha, red.headSha))
  const line = green && landings(green.headSha, red.headSha)
  const found =
    green && line
      ? await search(root, files, line, f => nameOn(f, green.headSha, red.headSha))
      : files.map((file): Found => {
          const reason = 'cannot be told: no green run before this one is known'
          return { file, seen: new Map(), answer: { kind: 'nobody', reason } }
        })

  const reverts = new Map<string, Revert>()
  const answers = found.map(({ file, answer, seen }) => {
    const runs = [...seen].map(([commit, all]) => ({ commit, seen: all }))
    if (answer.kind !== 'named') return { file, ...answer, runs }
    const { landing, branches } = answer
    const { sha: commit, parent, subject } = landing
    if (!reverts.has(commit)) reverts.set(commit, revertOn(main, landing))
    const revert = reverts.get(commit)!
    return { file, kind: answer.kind, commit, parent, subject, branches, revert, runs }
  })
  const isOpen = isPartial || answers.some(a => a.kind === 'open')
  const report = {
    run: { id: runId, url: red.url, headSha: red.headSha },
    lastGreen: green && { id: `${green.databaseId}`, headSha: green.headSha },
    landings:
      line?.landings.map(({ sha, branch, subject }) => ({ commit: sha, branch, subject })) ?? [],
    main,
    files: answers,
    notSearched,
  }
  return { report, code: isOpen ? INFRA_FAULT_EXIT : 0 }
}
type Report = Awaited<ReturnType<typeof find>>['report']

function text({ run, lastGreen, landings, main, files, notSearched }: Report): string {
  const since = lastGreen
    ? `${landings.length} landing(s) since the green run ${lastGreen.id} at ${short(lastGreen.headSha)}`
    : 'no green run before it is known'
  const rows = files.map(f => {
    if (f.kind === 'nobody') return [f.file, `nobody: ${f.reason}`, '']
    if (f.kind === 'open') return [f.file, `still open: ${f.reason}`, '']
    const who = f.branches.length > 0 ? f.branches.join(' + ') : `"${f.subject}"`
    return [f.file, `${who}, commit ${short(f.commit)}`, REVERT(f.revert)]
  })
  const jobs = notSearched.map(({ job, why }) => [`job ${job}`, `not searched: ${why}`, ''])
  const header = ['FAILED', 'BROKEN BY', `REVERT ON MAIN NOW (${short(main)})`]
  const unfinished = files
    .filter(f => f.kind === 'open')
    .flatMap(f =>
      f.runs.map(r => `  ${f.file} on ${short(r.commit)}: ${r.seen.map(said).join(', ')}`),
    )
  return [
    `Run ${run.id} is red at ${short(run.headSha)}; ${since}.`,
    ...table([header, ...rows, ...jobs]),
    ...(unfinished.length > 0 ? ['Runs so far:', ...unfinished] : []),
    '',
  ].join('\n')
}
const said = (s: Seen): string => ('why' in s ? `${s.kind} (${s.why})` : s.kind)

async function main(argv: readonly string[]): Promise<number> {
  let isJson = argv.includes('--json')
  try {
    const { run, json, root } = readArgs(argv)
    isJson = json
    const { report, code } = await find(run, root)
    process.stdout.write(isJson ? `${JSON.stringify(report)}\n` : text(report))
    return code
  } catch (err) {
    if (!(err instanceof NoAnswer || err instanceof WrongUse)) throw err
    const code = err instanceof WrongUse ? USAGE_EXIT : INFRA_FAULT_EXIT
    process.stderr.write(
      `find-red-culprit: ${err.message}\n${code === USAGE_EXIT ? `${USAGE}\n` : ''}`,
    )
    if (isJson) process.stdout.write(`${JSON.stringify({ error: err.message })}\n`)
    return code
  }
}

function readArgs(argv: readonly string[]) {
  const options = {
    run: { type: 'string' },
    json: { type: 'boolean', default: false },
    root: { type: 'string', default: ownCheckout },
  } as const
  let values
  try {
    ;({ values } = parseArgs({ args: [...argv], options }))
  } catch (err) {
    throw new WrongUse((err as Error).message)
  }
  const { run, json, root } = values
  if (!run || !/^\d+$/.test(run)) throw new WrongUse('--run needs the number of a GitHub run')
  return { run, json, root: resolve(root) }
}

process.exitCode = await main(process.argv.slice(2))
