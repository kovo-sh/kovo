#!/usr/bin/env node
// @keep-rare: a person runs it when main is red; nothing calls it on its own
/**
 * find-red-culprit: which landing broke main, from one red GitHub run of verify.yml. It only reads: no state, no repair, no
 * branch, no message, and nothing of the merge train. (scripts/ci-auto-heal.mjs, which repairs, does not use it.)
 *
 *   node scripts/find-red-culprit.mts --run <GitHub run id> [--json] [--root <checkout>]
 *
 * It takes the failing test files of the run and runs them on landings since the last green run, on the pool (where it waits
 * for a free node), then on the red head with the suspect taken out (lib/red-culprit-judge.mts says why). A landing is named
 * when the red commit passes without it; that is all it proves. When the same can come from a test case or a deleted file
 * that goes or comes back with it, the landing is only a candidate. For a named landing it also says whether `git revert` of
 * it applies to main now. What else failed in the run is listed as not searched; the job that repeats the other jobs'
 * results only when no other job is red.
 *
 * A step that runs `node --test` itself, without the merge gate's runner, is there for what that runner lacks (Docker, KVM, a
 * browser). Of its failing files the plain Docker suites are run again, for real, and the others are listed with what they
 * need (lib/mac-docker-suites.mts has the rule).
 *
 * Exit: 0 every red job was searched and each failure has an answer, which may be "nobody" with the reason; 75 not so: a job
 * is listed as not searched (a type check, lint or browser test too), a run got no free node or was lost, or GitHub or git
 * gave no answer; 2 wrong use. Ctrl-C ends the test runs first, on the pool too.
 */
import { resolve } from 'node:path'
import { parseArgs, stripVTControlCharacters } from 'node:util'
import { parseArgs as healDefaults } from './lib/ci-heal-args.mts'
import {
  type ExecResult,
  FAILED_CONCLUSIONS,
  isAggregatorJob,
  splitLogLine,
} from './lib/ci-heal-local-verify.mts'
import { classifyFailedLogRead } from './lib/ci-log-readability.mts'
import { redact } from './lib/log-redact.mts'
import { dockerSuites } from './lib/mac-docker-suites.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { GATE_SUMMARY_RE, gateFailFile } from './lib/merge-train-red-lock.mts'
import { NoAnswer, repository, type Revert, type Run } from './lib/red-culprit-git.mts'
import {
  type Answer,
  judge,
  type Landing,
  type Line,
  type Seen,
  short,
} from './lib/red-culprit-judge.mts'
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

/** GitHub's own words for what it stopped: out of time, cancelled, the runner gone. */
const STOPPED_RE = /^##\[error\]The /
/** What the test runner fails on beside test files: a stale quarantine entry, drift, a failed set-up. */
const NO_FILE_RE = /^(?: *STALE |FAIL: )/

/** The browser tier runs on GitHub only, so a landing that broke one of its files is not searched for on the pool. */
const BROWSER_TIER = 'tests/ui/'

const NODE_FAILURES = '✖ failing tests:'
/** A timed-out case counts as cancelled only. */
const NODE_COUNT_RE = /^ℹ (?:fail|cancelled) (\d+)$/
const NODE_FAILURE_RE = /^test at (tests\/[\w./-]+\.test\.[cm]?[jt]sx?):\d+:\d+$/

/**
 * What Node's own reporter says failed in a step: the file of each entry at the end, and how many cases failed. It indents every
 * message, and it ends the step (`bash -e`), so what a test printed of another test run comes before its last count. A test
 * that failed only by its subtests counts and has no entry, and a hook of a suite has an entry and does not count: so the
 * counts alone cannot tell that an entry names no test file (`unplaced`: a case in a helper, say).
 */
function nodeFailures(log: readonly string[]) {
  const lines = log.map(stripVTControlCharacters)
  const counts = lines.findLastIndex(l => l.startsWith('ℹ fail '))
  const end = counts < 0 ? [] : lines.slice(counts)
  const from = end.indexOf(NODE_FAILURES)
  const entries = from < 0 ? [] : end.slice(from)
  // A failing case marked `todo` has an entry too, with another sign: it fails nothing.
  const places = entries.flatMap((l, i) =>
    l.startsWith('test at ') && entries[i + 1]?.startsWith('✖ ')
      ? [NODE_FAILURE_RE.exec(l)?.[1] ?? null]
      : [],
  )
  const files = places.flatMap(f => (f === null || f.split('/').includes('..') ? [] : [f]))
  const failed = end
    .slice(0, from < 0 ? undefined : from)
    .reduce((n, l) => n + Number(NODE_COUNT_RE.exec(l)?.[1] ?? 0), 0)
  return { files, unplaced: places.length - files.length, failed }
}

/** The failing test files of a run (`byNode`: from steps without the gate's runner), and its jobs with a failure beside theirs. */
function failuresOf(runId: string) {
  const jobsJson = ghJson('view', runId, '--json', 'jobs')
  const logRes = gh('view', runId, '--log-failed')
  const read = classifyFailedLogRead({ logRes, jobsJson, maxBytes: MAX_LOG_BYTES })
  if (read.kind === 'unreadable' && (read.reason === 'exit' || read.reason === 'truncated'))
    throw new NoAnswer(`gh run view --log-failed: the log is incomplete (${read.reason})`)
  const said = Map.groupBy(logRes.stdout.split('\n').map(splitLogLine), l => l.job)
  const files = new Set<string>()
  const byNode: { readonly job: string; readonly files: readonly string[] }[] = []
  const notSearched: NotSearched[] = []
  const { jobs } = jobsJson as { jobs: readonly GhPart[] }
  const red = jobs.filter(j => !isFine(j))
  for (const { name: job, conclusion, steps = [] } of red) {
    const failedSteps = steps.filter(s => !isFine(s)).map(s => s.name)
    const lines = said.get(job) ?? []
    const log = lines.map(l => l.msg)
    const named = new Set(log.flatMap(m => gateFailFile(m) ?? []))
    const nodeSteps = [...Map.groupBy(lines, l => l.step)].flatMap(([step, of]) => {
      const own = of.map(l => l.msg)
      if (own.some(m => gateFailFile(m) || GATE_SUMMARY_RE.test(m))) return []
      return [{ step, ...nodeFailures(own) }]
    })
    const nodeFiles = nodeSteps.flatMap(s => s.files)
    const failingTests = [...named, ...nodeFiles]
    if (red.length > 1 && isAggregatorJob({ failingTests, failedSteps })) continue
    if (nodeFiles.length > 0) byNode.push({ job, files: [...new Set(nodeFiles)].sort() })
    const inBrowser = [...named].filter(f => f.startsWith(BROWSER_TIER))
    for (const f of named) if (!f.startsWith(BROWSER_TIER)) files.add(f)
    if (inBrowser.length > 0)
      notSearched.push({ job, why: `browser tests run on GitHub only: ${inBrowser.join(', ')}` })
    const failed = log.reduce((n, m) => n + Number(GATE_SUMMARY_RE.exec(m)?.[1] ?? 0), 0)
    const unnamed = nodeSteps.find(s => s.files.length < s.failed)
    const unplaced = nodeSteps.reduce((n, s) => n + s.unplaced, 0)
    const namingSteps = new Set([
      ...lines.filter(l => gateFailFile(l.msg)).map(l => l.step),
      ...nodeSteps.filter(s => s.files.length > 0).map(s => s.step),
    ])
    const others = log.filter(m => STOPPED_RE.test(m) || NO_FILE_RE.test(m))
    const why =
      conclusion !== 'failure'
        ? `has no result (${conclusion})`
        : log.length === 0
          ? 'GitHub has no log of it'
          : others.length > 0
            ? `also failed: ${redact(others.map(m => m.replace('##[error]', '').trim()).join('; '))}`
            : named.size < failed
              ? `names only ${named.size} of its ${failed} failed files`
              : unnamed
                ? `names the file of only ${unnamed.files.length} of its ${unnamed.failed} failed tests`
                : unplaced > 0
                  ? `names no test file for ${unplaced} of its failures`
                  : namingSteps.size < Math.max(1, failedSteps.length)
                    ? `${failingTests.length > 0 ? 'has a failed step that ' : ''}names no test file`
                    : null
    if (why !== null) notSearched.push({ job, why })
  }
  return { files, byNode, notSearched }
}

/** Of the files that failed without the gate's runner: the plain Docker suites, and per job why the others are not run. */
function dockerSuitesOf(
  byNode: ReturnType<typeof failuresOf>['byNode'],
  root: string,
  head: string,
) {
  const suites = new Set<string>()
  if (byNode.length === 0) return { suites, left: [] }
  let tagged: ReturnType<typeof dockerSuites>
  try {
    tagged = dockerSuites(root, [head])
  } catch (err) {
    throw new NoAnswer((err as Error).message)
  }
  const left = byNode.flatMap(({ job, files }): NotSearched[] => {
    const why = files.flatMap(file => {
      const suite = tagged.get(file)
      if (suite?.needs.size === 0) suites.add(file)
      else
        return [`${file} (${suite ? `needs ${[...suite.needs].join(' and ')}` : 'no image tag'})`]
      return []
    })
    return why.length > 0 ? [{ job, why: `no plain Docker suite: ${why.join(', ')}` }] : []
  })
  return { suites, left }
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

/** What a named landing is named for. */
const PROVEN = 'the red commit passes without it'
type NameOn = (sha: string) => string | null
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
  isDocker: (file: string) => boolean,
  line: Line,
  nameOn: (file: string) => NameOn,
  doubtOf: (landing: Landing, on: NameOn) => string | null,
): Promise<readonly Found[]> {
  // The line's own commits first, in order: so the runs are shown.
  const points = [line.base, ...line.landings.map(l => l.sha)]
  const open = files.map(file => ({
    file,
    on: nameOn(file),
    seen: new Map<string, Seen[]>(points.map(sha => [sha, []])),
  }))
  const answerOf = (answer: Answer, on: NameOn): Answer => {
    const doubt = answer.kind === 'named' && doubtOf(answer.landing, on)
    if (!doubt) return answer
    const { sha, subject } = answer.landing
    const reason = `cannot be told: one candidate is ${short(sha)} (${subject}): ${PROVEN}, but ${doubt}`
    return { kind: 'nobody', reason }
  }
  const note = (seen: Map<string, Seen[]>, sha: string, s: Seen) =>
    seen.set(sha, [...(seen.get(sha) ?? []), s])
  for (;;) {
    const steps = open.map(f => ({ ...f, step: judge(line, sha => f.seen.get(sha) ?? []) }))
    const asks = steps.flatMap(({ file, step, on, seen }) =>
      step.kind !== 'ask'
        ? []
        : [...Map.groupBy(step.shas, sha => sha)].flatMap(([sha, times]) =>
            times.map((_, nth) => ({ sha, nth, name: on(sha), seen, docker: isDocker(file) })),
          ),
    )
    if (asks.length === 0)
      return steps.map(({ file, on, seen, step }) => ({
        ...{ file, seen },
        answer: answerOf(step as Answer, on),
      }))
    for (const { sha, name, seen } of asks) if (name === null) note(seen, sha, { kind: 'absent' })
    // One run per commit for all files that ask for it; the second and third time each have their own, and so has a Docker suite.
    const shared = [
      ...Map.groupBy(
        asks.filter(a => a.name !== null),
        a => `${a.sha} ${a.nth} ${a.docker ? a.name : ''}`,
      ).values(),
    ]
    const runs = shared.map((of): CommitRun => {
      const { sha, docker, name } = of[0]!
      return docker
        ? { kind: 'docker', sha, suite: name! }
        : { kind: 'gate', sha, files: of.map(a => a.name!) }
    })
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
  const failures = failuresOf(runId)
  const { git, isAncestor, landings, nameOn, doubtOf, revertOn } = repository(defaultExec, root)
  const fetched = defaultExec('git', ['-C', root, 'fetch', '--quiet', 'origin', branch], {
    timeout: REMOTE_EXEC_TIMEOUT_MS,
  })
  if (fetched.code !== 0) throw new NoAnswer(`git fetch: ${redact(fetched.stderr?.trim() ?? '')}`)
  const main = git('rev-parse', '--verify', `origin/${branch}^{commit}`)
  const { suites, left } = dockerSuitesOf(failures.byNode, root, red.headSha)
  const files = [...new Set([...failures.files, ...suites])].sort()
  const notSearched = [...failures.notSearched, ...left]
  const green = lastGreenBefore(red, sha => isAncestor(sha, red.headSha))
  const line = green && landings(green.headSha, red.headSha)
  const found =
    green && line
      ? await search(
          ...([root, files, (f: string) => suites.has(f), line] as const),
          f => nameOn(f, green.headSha, red.headSha),
          (landing, on) => doubtOf(red.headSha, landing, on),
        )
      : files.map((file): Found => {
          const reason = 'cannot be told: no green run before this one is known'
          return { file, seen: new Map(), answer: { kind: 'nobody', reason } }
        })

  const reverts = new Map<string, Revert>()
  const answers = found.map(({ file, answer, seen }) => {
    const runs = [...seen].flatMap(([commit, all]) =>
      all.length > 0 ? [{ commit, seen: all }] : [],
    )
    if (answer.kind !== 'named') return { file, ...answer, runs }
    const { landing, branches } = answer
    const { sha: commit, parent, subject } = landing
    if (!reverts.has(commit)) reverts.set(commit, revertOn(main, landing))
    const revert = reverts.get(commit)!
    const who = { commit, parent, subject, branches }
    return { file, kind: answer.kind, proven: PROVEN, ...who, revert, runs }
  })
  const isOpen = (a: { kind: Answer['kind'] }) => a.kind === 'open'
  const isDone = answers.length > 0 && notSearched.length === 0 && !answers.some(isOpen)
  const report = {
    run: { id: runId, url: red.url, headSha: red.headSha },
    lastGreen: green && { id: `${green.databaseId}`, headSha: green.headSha },
    landings:
      line?.landings.map(({ sha, branch, subject }) => ({ commit: sha, branch, subject })) ?? [],
    main,
    files: answers,
    notSearched,
  }
  return { report, code: isDone ? 0 : INFRA_FAULT_EXIT }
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
  const header = ['FAILED', 'THE RED COMMIT PASSES WITHOUT', `REVERT ON MAIN NOW (${short(main)})`]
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
