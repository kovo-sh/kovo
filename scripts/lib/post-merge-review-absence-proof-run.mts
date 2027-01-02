/**
 * Runs test files on one commit, in a fresh checkout on a pool machine (post-job-remote-offload.mts,
 * `pool-scheduler.mjs remote-exec`), and reads what each single test did: for an absence proof, and for a review that
 * proves its bugs (prove-review.mts).
 *
 * Each file runs in its own `node --test`, so a test belongs to the file this host asked for. The reporter travels in
 * the command: the commit can be older than this module.
 */
import { framedRemoteArgv, unframe } from './heavy-script-offload.mts'
import { newPoolJobId } from './pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import { type WaitClock, wallClock } from './post-job-placement.mts'
import {
  runOnPoolNodeAtRef,
  type SchedulerSpawn,
  spawnPoolScheduler,
} from './post-job-remote-offload.mts'
import { NoAbsenceProofError } from './post-merge-review-absence-proof-record.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './pre-enqueue-remote-budget.mts'
import { shellQuote } from './shell-quote.mts'

const OUTCOMES = ['passed', 'failed', 'skipped', 'todo', 'cancelled'] as const
type TestOutcome = (typeof OUTCOMES)[number]

/** What the tests did on one commit. */
export interface TreeRun {
  /** Each test by `<file> > <name> > <name of a test in it>`; a name used twice has two outcomes. */
  readonly tests: ReadonlyMap<string, readonly TestOutcome[]>
  /** The files that did not load or broke outside a test: none of their tests counts as run. */
  readonly broken: readonly string[]
}
export type RunTests = (commit: string, files: readonly string[]) => TreeRun

/**
 * One JSON line per test, in the words of node:test's own summary. A skip without a reason is `skip: ''`, and the three
 * failure types are the ones node counts as cancelled.
 */
const REPORTER = `export default async function* (events) {
  const cancelled = ['cancelledByParent', 'testAborted', 'testTimeoutFailure']
  const path = []
  for await (const { type, data } of events) {
    if (type === 'test:start') path.splice(data.nesting, Infinity, data.name)
    if ((type !== 'test:pass' && type !== 'test:fail') || data.details.type === 'suite') continue
    const outcome =
      data.skip !== undefined ? 'skipped'
      : data.todo !== undefined ? 'todo'
      : type === 'test:pass' ? 'passed'
      : cancelled.includes(data.details.error?.failureType) ? 'cancelled'
      : 'failed'
    yield JSON.stringify({ name: [...path.slice(0, data.nesting), data.name], outcome }) + '\\n'
  }
}`

/** The shell command: every file's test lines, each file closed by its exit code. */
function testCommand(files: readonly string[]): string {
  const url = `data:text/javascript;base64,${Buffer.from(REPORTER).toString('base64')}`
  const reporter = `--test-reporter=${shellQuote(url)} --test-reporter-destination=stdout`
  return files
    .map(f => `node --test ${reporter} ${shellQuote(f)}; printf '{"exit":%s}\\n' "$?"`)
    .join('; ')
}

type Line = { readonly exit: number } | { readonly name: string[]; readonly outcome: TestOutcome }

function readLine(text: string): Line {
  const v = JSON.parse(text) as { exit?: unknown; name?: unknown; outcome?: unknown }
  if (typeof v.exit === 'number') return { exit: v.exit }
  const outcome = OUTCOMES.find(o => o === v.outcome)
  if (Array.isArray(v.name) && v.name.length > 0 && outcome)
    return { name: v.name.map(String), outcome }
  throw new SyntaxError(`unexpected line ${text}`)
}

/** What `testCommand(files)` printed. Anything but one closed block per file is no answer. */
function readRun(stdout: string, files: readonly string[]): TreeRun {
  const tests = new Map<string, TestOutcome[]>()
  const broken: string[] = []
  const left = [...files]
  let block: Exclude<Line, { exit: number }>[] = []
  for (const line of stdout.split('\n').filter(Boolean).map(readLine)) {
    if (!('exit' in line)) {
      block.push(line)
      continue
    }
    const file = left.shift()
    if (file === undefined) throw new SyntaxError('more files than were asked for')
    // node reports the file itself, by its path, when it holds no test or broke outside one.
    const own = block.filter(t => t.name.length === 1 && t.name[0] === file)
    const inside = block.filter(t => !own.includes(t))
    const failed = inside.some(t => t.outcome === 'failed' || t.outcome === 'cancelled')
    if (own.some(t => t.outcome !== 'passed') || (line.exit !== 0 && !failed)) broken.push(file)
    else
      for (const { name, outcome } of inside) {
        const id = [file, ...name].join(' > ')
        tests.set(id, [...(tests.get(id) ?? []), outcome])
      }
    block = []
  }
  if (left.length > 0 || block.length > 0) throw new SyntaxError('the output is cut short')
  return { tests, broken }
}

/** Test files as the landing checks run them (pool-test.mts). */
const JOB_KIND = 'merge-train-check'

/** Tests on a pool machine, in a job called `label`; a full pool is waited out, and a run without an answer is no proof. */
export function poolTests(
  root: string,
  label: string,
  env: NodeJS.ProcessEnv,
  say: (line: string) => void,
  scheduler: SchedulerSpawn = spawnPoolScheduler,
  clock: WaitClock = wallClock,
): RunTests {
  const jobId = newPoolJobId()
  return (commit, files) => {
    const argv = framedRemoteArgv(testCommand(files))
    const wait = {
      label,
      cwd: root,
      env,
      jobKind: JOB_KIND,
      timeoutMs: Infinity,
      clock,
      say,
    }
    const out = offloadWithCapacityWait(wait, held =>
      runOnPoolNodeAtRef({
        ...{ label, cwd: root, baseRef: commit, argv, writes: [], jobKind: JOB_KIND },
        ...{ requiredCap: null, wait: held, jobId, timeoutMs: PRE_ENQUEUE_REMOTE_TIMEOUT_MS },
        // The routing line names the job, not the whole command.
        ...{ env, scheduler, say: line => say(line.replace(/ cmd=".*" reason=/, ' reason=')) },
      }),
    )
    if (out.where !== 'remote')
      throw new NoAbsenceProofError(
        `the tests did not run: ${out.where === 'unplaced' ? out.reason : 'no pool machine'}`,
      )
    const run = unframe(out.result, label)
    if (run.status !== 0)
      throw new NoAbsenceProofError(
        `the tests did not run on ${out.node} (exit ${run.status ?? 'none'}): ${run.stderr.trim().split('\n').slice(-3).join(' | ')}`,
      )
    try {
      return readRun(run.stdout, files)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
      throw new NoAbsenceProofError(`unreadable test output from ${out.node}: ${err.message}`)
    }
  }
}
