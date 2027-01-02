/**
 * A container suite that main itself has broken blocks no landing group. The ordinary re-run on the base
 * (merge-batch-main-red.mts) skips container cases and passes the file, so main is asked here, the way a landing runs the
 * suite: `runDockerSuite` at the group's base, in a child (red-culprit-probe.mts), which the merge program awaits.
 *
 * `withKnownRed` is the landing check of a tip. Its failure is `known_red` when all of this holds, else it stays what it was:
 *   - every failure of the check is a failed case of a container suite. A suite that ran out of time, was lost or names no
 *     case does not qualify, and neither does any other part of the check;
 *   - the base runs of each such suite ended with a result on two workers. In every run of the tip each case failed no more
 *     often than in each of them, and passed at least as often as in the one where it passed less often. So a case that is
 *     missing on the tip is not known. Cases are compared by name, with the names of their parents, and counted: two cases
 *     may have one name;
 *   - the rest of the check passed too. A suite that names its failed cases stops no other one, and the base is asked about it
 *     at once, beside them. What the check still left out (`LaneSuites.whole`), say Layer 1, runs in a further check
 *     without the suites that already have a result on this tip (`settled`), until each part has one.
 * The gate beside the check goes on meanwhile. The landing step lets a `known_red` tip land only when that gate passed.
 *
 * What a run said comes here as data, never read back from a log: the suite runner leaves one record per suite in a directory
 * of the check (`RECORDS_ENV`, merge-batch-landing.mts `runLandingChecks`).
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { addItem, type BacklogInput, defaultBacklogPath, mutateBacklog } from './coord-backlog.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { redact } from './log-redact.mts'
import type { LandingCheckRequest, LandingCheckResult } from './merge-batch-landing.mts'
import { childVerdict } from './merge-infra-verdict.mts'
import { runTrainChild, stderrLine } from './merge-train-kernel-review-child.mts'

const PROBE_CLI = join(import.meta.dirname, 'red-culprit-probe.mts')

/** How often the cases of one name (`<parent> > <case>`) ended so; a skipped or todo case is neither. */
export interface CaseEnds {
  readonly name: string
  readonly passed: number
  readonly failed: number
}
/** Every case of one run that ended, one entry per name; null: no case failed, or something else did, or the run was cut off. */
export type RunCases = readonly CaseEnds[] | null

// --- what the suites of one landing check said ------------------------------------------------------------------

export type SuiteRecord = { readonly suite: string } & (
  | { readonly end: 'passed' }
  | { readonly end: 'no_result' }
  /** One entry per run that a machine took. */
  | { readonly end: 'failed'; readonly runs: readonly RunCases[] }
)
/** The suites of one failed check. */
export interface LaneSuites {
  /** Those the lane itself says failed. */
  readonly failed: readonly string[]
  /** Those its suite runner had an end for. One that was stopped has none. */
  readonly records: readonly SuiteRecord[]
  /** Nothing of the check is left to run: every container suite of the diff is in `records`, and there is no other part. */
  readonly whole: boolean
}

/** The directory of the records, in the environment of one landing check's lanes. */
export const RECORDS_ENV = 'KOVO_DOCKER_SUITE_RECORDS'
/** In it: the suites the lane says failed, one per line. */
export const FAILED_LIST = 'failed-suites'
/** In it, once nothing of the check is left to run (`LaneSuites.whole`). */
export const WHOLE_MARK = 'whole'
/** In it: the suites whose failure names its cases, one per line; merge-stream.sh `names_its_cases` reads it. */
const NAMED_LIST = 'named-suites'
const SETTLED_LIST = 'settled-suites'
const RECORDS = 'records'

const listed = (file: string): readonly string[] =>
  existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []

/** Every run of a failed suite with its cases; null: it did not fail, or a run of it names no failed case. */
function namedRuns(r: SuiteRecord): readonly (readonly CaseEnds[])[] | null {
  if (r.end !== 'failed' || r.runs.length === 0) return null
  const runs = r.runs.flatMap(run => (run?.some(c => c.failed > 0) ? [run] : []))
  return runs.length === r.runs.length ? runs : null
}

/** The records of one check; `settled` already have a result on its tip and do not run again. */
export function openSuiteRecords(settled: readonly string[]) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-suite-records-'))
  const records = join(dir, RECORDS)
  mkdirSync(records)
  writeFileAtomic(join(dir, SETTLED_LIST), settled.map(s => `${s}\n`).join(''))
  const told = new Set<string>()
  // A record that is being written has another name until it is whole.
  const files = () => readdirSync(records).filter(f => f.endsWith('.json'))
  const recordIn = (f: string) => JSON.parse(readFileSync(join(records, f), 'utf8')) as SuiteRecord
  return {
    dir,
    /** The records that came since the last call, while the check runs. */
    news: (): readonly SuiteRecord[] => {
      const fresh = files().filter(f => !told.has(f))
      for (const f of fresh) told.add(f)
      return fresh.map(recordIn)
    },
    /** Once the check's processes are gone. */
    read: (): LaneSuites => ({
      failed: listed(join(dir, FAILED_LIST)),
      records: files().map(recordIn),
      whole: existsSync(join(dir, WHOLE_MARK)),
    }),
    drop: () => rmSync(dir, { recursive: true, force: true }),
  }
}

/** A suite runner's side of them; null: nobody asked for records. */
export function suiteRecordsOf(env: NodeJS.ProcessEnv) {
  const dir = env[RECORDS_ENV]
  if (!dir) return null
  return {
    settled: (suite: string): boolean => listed(join(dir, SETTLED_LIST)).includes(suite),
    give: (r: SuiteRecord): void => {
      writeFileAtomic(join(dir, RECORDS, `${encodeURIComponent(r.suite)}.json`), JSON.stringify(r))
      if (namedRuns(r)) appendFileSync(join(dir, NAMED_LIST), `${r.suite}\n`)
    },
  }
}

// --- the suite on the base --------------------------------------------------------------------------------------

/** What red-culprit-probe.mts is asked: one tagged suite at a commit, on two workers. */
export interface MainSuiteRun {
  readonly kind: 'suite_on_main'
  readonly sha: string
  readonly suite: string
}
/** `cases`: what both runs have (`inBothRuns`). */
export type BaseAnswer =
  | { readonly kind: 'answered'; readonly cases: readonly CaseEnds[] }
  | { readonly kind: 'no_result'; readonly why: string }

const endsOf = (run: readonly CaseEnds[], name: string): CaseEnds =>
  run.find(c => c.name === name) ?? { name, passed: 0, failed: 0 }

/** Per name the smaller count of each end; a name that has neither in both runs is left out. */
export const inBothRuns = (a: readonly CaseEnds[], b: readonly CaseEnds[]): readonly CaseEnds[] =>
  a
    .map(({ name, passed, failed }) => {
      const other = endsOf(b, name)
      return {
        name,
        passed: Math.min(passed, other.passed),
        failed: Math.min(failed, other.failed),
      }
    })
    .filter(c => c.passed + c.failed > 0)

interface BaseSuite {
  readonly repo: string
  readonly sha: string
  readonly suite: string
}
/** An aborted `stop` ends the run, on its worker too, and rejects once it is gone. */
export type RunSuiteOnBase = (at: BaseSuite, stop: AbortSignal) => Promise<BaseAnswer>

function printedAnswer(stdout: string): BaseAnswer | null {
  try {
    return JSON.parse(stdout) as BaseAnswer
  } catch {
    return null // the caller reports a run without a verdict, with the child's last lines
  }
}

/** The production runner. */
export const suiteInChild: RunSuiteOnBase = async ({ repo, sha, suite }, stop) => {
  const run: MainSuiteRun = { kind: 'suite_on_main', sha, suite }
  const end = await runTrainChild({
    argv: [process.execPath, PROBE_CLI, JSON.stringify({ root: repo, run })],
    cwd: repo,
    env: process.env,
    say: stderrLine,
    stop,
  })
  const said = childVerdict(end.exit, `${suite} on the base`, code =>
    code === 0 ? printedAnswer(end.stdout) : null,
  )
  return said.kind === 'conclusive'
    ? said.value
    : { kind: 'no_result', why: `${said.detail}: ${end.tail || '(no output)'}` }
}

/** Rejects when `stop` aborts (null: never). */
export type AskBase = (at: BaseSuite, stop: AbortSignal | null) => Promise<BaseAnswer>

/**
 * Asks `run` once per base and suite, for all who ask; only a result is remembered. A run ends early when the last one who
 * waits for it was stopped.
 */
export function createAskBase(run: RunSuiteOnBase): AskBase {
  interface Asked {
    readonly answer: Promise<BaseAnswer>
    readonly end: AbortController
    waiting: number
  }
  const asked = new Map<string, Asked>()
  const start = (key: string, at: BaseSuite): Asked => {
    const end = new AbortController()
    const answer = run(at, end.signal).catch((err: Error): BaseAnswer => ({
      kind: 'no_result',
      why: err.message,
    }))
    const mine: Asked = { answer, end, waiting: 0 }
    asked.set(key, mine)
    void answer.then(a => a.kind === 'no_result' && forget(key, mine))
    return mine
  }
  const forget = (key: string, mine: Asked) => asked.get(key) === mine && asked.delete(key)
  return async (at, stop) => {
    stop?.throwIfAborted()
    const key = JSON.stringify([at.repo, at.sha, at.suite])
    const mine = asked.get(key) ?? start(key, at)
    mine.waiting += 1
    const stopped = Promise.withResolvers<null>()
    const onStop = () => stopped.resolve(null)
    stop?.addEventListener('abort', onStop, { once: true })
    const got = await Promise.race([mine.answer, stopped.promise])
    stop?.removeEventListener('abort', onStop)
    mine.waiting -= 1
    if (got !== null) return got
    if (mine.waiting === 0) {
      forget(key, mine)
      mine.end.abort()
      await mine.answer
    }
    throw stop?.reason
  }
}

// --- the landing check ------------------------------------------------------------------------------------------

/** A suite that is red on the base too; `cases`: the names of those that failed on the tip. */
export interface KnownRedSuite {
  readonly suite: string
  readonly cases: readonly string[]
}
/**
 * One landing check; the suites of `settled` have their result on this tip and are left out. `heard` gets the record of each
 * other one while the check still runs.
 */
type CheckLanes = (
  req: LandingCheckRequest,
  settled: readonly string[],
  heard: (r: SuiteRecord) => void,
) => Promise<LandingCheckResult>

/** A suite that failed on the tip, every run of it with its cases. */
interface NamedFailure {
  readonly suite: string
  readonly runs: readonly (readonly CaseEnds[])[]
}

/** The failed suites; null: the check failed on something else as well, or on a suite that does not name its cases. */
function namedFailures({ failed, records }: LaneSuites): readonly NamedFailure[] | null {
  const suites: NamedFailure[] = []
  for (const r of records) {
    if (r.end === 'passed') continue
    const runs = namedRuns(r)
    if (!runs) return null
    suites.push({ suite: r.suite, runs })
  }
  const named = suites.map(s => s.suite)
  return suites.length > 0 && failed.every(f => named.includes(f)) ? suites : null
}

const namesOf = (runs: readonly (readonly CaseEnds[])[]): readonly string[] => [
  ...new Set(runs.flat().map(c => c.name)),
]
/** The cases that failed more often, or passed less often, in a run of the tip than on the base. */
const worseThan = (base: readonly CaseEnds[], runs: NamedFailure['runs']): readonly string[] =>
  namesOf([base, ...runs]).filter(name => {
    const was = endsOf(base, name)
    return runs.some(run => {
      const is = endsOf(run, name)
      return is.failed > was.failed || is.passed < was.passed
    })
  })

const knownRed = (
  { reason, logPath }: Extract<LandingCheckResult, { ok: false }>,
  known: readonly KnownRedSuite[],
): LandingCheckResult => ({ ok: false, fault: 'known_red', known, reason, logPath })

export function withKnownRed(
  check: CheckLanes,
  ask: AskBase,
  say: (line: string) => void,
): (req: LandingCheckRequest) => Promise<LandingCheckResult> {
  /** Is no case worse than on the base? */
  function redOnBase(req: LandingCheckRequest, { suite, runs }: NamedFailure, got: BaseAnswer) {
    const at = `merge-batch: container suite ${suite} on base ${req.baseSha.slice(0, 12)}`
    if (got.kind === 'no_result') {
      say(redact(`${at} has no result: ${JSON.stringify(got.why)}`))
      return false
    }
    const own = worseThan(got.cases, runs)
    if (own.length) say(redact(`${at} is better on ${JSON.stringify(own)}`))
    return own.length === 0
  }
  /** `onBase` gives the base's answer about a suite; the first call for it asks. */
  async function judge(
    req: LandingCheckRequest,
    onBase: (suite: string) => Promise<BaseAnswer>,
  ): Promise<LandingCheckResult> {
    const heard = (r: SuiteRecord) => {
      // Whoever needs the answer awaits it below; until then a stopped question is no unhandled rejection.
      if (namedRuns(r)) onBase(r.suite).catch(() => {})
    }
    const first = await check(req, [], heard)
    const known: KnownRedSuite[] = []
    const settled = new Set<string>()
    for (let got = first; ;) {
      if (got.ok) return first.ok ? first : knownRed(first, known)
      // The rest of the check gave no verdict: the failure that is there stands.
      if (got.fault !== 'lane') return first
      const failures = got.suites ? namedFailures(got.suites) : null
      if (!got.suites || !failures || failures.some(f => settled.has(f.suite))) return got
      const red = await Promise.allSettled(
        failures.map(async f => redOnBase(req, f, await onBase(f.suite))),
      )
      req.stop?.throwIfAborted()
      if (!red.every(r => r.status === 'fulfilled' && r.value)) return got
      for (const { suite, runs } of failures)
        known.push({ suite, cases: namesOf(runs.map(run => run.filter(c => c.failed > 0))) })
      if (got.suites.whole) return knownRed(got, known)
      for (const r of got.suites.records) settled.add(r.suite)
      got = await check(req, [...settled], heard)
    }
  }
  return async req => {
    const over = new AbortController()
    const stop = req.stop ? AbortSignal.any([req.stop, over.signal]) : over.signal
    const asked = new Map<string, Promise<BaseAnswer>>()
    const onBase = (suite: string) => {
      const answer = asked.get(suite) ?? ask({ repo: req.repo, sha: req.baseSha, suite }, stop)
      asked.set(suite, answer)
      return answer
    }
    try {
      return await judge(req, onBase)
    } finally {
      // No question outlives the check that asked it; an answer that came is kept by `ask`.
      over.abort()
      await Promise.allSettled(asked.values())
    }
  }
}

// --- after the landing ------------------------------------------------------------------------------------------

/** One line and one backlog row per suite; an open or claimed row of the suite stays the only one. Never throws. */
export function reportKnownRed(d: {
  readonly known: readonly KnownRedSuite[]
  readonly baseSha: string
  readonly batchId: string
  readonly branches: readonly string[]
  readonly now: string
  readonly say: (line: string) => void
}): void {
  const base = d.baseSha.slice(0, 12)
  for (const { suite, cases } of d.known) {
    const names = redact(JSON.stringify(cases))
    d.say(
      `KNOWN_RED_CONTAINER suite=${suite} base=${base} batch=${d.batchId} branches=${d.branches.join(',')} cases=${names}`,
    )
    const ref = `known-red-container:${suite}`
    try {
      mutateBacklog(defaultBacklogPath(process.env), items => {
        if (items.some(i => i.ref === ref && i.status !== 'done'))
          return { items: null, result: null }
        const row: BacklogInput = {
          source: 'merge-train',
          track: 'infra',
          priority: 'p0',
          urgency: 'pull',
          files: [suite],
          summary: `Container suite ${suite} is broken on main at ${base}; failed cases: ${names}`,
          ref,
        }
        return { items: addItem(items, row, d.now).items, result: null }
      })
    } catch (err) {
      const why = JSON.stringify((err as Error).message)
      d.say(`KNOWN_RED_CONTAINER_ROW_NOT_WRITTEN suite=${suite} error=${why}`)
    }
  }
}
