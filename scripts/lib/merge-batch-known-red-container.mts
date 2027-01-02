/**
 * A container suite that main itself has broken blocks no landing group. The ordinary re-run on the base
 * (merge-batch-main-red.mts) skips container cases and passes the file, so main is asked here, the way a landing runs the
 * suite: `runDockerSuite` at the group's base, in a child (red-culprit-probe.mts), which the merge program awaits.
 *
 * `withKnownRed` is the landing check of a tip. Its failure is `known_red` when all of this holds, else it stays what it was:
 *   - every failure of the check is a failed case of a container suite. A suite that ran out of time, was lost or names no
 *     case does not qualify, and neither does any other part of the check;
 *   - the base runs of each such suite ended with a result on two workers, and every case that failed in any run of the tip
 *     failed in both of them. Cases are compared by name, with the names of their parents;
 *   - the rest of the check passed too. The first failed suite stops the others, so the check goes on without the suites that
 *     already have a result on this tip (`settled`) until each part has one.
 * The gate beside the check goes on meanwhile. The landing step lets a `known_red` tip land only when that gate passed.
 *
 * What a run said comes here as data, never read back from a log: the suite runner leaves one record per suite in a directory
 * of the check (`RECORDS_ENV`, merge-batch-landing.mts `runLandingChecks`).
 */
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { addItem, type BacklogInput, defaultBacklogPath, mutateBacklog } from './coord-backlog.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { redact } from './log-redact.mts'
import type { LandingCheckRequest, LandingCheckResult } from './merge-batch-landing.mts'
import { childVerdict } from './merge-infra-verdict.mts'
import { runTrainChild, stderrLine } from './merge-train-kernel-review-child.mts'

const PROBE_CLI = join(import.meta.dirname, 'red-culprit-probe.mts')

/** The failed cases of one run, each `<parent> > <case>`; null: the run named none, or not every failure. */
export type RunCases = readonly string[] | null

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
}

/** The directory of the records, in the environment of one landing check's lanes. */
export const RECORDS_ENV = 'KOVO_DOCKER_SUITE_RECORDS'
/** In it: the suites the lane says failed, one per line. */
export const FAILED_LIST = 'failed-suites'
const SETTLED_LIST = 'settled-suites'
const RECORDS = 'records'

const listed = (file: string): readonly string[] =>
  existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []

/** The records of one check; `settled` already have a result on its tip and do not run again. */
export function openSuiteRecords(settled: readonly string[]) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-suite-records-'))
  const records = join(dir, RECORDS)
  mkdirSync(records)
  writeFileAtomic(join(dir, SETTLED_LIST), settled.map(s => `${s}\n`).join(''))
  return {
    dir,
    /** Once the check's processes are gone. */
    read: (): LaneSuites => ({
      failed: listed(join(dir, FAILED_LIST)),
      records: readdirSync(records).map(
        f => JSON.parse(readFileSync(join(records, f), 'utf8')) as SuiteRecord,
      ),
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
    give: (r: SuiteRecord): void =>
      writeFileAtomic(join(dir, RECORDS, `${encodeURIComponent(r.suite)}.json`), JSON.stringify(r)),
  }
}

// --- the suite on the base --------------------------------------------------------------------------------------

/** What red-culprit-probe.mts is asked: one tagged suite at a commit, on two workers. */
export interface MainSuiteRun {
  readonly kind: 'suite_on_main'
  readonly sha: string
  readonly suite: string
}
/** `cases`: those that failed in both runs. */
export type BaseAnswer =
  | { readonly kind: 'answered'; readonly cases: readonly string[] }
  | { readonly kind: 'no_result'; readonly why: string }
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

/** A suite whose every failed case on the tip fails on the base too. */
export interface KnownRedSuite {
  readonly suite: string
  readonly cases: readonly string[]
}
/** One landing check; the suites of `settled` have their result on this tip and are left out. */
type CheckLanes = (
  req: LandingCheckRequest,
  settled: readonly string[],
) => Promise<LandingCheckResult>

/** The failed cases per suite; null: the check failed on something else as well, or on a suite that does not name them. */
function namedFailures({ failed, records }: LaneSuites): readonly KnownRedSuite[] | null {
  const suites: KnownRedSuite[] = []
  for (const r of records) {
    if (r.end === 'passed') continue
    if (r.end === 'no_result') return null
    const cases = new Set<string>()
    for (const run of r.runs) {
      if (!run?.length) return null
      for (const c of run) cases.add(c)
    }
    if (cases.size === 0) return null
    suites.push({ suite: r.suite, cases: [...cases] })
  }
  const named = suites.map(s => s.suite)
  return suites.length > 0 && failed.every(f => named.includes(f)) ? suites : null
}

export function withKnownRed(
  check: CheckLanes,
  ask: AskBase,
  say: (line: string) => void,
): (req: LandingCheckRequest) => Promise<LandingCheckResult> {
  /** Does every failed case fail on the base too? */
  async function redOnBase(req: LandingCheckRequest, { suite, cases }: KnownRedSuite) {
    const got = await ask({ repo: req.repo, sha: req.baseSha, suite }, req.stop)
    const at = `merge-batch: container suite ${suite} on base ${req.baseSha.slice(0, 12)}`
    if (got.kind === 'no_result') {
      say(redact(`${at} has no result: ${JSON.stringify(got.why)}`))
      return false
    }
    const own = cases.filter(c => !got.cases.includes(c))
    if (own.length) say(redact(`${at} does not fail on ${JSON.stringify(own)}`))
    return own.length === 0
  }
  return async req => {
    const first = await check(req, [])
    const known: KnownRedSuite[] = []
    const settled = new Set<string>()
    for (let got = first; ;) {
      if (got.ok)
        return first.ok
          ? first
          : { ok: false, fault: 'known_red', known, reason: first.reason, logPath: first.logPath }
      // The rest of the check gave no verdict: the failure that is there stands.
      if (got.fault !== 'lane') return first
      const failures = got.suites ? namedFailures(got.suites) : null
      if (!got.suites || !failures || failures.some(f => settled.has(f.suite))) return got
      const red = await Promise.allSettled(failures.map(f => redOnBase(req, f)))
      req.stop?.throwIfAborted()
      if (!red.every(r => r.status === 'fulfilled' && r.value)) return got
      known.push(...failures)
      for (const r of got.suites.records) settled.add(r.suite)
      got = await check(req, [...settled])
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
