/**
 * `main-red.lock` CI diagnosis: the failed-job / failed-test fields the red-lock writers append
 * (`merge-train-queue.mjs red-lock-fields`, ci-auto-heal) and the one parser every reader uses (merge-batch,
 * fleet-snapshot, red-revert, main-red-lock-ownership). Split out of merge-train-queue.mjs (god-file creep,
 * pmr-ad59280743cf); the queue module re-exports this surface so its CLI and importers keep one implementation.
 */
import { type SpawnSyncReturns, spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

const GH_TIMEOUT_MS = 4000
// Human render only (`describeRedLock`): the lock itself stores the FULL lists, which attribution reads as complete
// (kovo-dispatch-red-main.mts `attributeLockedBounce` via main-health-verdict.mts `mainHealthFromLock`).
const MAX_DIAG_ITEMS = 12 // kovo-cap: render:lane=red-lock-line (failed jobs / tests named in one summary line)
const BAD_CONCLUSIONS: ReadonlySet<string> = new Set(['failure', 'timed_out', 'startup_failure'])
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
// The fast-test runner's per-file FAIL verdicts: run-fast-tests `FAIL tests/...` / `FAIL [node] tests/...` /
// `FLAKE_RETRY_FAIL: tests/...`, scoped-runner `TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG|INCONCLUSIVE tests/...:`.
const GATE_VERDICT_RE =
  /^\s*(?:\[affected-first\] )?(?:FLAKE_RETRY_FAIL:|(?:TEST_)?FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG|INCONCLUSIVE) (?:\[[^\]]*\] )?/
const LEADING_TEST_FILE_RE = /^tests\/[\w./-]+\.test\.[cm]?[jt]sx?(?![\w./-])/
/** run-fast-tests summary: `Fast-test summary (Ns): P/N files passed, K failed (...)`; group 1 is K. */
export const GATE_SUMMARY_RE =
  /^\s*Fast-test summary \([^)]*\): \d+\/\d+ files passed, (\d+) failed\b/
// `gh run view --log-failed` prefixes: "<job>\t<step>\t<ISO timestamp> <text>".
const GH_LOG_PREFIX_RE = /^[^\t]*\t[^\t]*\t\d{4}-\d\d-\d\dT[\d:.]+Z ?/

export interface CiDiagnosis {
  readonly failedJobs: readonly string[]
  readonly failedTests: readonly string[]
  readonly error: string
}

export interface RedLock {
  readonly [k: string]: unknown
  readonly locked_at?: string
  readonly base?: string
  readonly sha?: string
  readonly source?: string
  readonly reason?: string
  /** `failed_jobs` / `failed_tests`: what the newest gate saw red on `sha`. */
  readonly failedJobs: readonly string[]
  readonly failedTests: readonly string[]
  /** `held_jobs` / `held_tests`: red under an older `sha`, not proven green since, unknown on this one. */
  readonly heldJobs: readonly string[]
  readonly heldTests: readonly string[]
}

type GhRun = (
  bin: string,
  args: readonly string[],
  opts: { encoding: 'utf8'; timeout: number; maxBuffer: number },
) => Pick<SpawnSyncReturns<string>, 'status' | 'stdout'>

const clean = (s: unknown): string =>
  String(s)
    .replace(/[\r\n,=]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160)
/** Distinct cleaned items, uncapped: a lock list is read as the complete set (cap only when rendering). */
const uniq = (xs: readonly string[]): string[] => [...new Set(xs.map(clean).filter(Boolean))]
const rendered = (xs: readonly string[]): string =>
  xs.length > MAX_DIAG_ITEMS
    ? `${xs.slice(0, MAX_DIAG_ITEMS).join(',')} (+${xs.length - MAX_DIAG_ITEMS} more)`
    : xs.join(',')

/** `key=value` lines -> record (first `=` splits; lines without one are ignored). */
export function parseKvLines(text: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of String(text || '').split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return out
}

/** The test file one runner FAIL verdict line names (ANSI stripped, no traversal segments), else null. Pure. */
export function gateFailFile(line: string): string | null {
  const clean = line.replace(ANSI_RE, '')
  const verdict = GATE_VERDICT_RE.exec(clean)
  const file = verdict && LEADING_TEST_FILE_RE.exec(clean.slice(verdict[0].length))?.[0]
  return file && !file.split('/').includes('..') ? file : null
}

/**
 * Failing test files of a failed-job log, read ONLY from the runner's FAIL verdict lines (never timing lines such as
 * `GATE_FILE_MS {...}`, stack frames or case names). Each job's distinct named files are count-checked against its
 * run-fast-tests summary (`K failed`): a mismatch keeps the named files and reports `failed_tests_miscounted`. Pure.
 */
export function failedTestsFromLog(text: unknown): { failedTests: string[]; error: string } {
  const byJob = new Map<string, { files: Set<string>; reported: number | null }>()
  for (const raw of String(text || '').split('\n')) {
    const job = GH_LOG_PREFIX_RE.test(raw) ? raw.slice(0, raw.indexOf('\t')) : ''
    const line = raw.replace(GH_LOG_PREFIX_RE, '').replace(ANSI_RE, '')
    const row = byJob.get(job) ?? { files: new Set<string>(), reported: null }
    byJob.set(job, row)
    const file = gateFailFile(line)
    if (file) row.files.add(file)
    const summary = GATE_SUMMARY_RE.exec(line)
    if (summary) row.reported = (row.reported ?? 0) + Number(summary[1])
  }
  const rows = [...byJob]
  const miscounted = rows
    .filter(([, r]) => r.reported !== null && r.reported !== r.files.size)
    .map(([job, r]) => `${job || '-'} named ${r.files.size} of ${r.reported}`)
  return {
    failedTests: uniq(rows.flatMap(([, r]) => [...r.files])),
    error: miscounted.length ? `failed_tests_miscounted: ${miscounted.join('; ')}` : '',
  }
}

interface GhJob {
  readonly name?: string
  readonly conclusion?: string
  readonly steps?: ReadonlyArray<{ readonly name?: string; readonly conclusion?: string }>
}

/** `{ failedJobs, failedTests, error }` for a GitHub Actions run (each gh call bounded by GH_TIMEOUT_MS). */
export function diagnoseCiRun({
  runId,
  ghBin = 'gh',
  run = (bin, args, opts) => spawnSync(bin, args, opts),
}: {
  runId: unknown
  ghBin?: string
  run?: GhRun
}): CiDiagnosis {
  if (!/^\d+$/.test(String(runId || '')))
    return { failedJobs: [], failedTests: [], error: 'no numeric run id' }
  const call = (args: readonly string[]) =>
    run(ghBin, args, { encoding: 'utf8', timeout: GH_TIMEOUT_MS, maxBuffer: 32 << 20 })
  const jobsR = call(['run', 'view', String(runId), '--json', 'jobs'])
  if (jobsR.status !== 0)
    return {
      failedJobs: [],
      failedTests: [],
      error: `gh run view --json jobs rc=${jobsR.status ?? 'timeout'}`,
    }
  let jobs: GhJob[] = []
  try {
    jobs = (JSON.parse(jobsR.stdout || '{}') as { jobs?: GhJob[] }).jobs || []
  } catch (err) {
    return {
      failedJobs: [],
      failedTests: [],
      error: `gh jobs json unparsable: ${(err as Error).message}`,
    }
  }
  const failed = jobs.filter(j => BAD_CONCLUSIONS.has(String(j?.conclusion)))
  const steps = (j: GhJob) =>
    (j.steps || []).filter(s => BAD_CONCLUSIONS.has(String(s?.conclusion))).map(s => s.name)
  const failedJobs = uniq(
    failed.map(j => String(steps(j).length ? `${j.name} > ${steps(j)[0]}` : j.name)),
  )
  const logR = call(['run', 'view', String(runId), '--log-failed'])
  if (logR.status !== 0)
    return {
      failedJobs,
      failedTests: [],
      error: `gh run view --log-failed rc=${logR.status ?? 'timeout'}`,
    }
  return { failedJobs, ...failedTestsFromLog(logR.stdout) }
}

/** `key=value` lines appended to `main-red.lock` (values comma-joined; `none` when the list is empty). */
export function redLockFields(diag: CiDiagnosis): string {
  const lines = [
    `failed_jobs=${diag.failedJobs.length ? diag.failedJobs.join(',') : 'none'}`,
    `failed_tests=${diag.failedTests.length ? diag.failedTests.join(',') : 'none'}`,
  ]
  if (diag.error) lines.push(`diagnostics_error=${clean(diag.error)}`)
  return `${lines.join('\n')}\n`
}

/**
 * `main-red.lock` parsed into its `key=value` fields plus the structured red (`failed_*`) and held (`held_*`) lists. A
 * reader picks one on purpose: what to blame on `sha` is the red set, what still keeps main locked is both (`namedReds`).
 * A lock written before the split has no `held_*` line: everything it names is red.
 */
export function parseRedLock(text: unknown): RedLock {
  const out = parseKvLines(text)
  const list = (v: string | undefined): string[] =>
    v && v !== 'none'
      ? v
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
      : []
  const [failedJobs, failedTests] = [list(out.failed_jobs), list(out.failed_tests)]
  const only = (held: string[], red: readonly string[]) => held.filter(x => !red.includes(x))
  return {
    ...out,
    ...{ failedJobs, failedTests },
    heldJobs: only(list(out.held_jobs), failedJobs),
    heldTests: only(list(out.held_tests), failedTests),
  }
}

/** Every test and gate check the lock names, red on its `sha=` or only held: the lock clears once all of them pass. */
export const namedReds = (
  lock: RedLock,
): { readonly tests: string[]; readonly jobs: string[] } => ({
  tests: [...new Set([...lock.failedTests, ...lock.heldTests])],
  jobs: [...lock.failedJobs, ...lock.heldJobs],
})

/** A raw `failed_jobs` / `held_jobs` value ('' when it names none): split on commas its labels could not be re-run. */
function rawChecks(lockText: string, field: 'failed_jobs' | 'held_jobs'): string {
  const raw = parseKvLines(lockText)[field] ?? ''
  return raw === 'none' ? '' : raw
}

/** Every label a comma-joined check list may hold (a label may itself contain commas). */
function labelSpans(raw: string): string[] {
  const parts = raw.split(',')
  const spans = parts.flatMap((_, i) =>
    parts.slice(i).map((_p, n) =>
      parts
        .slice(i, i + n + 1)
        .join(',')
        .trim(),
    ),
  )
  return spans.filter(Boolean)
}

/** Every check label the lock may name, red on its `sha=` or only held. Pure. */
export const redCheckLabels = (lockText: string): string[] => [
  ...new Set([
    ...labelSpans(rawChecks(lockText, 'failed_jobs')),
    ...labelSpans(rawChecks(lockText, 'held_jobs')),
  ]),
]

/**
 * The red fields of a lock re-stamped over `lockText` ('' when there is none): `red`, what the newest gate saw red on the
 * new `sha=`, as `failed_*`; every other test and check the lock already named as `held_*` (no claim about that sha, still
 * owed a pass before the lock clears). Pure.
 */
export function restampedRedFields(
  lockText: string,
  red: { readonly tests: readonly string[]; readonly checks: readonly string[] },
): string {
  const tests = namedReds(parseRedLock(lockText)).tests.filter(t => !red.tests.includes(t))
  // Whole raw lists only: a label cut out of one could break another that contains it. An overlap is proven once.
  const seen = labelSpans(red.checks.join(','))
  const held = rawChecks(lockText, 'held_jobs')
  const was = rawChecks(lockText, 'failed_jobs')
  const checks = [held, labelSpans(held).includes(was) ? '' : was].filter(
    raw => raw && !seen.includes(raw),
  )
  const lines = [
    redLockFields({ failedJobs: red.checks, failedTests: red.tests, error: '' }),
    checks.length ? `held_jobs=${checks.join(',')}\n` : '',
    tests.length ? `held_tests=${tests.sort().join(',')}\n` : '',
  ]
  return lines.join('')
}

/** One-line human summary of `main-red.lock` (reason + structured red and held jobs/tests). */
export function describeRedLock(lockFile: string): string {
  let text = ''
  try {
    text = readFileSync(lockFile, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    return code === 'ENOENT'
      ? 'lock vanished'
      : `lock unreadable: ${code || (err as Error).message}`
  }
  const l = parseRedLock(text)
  const parts = [l.reason || text.trim().split('\n')[0] || 'no reason recorded']
  if (l.failedJobs.length) parts.push(`failed_jobs=${rendered(l.failedJobs)}`)
  if (l.failedTests.length) parts.push(`failed_tests=${rendered(l.failedTests)}`)
  if (l.heldJobs.length) parts.push(`held_jobs=${rendered(l.heldJobs)}`)
  if (l.heldTests.length) parts.push(`held_tests=${rendered(l.heldTests)}`)
  return parts.join('; ').slice(0, 600)
}
