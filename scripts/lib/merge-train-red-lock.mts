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
  readonly failedJobs: readonly string[]
  readonly failedTests: readonly string[]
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

/** `main-red.lock` parsed into its `key=value` fields plus the structured failed_jobs / failed_tests lists. */
export function parseRedLock(text: unknown): RedLock {
  const out = parseKvLines(text)
  const list = (v: string | undefined): string[] =>
    v && v !== 'none'
      ? v
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
      : []
  return { ...out, failedJobs: list(out.failed_jobs), failedTests: list(out.failed_tests) }
}

/** Every check label `failed_jobs` may hold: it is comma-joined and a label may itself contain commas. Pure. */
export function redCheckLabels(lockText: string): string[] {
  const parts = heldChecks(lockText).split(',')
  const spans = parts.flatMap((_, i) =>
    parts.slice(i).map((_p, n) =>
      parts
        .slice(i, i + n + 1)
        .join(',')
        .trim(),
    ),
  )
  return [...new Set(spans.filter(Boolean))]
}

/** The lock's raw `failed_jobs` ('' when it names none): split on commas it could no longer be re-run by label. */
function heldChecks(lockText: string): string {
  const raw = parseKvLines(lockText).failed_jobs ?? ''
  return raw === 'none' ? '' : raw
}

/** `red` plus every test and check `lockText` names: a re-stamped lock forgets no red it already holds. Pure. */
export function withHeldReds(
  lockText: string,
  red: { readonly tests: readonly string[]; readonly checks: readonly string[] },
): Pick<CiDiagnosis, 'failedJobs' | 'failedTests'> {
  const held = heldChecks(lockText)
  const known = redCheckLabels(lockText)
  return {
    failedJobs: [...(held ? [held] : []), ...red.checks.filter(c => !known.includes(c))],
    failedTests: [...new Set([...parseRedLock(lockText).failedTests, ...red.tests])].sort(),
  }
}

/** One-line human summary of `main-red.lock` (reason + structured failing jobs/tests). */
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
  return parts.join('; ').slice(0, 600)
}
