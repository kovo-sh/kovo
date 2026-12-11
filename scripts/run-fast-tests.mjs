#!/usr/bin/env node
/**
 * Fast-test runner helpers (`scripts/run-fast-tests.sh`):
 *
 *   - load-aware default concurrency (`computeAdaptiveConcurrency`; CLI `--print-adaptive-concurrency`);
 *   - contention-flake isolated retry (CI-FLAKE-RESILIENCE): `runIsolatedFlakeRetries` re-runs each file
 *     that failed while it overlapped another in-flight unit (`concurrency > 1`) exactly once, serially,
 *     after the parallel pool drains (zero concurrent neighbours). A second failure stays a hard FAIL; an
 *     isolated pass is reported as `FLAKY_PASS` and appended to `flake-ledger.jsonl` (never silent).
 *     Opt out with `run-fast-tests.sh --no-flake-retry` / `KOVO_NO_FLAKE_RETRY=1`.
 */

import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync } from 'node:fs'
import { availableParallelism, cpus, homedir, loadavg, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)
const normFile = f =>
  String(f ?? '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')

/**
 * Load-aware default test concurrency for a shared host. `envConcurrency` (KOVO_TEST_CONCURRENCY) wins
 * unchanged. Otherwise the base is 55% of cores clamped to [4, 16] (never 24/32 jobs on a shared box),
 * and when load1 already exceeds half the cores the default shrinks to 60% of the cores still free
 * (min 4), so two concurrent gates on a 32-core host cannot spike load1 into timing flakes. CI runners
 * are dedicated (their own load is the suite), so `isCi` keeps the base default. `totalMemBytes`
 * bounds the result at ~1.5 GiB RAM per job (floor 4), so small-RAM hosts never OOM.
 */
export const MEM_BYTES_PER_JOB = 1.5 * 1024 ** 3

export function computeAdaptiveConcurrency({
  nproc,
  load1 = 0,
  envConcurrency,
  isCi = false,
  totalMemBytes,
} = {}) {
  const explicit = typeof envConcurrency === 'string' ? envConcurrency.trim() : envConcurrency
  if (explicit !== undefined && explicit !== null && explicit !== '') {
    const n = Number(explicit)
    if (Number.isInteger(n) && n >= 1) return n
  }
  const cores = Number.isFinite(nproc) && nproc > 0 ? Math.floor(nproc) : 4
  const base = Math.min(16, Math.max(4, Math.floor(cores * 0.55)))
  const load = Number.isFinite(load1) && load1 > 0 ? load1 : 0
  const cpuJobs =
    isCi || load <= cores * 0.5
      ? base
      : Math.min(base, Math.max(4, Math.floor(Math.max(4, cores - load) * 0.6)))
  if (!Number.isFinite(totalMemBytes) || totalMemBytes <= 0) return cpuJobs
  return Math.max(4, Math.min(cpuJobs, Math.floor(totalMemBytes / MEM_BYTES_PER_JOB)))
}

/** computeAdaptiveConcurrency for this host and environment. */
export function hostAdaptiveConcurrency(env = process.env) {
  return computeAdaptiveConcurrency({
    nproc: typeof availableParallelism === 'function' ? availableParallelism() : cpus().length,
    load1: loadavg()[0],
    envConcurrency: env.KOVO_TEST_CONCURRENCY,
    isCi: /^(1|true)$/i.test(String(env.CI ?? '')),
    totalMemBytes: totalmem(),
  })
}

/** True when contention-flake retries are disabled (`--no-flake-retry` or `KOVO_NO_FLAKE_RETRY=1`). Pure. */
export function flakeRetryDisabled({ argv = [], env = process.env } = {}) {
  if (Array.isArray(argv) && argv.includes('--no-flake-retry')) return true
  return /^(1|true|yes)$/i.test(String(env?.KOVO_NO_FLAKE_RETRY ?? '').trim())
}

/**
 * Which failing results get one isolated retry. Only files that failed while overlapping another
 * in-flight unit (`overlapped === true`) under `concurrency > 1` qualify: a serial-run failure had no
 * neighbours to blame. More overlapped failures than worker slots is a real break, not contention, so
 * nothing is retried (`skipped: 'mass_failure'`) and the run fails fast. Pure.
 */
export function planFlakeRetries(results, { concurrency, enabled = true } = {}) {
  const failed = (Array.isArray(results) ? results : []).filter(r => r && r.ok === false)
  if (failed.length === 0) return { candidates: [], skipped: null }
  if (!enabled) return { candidates: [], skipped: 'disabled' }
  if (!(Number.isInteger(concurrency) && concurrency > 1))
    return { candidates: [], skipped: 'serial_run' }
  const candidates = failed.filter(r => r.overlapped === true)
  if (candidates.length === 0) return { candidates: [], skipped: 'no_overlap' }
  if (candidates.length > concurrency) return { candidates: [], skipped: 'mass_failure' }
  return { candidates, skipped: null }
}

/**
 * Re-run every planned candidate once via `rerun(file)`, strictly one at a time (the caller invokes
 * this only after its parallel pool has drained). Returns `flaky` (isolated retry passed) and
 * `failedAgain` (still failing: the caller keeps the hard FAIL). A rerun that throws counts as a
 * failure. Never mutates `results`.
 */
export async function runIsolatedFlakeRetries(
  results,
  { concurrency, enabled = true, rerun } = {},
) {
  const plan = planFlakeRetries(results, { concurrency, enabled })
  const flaky = []
  const failedAgain = []
  for (const first of plan.candidates) {
    let retry = null
    let retryError = null
    try {
      retry = await rerun(first.file)
    } catch (err) {
      retryError = String(err?.message ?? err)
    }
    const entry = { file: first.file, reason: String(first.reason ?? ''), first, retry, retryError }
    if (retry && retry.ok === true) flaky.push(entry)
    else failedAgain.push(entry)
  }
  return {
    concurrency,
    skipped: plan.skipped,
    candidates: plan.candidates.length,
    flaky,
    failedAgain,
  }
}

export const FLAKE_LEDGER_FILE = 'flake-ledger.jsonl'

/** `${KOVO_STATE_DIR:-$HOME/.config/kovo}/flake-ledger.jsonl`. Pure given env. */
export function flakeLedgerPath(env = process.env) {
  const stateDir = String(env?.KOVO_STATE_DIR ?? '').trim()
  return join(
    stateDir || join(String(env?.HOME ?? '').trim() || homedir(), '.config', 'kovo'),
    FLAKE_LEDGER_FILE,
  )
}

/** Commit under test: `git rev-parse HEAD`, else `GITHUB_SHA`, else `'unknown'`. */
export function resolveHeadSha({ root = REPO_ROOT, env = process.env, exec = spawnSync } = {}) {
  const r = exec('git', ['-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' })
  const sha = (r.status ?? 1) === 0 ? String(r.stdout ?? '').trim() : ''
  if (/^[0-9a-f]{7,64}$/i.test(sha)) return sha
  const gh = String(env?.GITHUB_SHA ?? '').trim()
  return /^[0-9a-f]{7,64}$/i.test(gh) ? gh : 'unknown'
}

/** Structured `{ ts, sha, file, reason }` ledger rows for isolated-retry passes. Pure. */
export function flakeLedgerEntries(flaky, { sha, now = () => new Date() } = {}) {
  const ts = now().toISOString()
  return (Array.isArray(flaky) ? flaky : []).map(f => ({
    ts,
    sha: String(sha ?? 'unknown'),
    file: normFile(f.file),
    reason: clip(
      `contention_fail_isolated_pass: ${String(f.reason ?? '')
        .replace(/\s+/g, ' ')
        .trim()}`,
      240,
    ),
  }))
}

/**
 * Append ledger rows as JSONL. An unwritable state dir never fails the run: the outcome is returned
 * (`error` set, `written: 0`) so the caller prints a visible WARN instead.
 */
export function appendFlakeLedger(
  entries,
  { path, append = appendFileSync, mkdir = mkdirSync } = {},
) {
  const rows = Array.isArray(entries) ? entries : []
  if (rows.length === 0) return { path, written: 0, error: null }
  try {
    mkdir(dirname(path), { recursive: true })
    append(path, rows.map(e => `${JSON.stringify(e)}\n`).join(''))
    return { path, written: rows.length, error: null }
  } catch (err) {
    return { path, written: 0, error: String(err?.code ?? err?.message ?? err) }
  }
}

/** Human summary lines for the isolated-retry pass (`FLAKY_PASS` / `FLAKE_RETRY_FAIL` / skip / ledger). Pure. */
export function formatFlakeRetrySummary(outcome, ledger = null) {
  if (!outcome) return []
  const lines = []
  const n = outcome.concurrency
  for (const f of outcome.flaky)
    lines.push(
      `FLAKY_PASS: ${f.file} — failed under concurrency=${n}, passed its isolated retry (first run: ${clip(f.reason, 160)})`,
    )
  for (const f of outcome.failedAgain)
    lines.push(`FLAKE_RETRY_FAIL: ${f.file} — failed again in isolation (hard FAIL)`)
  if (outcome.skipped === 'mass_failure')
    lines.push(
      `FLAKE_RETRY_SKIPPED: more overlapped failures than concurrency=${n} (a real break, not contention); no retries`,
    )
  if (ledger?.written > 0)
    lines.push(`flake-ledger: appended ${ledger.written} row(s) to ${ledger.path}`)
  if (ledger?.error) lines.push(`WARN: flake-ledger not written (${ledger.error}): ${ledger.path}`)
  return lines
}

export const USAGE = `Usage: node scripts/run-fast-tests.mjs --print-adaptive-concurrency
`

export function main(
  argv = process.argv.slice(2),
  {
    env = process.env,
    stdout = s => process.stdout.write(s),
    stderr = s => process.stderr.write(s),
  } = {},
) {
  if (argv.length === 1 && (argv[0] === '-h' || argv[0] === '--help')) {
    stdout(USAGE)
    return 0
  }
  if (argv.length === 1 && argv[0] === '--print-adaptive-concurrency') {
    stdout(`${hostAdaptiveConcurrency(env)}\n`)
    return 0
  }
  stderr(`unknown arguments: ${argv.join(' ') || '(none)'}\n${USAGE}`)
  return 64
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
