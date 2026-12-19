#!/usr/bin/env node
/**
 * `$0`-LLM hot-file single-read diet gate (BG-FILE-DIET: b). Picks high-churn, non-test source / script files
 * that exceed the `read_file` single-read boundary (> 800 lines OR > 46,080 bytes) for off-peak / idle-cluster
 * modularization, and yields whenever the cluster is busy, main is red, or Claude quota is tight.
 *
 * Yield order (first match wins, `{ action: "YIELD", reason }`):
 *   main_red_lock            `<gate state dir>/main-red.lock` exists (lib/kovo-state-dir.mts `gate`)
 *   worker_registry_unreadable  registry exists but is not valid JSON (fail closed)
 *   active_p0_wave           a running non-diet, non-research worker in `${KOVO_STATE_DIR}/worker-registry.json`
 *   pool_status_unavailable  `pool-scheduler.mjs status --json` (or `--pool-json`) failed / unparseable
 *   claude_quota_guard       weekly Claude quota consumed >= 90% (usageQuota.weeklyPct is the REMAINING %);
 *                            non-CLI `agy-usage-non-cli` readings never count (`claudeQuotaWeeklyUsedPct`)
 *   low_cluster_headroom     best online headless node (else best online node) effectiveFreeRatio < 40%
 *   lease_set_truncated      the shared lease scan truncated, so exclusion would be incomplete (fail closed)
 *
 * Candidates: tracked `src|scripts|worker|packages/**.{ts,tsx,mjs,js}` minus `tests/` and `*.test.*`, over either
 * boundary, minus every dirty file in a non-main worktree (`bug-hunt-gate.mjs` `activeLeases`). Ranked by 30-day
 * git edit count, ties by descending `max(lines/800, bytes/46080)`. `isKernel` comes from
 * `scripts/kernel-manifest.json` (+ `src/server/kernel/**`) and routes dispatch through `--kernel-review`.
 * `kind` is AST-structural: `data-table` when pure-literal data nodes cover >= half the file, else `code-module`.
 *
 * Usage: node scripts/single-read-diet-gate.mjs [--json] [--dry-run] [--ignore-active-workers]
 *          [--pool-json <path>] [--state-dir <dir>] [--repo-dir <dir>]
 *   --state-dir  worker registry dir (else KOVO_STATE_DIR, else ~/.config/kovo); also the main-red.lock dir (else
 *                the `gate` dir of lib/kovo-state-dir.mts).
 *   --dry-run  also scan + list candidates when yielding (inspection only; the gate never writes state).
 * Exit: 0 ok (DISPATCH or YIELD) | 1 bad usage | 2 git / manifest failure.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { activeLeases } from './bug-hunt-gate.mjs'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { claudeQuotaWeeklyUsedPct } from './next-council-gate.mjs'
import { readJson, reconcileRegistry } from './sync-priorities.mjs'

/** Antigravity `read_file` single-read platform boundaries. */
export const READ_LINE_BOUNDARY = 800
export const READ_BYTE_BOUNDARY = 46_080
export const QUOTA_CONSUMED_YIELD_PCT = 90
export const HEADROOM_YIELD_RATIO = 0.4
export const DATA_TABLE_COVERAGE = 0.5
const CHURN_WINDOW = '30.days'
const SCAN_ROOTS = Object.freeze(['src', 'scripts', 'worker', 'packages'])
const SOURCE_RE = /\.(ts|tsx|mjs|js)$/
const TEST_PATH_RE = /(^|\/)tests\/|\.test\./
const KERNEL_DIR = 'src/server/kernel/'
const DIET_WORKER_RE = /(^|[/:_-])diet([/:_-]|$)/i
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))

const fail = (message, exitCode = 2) => Object.assign(new Error(message), { exitCode })

function git(repo, args) {
  try {
    const opts = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 << 20 }
    return execFileSync('git', ['-C', repo, ...args], opts)
  } catch (err) {
    const why = String(err.stderr || err.message)
      .split('\n')
      .find(Boolean)
    throw fail(`git ${args[0]} failed in ${repo}: ${why}`)
  }
}

/** Running non-diet, non-research workers (dead PIDs are reconciled away by the shared registry reader). */
export function activeP0Workers(registryPath, { now = Date.now(), isAlive } = {}) {
  if (!existsSync(registryPath)) return { workers: [], unreadable: false }
  const raw = readJson(registryPath)
  if (raw === null) return { workers: [], unreadable: true }
  const reg = reconcileRegistry(raw, { now, ...(isAlive ? { isAlive } : {}) })
  const workers = Object.entries(reg.workers)
    .filter(([, w]) => w.status === 'running' && w.mode !== 'research')
    .filter(
      ([key, w]) => ![key, w.stream, w.branch].some(s => DIET_WORKER_RE.test(String(s ?? ''))),
    )
    .map(([key, w]) => ({
      stream: w.stream ?? key,
      branch: w.branch ?? null,
      mode: w.mode ?? null,
    }))
  return { workers, unreadable: false }
}

/** Pool status JSON from `--pool-json` or a live `pool-scheduler.mjs status --json`; null when unavailable. */
export function readPoolStatus(poolJsonPath) {
  try {
    if (poolJsonPath) return JSON.parse(readFileSync(poolJsonPath, 'utf8'))
    const opts = { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 90_000 }
    const out = execFileSync(
      process.execPath,
      [join(SCRIPT_DIR, 'pool-scheduler.mjs'), 'status', '--json'],
      opts,
    )
    return JSON.parse(out)
  } catch (err) {
    process.stderr.write(
      `single-read-diet-gate: pool status unavailable: ${String(err.message).split('\n')[0]}\n`,
    )
    return null
  }
}

/**
 * Claude weekly consumed % and best headless (else any online) node headroom. Quota semantics are shared with
 * `next-council-gate.mjs` (one classifier): `agy-usage-non-cli` snapshots, which `pool-scheduler.mjs` already
 * classifies as tier `full`, never count toward `claude_quota_guard`.
 */
export function poolSignals(pool) {
  const weeklyConsumedPct = claudeQuotaWeeklyUsedPct(pool)
  const online = (Array.isArray(pool?.nodes) ? pool.nodes : []).filter(
    n => n?.online && Number.isFinite(n?.headroom?.effectiveFreeRatio),
  )
  const headless = online.filter(n => !n.interactive)
  const scope = headless.length ? 'headless' : online.length ? 'any-online' : 'none'
  const ratios = (headless.length ? headless : online).map(n => n.headroom.effectiveFreeRatio)
  const best = ratios.length ? Math.max(...ratios) : 0
  return {
    weeklyConsumedPct,
    poolHeadroomPct: Math.round(best * 10_000) / 100,
    headroomScope: scope,
  }
}

export function loadKernelFiles(repo) {
  const path = join(repo, 'scripts', 'kernel-manifest.json')
  let manifest
  try {
    manifest = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`kernel manifest unreadable (${path}): ${err.message}`)
  }
  if (!Array.isArray(manifest?.files)) throw fail(`kernel manifest has no files[] (${path})`)
  return new Set(manifest.files.map(String))
}

const isDataLeaf = n =>
  ts.isStringLiteral(n) ||
  ts.isNoSubstitutionTemplateLiteral(n) ||
  ts.isNumericLiteral(n) ||
  n.kind === ts.SyntaxKind.TrueKeyword ||
  n.kind === ts.SyntaxKind.FalseKeyword ||
  n.kind === ts.SyntaxKind.NullKeyword ||
  (ts.isPrefixUnaryExpression(n) && ts.isNumericLiteral(n.operand))

/** True when `n` is pure literal data (leaves, arrays/objects of literals, `as const` / parenthesized wrappers). */
export function isPureData(n) {
  if (isDataLeaf(n)) return true
  if (isTransparentExpressionWrapper(n)) return isPureData(unwrapExpression(n))
  if (ts.isArrayLiteralExpression(n)) return n.elements.every(isPureData)
  if (ts.isObjectLiteralExpression(n)) {
    return n.properties.every(
      p =>
        ts.isPropertyAssignment(p) &&
        !ts.isComputedPropertyName(p.name) &&
        isPureData(p.initializer),
    )
  }
  return false
}

/** `data-table` when maximal pure-literal data nodes cover >= DATA_TABLE_COVERAGE of the file's characters. */
export function classifyKind(file, text) {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false)
  let covered = 0
  const visit = n => {
    if (
      (ts.isArrayLiteralExpression(n) || ts.isObjectLiteralExpression(n) || isDataLeaf(n)) &&
      isPureData(n)
    ) {
      covered += n.getEnd() - n.getStart(sf)
      return
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return text.length && covered / text.length >= DATA_TABLE_COVERAGE ? 'data-table' : 'code-module'
}

function countLines(buf) {
  let n = 0
  for (const b of buf) if (b === 10) n++
  return buf.length && buf[buf.length - 1] !== 10 ? n + 1 : n
}

/** Every tracked non-test source file over either single-read boundary (regular files only). */
export function scanOverLimit(repo) {
  const files = git(repo, ['ls-files', '-z', '--', ...SCAN_ROOTS])
    .split('\0')
    .filter(Boolean)
  const over = []
  for (const file of files) {
    if (!SOURCE_RE.test(file) || TEST_PATH_RE.test(file)) continue
    const abs = join(repo, file)
    if (!existsSync(abs) || !lstatSync(abs).isFile()) continue
    const buf = readFileSync(abs)
    const lines = countLines(buf)
    const bytes = buf.length
    if (lines > READ_LINE_BOUNDARY || bytes > READ_BYTE_BOUNDARY)
      over.push({ file, lines, bytes, buf })
  }
  return over
}

/** Per-path edit count over the churn window. */
export function churnCounts(repo) {
  const out = git(repo, [
    'log',
    `--since=${CHURN_WINDOW}`,
    '--no-merges',
    '--name-only',
    '--format=',
    '--',
    ...SCAN_ROOTS,
  ])
  const counts = new Map()
  for (const f of out.split('\n')) if (f) counts.set(f, (counts.get(f) ?? 0) + 1)
  return counts
}

const overRatio = c => Math.max(c.lines / READ_LINE_BOUNDARY, c.bytes / READ_BYTE_BOUNDARY)

export function rankCandidates(repo, { leaseFiles = new Set() } = {}) {
  const over = scanOverLimit(repo)
  const kernelFiles = loadKernelFiles(repo)
  const churn = churnCounts(repo)
  const all = over.map(({ file, lines, bytes, buf }) => {
    const isKernel = kernelFiles.has(file) || file.startsWith(KERNEL_DIR)
    return {
      file,
      lines,
      bytes,
      edits30d: churn.get(file) ?? 0,
      overLimitRatio: Math.round(overRatio({ lines, bytes }) * 1000) / 1000,
      isKernel,
      kind: classifyKind(file, buf.toString('utf8')),
      recommendedDispatchFlags: isKernel ? '--kernel-review --auto-merge' : '--auto-merge',
    }
  })
  const candidates = all
    .filter(c => !leaseFiles.has(c.file))
    .sort(
      (a, b) =>
        b.edits30d - a.edits30d ||
        b.overLimitRatio - a.overLimitRatio ||
        a.file.localeCompare(b.file),
    )
  return {
    totalOverLimit: all.length,
    kernelOverLimit: all.filter(c => c.isKernel).length,
    leaseExcluded: all.length - candidates.length,
    candidates,
  }
}

/** main-red.lock text, or null when absent (a lock cleared between stat and read is absent, not a crash). */
function readLockText(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw fail(`main-red.lock unreadable (${path}): ${err?.code ?? err?.message}`)
  }
}

export function evaluateDietGate({
  repo,
  stateDir,
  gateStateDir,
  poolJson,
  ignoreActiveWorkers,
  dryRun,
  isAlive,
}) {
  const redLock = join(gateStateDir, 'main-red.lock')
  const registry = join(stateDir, 'worker-registry.json')
  const base = {
    totalOverLimit: null,
    kernelOverLimit: null,
    candidates: [],
    activeLeaseFilesCount: null,
  }
  let yieldOut = null
  let signals = { weeklyConsumedPct: null, poolHeadroomPct: null, headroomScope: null }
  const yieldWith = (reason, extra = {}) => (yieldOut ??= { action: 'YIELD', reason, ...extra })

  const lockText = readLockText(redLock)
  if (lockText !== null) {
    const why = lockText.split('\n')[0].trim().slice(0, 200) || null // kovo-cap: render:lock-headline
    yieldWith('main_red_lock', { redLock, redLockReason: why })
  }
  if (!yieldOut && !ignoreActiveWorkers) {
    const { workers, unreadable } = activeP0Workers(registry, isAlive ? { isAlive } : {})
    if (unreadable) yieldWith('worker_registry_unreadable', { registry })
    else if (workers.length) yieldWith('active_p0_wave', { activeWorkers: workers })
  }
  if (!yieldOut) {
    const pool = readPoolStatus(poolJson)
    if (!pool) yieldWith('pool_status_unavailable')
    else {
      signals = poolSignals(pool)
      if (
        signals.weeklyConsumedPct != null &&
        signals.weeklyConsumedPct >= QUOTA_CONSUMED_YIELD_PCT
      ) {
        yieldWith('claude_quota_guard')
      } else if (signals.poolHeadroomPct < HEADROOM_YIELD_RATIO * 100)
        yieldWith('low_cluster_headroom')
    }
  }
  if (yieldOut && !dryRun) return { ...yieldOut, ...base, ...signals }

  const leases = activeLeases(repo)
  if (!yieldOut && leases.activeLeaseFilesTruncated) yieldWith('lease_set_truncated')
  const ranked = rankCandidates(repo, { leaseFiles: new Set(leases.activeLeaseFiles) })
  const action = yieldOut ? yieldOut : { action: ranked.candidates.length ? 'DISPATCH' : 'YIELD' }
  if (!yieldOut && !ranked.candidates.length) action.reason = 'no_candidates'
  return { ...action, ...ranked, activeLeaseFilesCount: leases.activeLeaseFiles.length, ...signals }
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  'dry-run': { type: 'boolean', default: false },
  'ignore-active-workers': { type: 'boolean', default: false },
  'pool-json': { type: 'string' },
  'state-dir': { type: 'string' },
  'repo-dir': { type: 'string', default: '.' },
}

export function main(
  argv = process.argv.slice(2),
  out = s => process.stdout.write(s),
  env = process.env,
) {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const override = values['state-dir'] ? resolve(values['state-dir']) : null
    const stateDir = override ?? resolveKovoStateDir(env)
    const gateStateDir = override ?? resolveKovoStatePath('gate', env)
    const result = evaluateDietGate({
      repo: resolve(values['repo-dir']),
      stateDir,
      gateStateDir,
      poolJson: values['pool-json'] ? resolve(values['pool-json']) : null,
      ignoreActiveWorkers: values['ignore-active-workers'],
      dryRun: values['dry-run'],
    })
    out(`${JSON.stringify(result, null, values.json ? 0 : 2)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`single-read-diet-gate: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
