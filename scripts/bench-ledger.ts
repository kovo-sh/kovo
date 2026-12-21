/**
 * Versioned benchmark results ledger & held-out seed hygiene (Item #2 / Gap #3).
 *
 * Provides:
 *  - `computeBenchmarkVersion(suite)` — deterministic SHA-256 content hash over benchmark
 *    apps, truth, grader, and lib directories (for both `realistic-bench` and v8 `multihop-saas`).
 *  - `computeEffectiveConfig(opts)` — deterministic SHA-256 fingerprint over all behavior-changing
 *    `KOVO_*` env vars + `deterministicOnly`, `environment`, `approvalPolicy`, `wordlistOn`,
 *    `proofReceiptMode` (never including secrets, salts, tokens, keys, or host paths). Values are
 *    sanitized value-level (`sanitizeConfigValue`): credential-bearing vars (`KOVO_EGRESS_PROXY`,
 *    `KOVO_AUTHORIZED_HEADERS`) and URL/JSON-shaped values persist only as credential-free summaries.
 *  - `appendLedgerRow(row, ledgerPath)` / `readLedgerRows(ledgerPath)` / `compareLedgerRows(a, b)`
 *    — append-only JSONL ledger (gitignored local default `benchmarks/results/ledger.jsonl`; batch-boundary callers
 *      pass an explicit `--ledger`) that refuses cross-version
 *    or cross-config comparisons.
 *  - `loadBurnedSeeds()` / `assertNoBurnedSeeds()` / `drawUnburnedHeldoutSeeds()` — enforces the
 *    committed `benchmarks/realistic-bench/BURNED_SEEDS` burn list and draws `n >= 3` fresh
 *    unburned salted seeds for certification runs.
 */
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { redact } from '../src/server/redact.ts'
import { type BenchmarkSuiteName, type EffectiveConfigSnapshot, stripUrlUserinfo } from './bench-ledger-config.ts'
import { HELDOUT_SEED_FLOOR, resolveRepoPath } from './bench-ledger-seeds.ts'

export {
  defaultExposedSeedsPath,
  type ExposedSeedRecord,
  type ExposedSeedState,
  loadExposedSeedState,
  recordExposedHeldoutSeeds,
} from './lib/heldout-exposed-seed-store.ts'

export const LEDGER_SCHEMA_VERSION = 1 as const
export const DEFAULT_LEDGER_PATH = 'benchmarks/results/ledger.jsonl'
export const DEFAULT_PER_RUN_LEDGER_DIR = 'benchmarks/results/runs'

export {
  type BenchmarkSuiteName,
  type BenchmarkVersionResult,
  computeBenchmarkVersion,
  computeEffectiveConfig,
  type EffectiveConfigInput,
  type EffectiveConfigMismatch,
  EffectiveConfigMismatchError,
  type EffectiveConfigResult,
  type EffectiveConfigSnapshot,
  extractObservedEffectiveConfig,
  type ObservedEffectiveConfig,
  REDACTED_CONFIG_VALUE,
  sanitizeConfigValue,
  SENSITIVE_ENV_KEY_RE,
  stripUrlUserinfo,
} from './bench-ledger-config.ts'
export {
  assertNoBurnedSeeds,
  BURNED_SEEDS_PATH,
  BurnedSeedError,
  CERTIFYING_MIN_HELDOUT_SEEDS,
  drawUnburnedHeldoutSeeds,
  drawUnburnedHeldoutSeedsWithMeta,
  type DrawHeldoutSeedsOptions,
  type DrawHeldoutSeedsResult,
  HELDOUT_SEED_FLOOR,
  loadBurnedSeeds,
} from './bench-ledger-seeds.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function scrubLedgerString(value: string): string {
  return redact(stripUrlUserinfo(value))
}

function scrubLedgerNode(node: unknown, path: string, redactedPaths: string[]): unknown {
  if (typeof node === 'string') {
    const scrubbed = scrubLedgerString(node)
    if (scrubbed !== node) redactedPaths.push(path || '<root>')
    return scrubbed
  }
  if (Array.isArray(node)) return node.map((item, i) => scrubLedgerNode(item, `${path}[${i}]`, redactedPaths))
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {}
    for (const [rawKey, child] of Object.entries(node as Record<string, unknown>)) {
      const key = scrubLedgerString(rawKey)
      const childPath = path ? `${path}.${key}` : key
      if (key !== rawKey) redactedPaths.push(`${childPath}<key>`)
      out[key] = scrubLedgerNode(child, childPath, redactedPaths)
    }
    return out
  }
  return node
}

/**
 * Fail-closed final secret scrub over EVERY string leaf (and key) of a ledger row before it can be
 * persisted: strips URL userinfo and redacts residual credential shapes via the canonical `redact()`.
 * Never silent — redacted field PATHS (never values) are recorded in `notes`. Idempotent.
 */
export function scrubLedgerRowSecrets(row: LedgerRow): LedgerRow {
  const redactedPaths: string[] = []
  const scrubbed = scrubLedgerNode(row, '', redactedPaths) as LedgerRow
  if (redactedPaths.length === 0) return scrubbed
  const note = `ledger-secret-scrub: redacted ${redactedPaths.length} field(s): ${redactedPaths.join(', ')}`
  return { ...scrubbed, notes: [...(scrubbed.notes ?? []), note] }
}

// ---------------------------------------------------------------------------
// Git state & append-only JSONL ledger
// ---------------------------------------------------------------------------

export function resolveGitState(repoRoot: string = REPO_ROOT): { gitSha: string; dirty: boolean } {
  let gitSha = 'unknown'
  let dirty = false
  try {
    gitSha = execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim() || 'unknown'
  } catch { /* non-git dir */ }
  try {
    const status = execFileSync('git', ['status', '--porcelain', '-uno'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
    dirty = status.length > 0
  } catch { /* non-git dir */ }
  return { gitSha, dirty }
}

export interface LedgerRow {
  schemaVersion: typeof LEDGER_SCHEMA_VERSION
  recordedAt: string
  suite: BenchmarkSuiteName
  gitSha: string
  dirty: boolean
  benchmarkVersion: string
  effectiveConfigHash: string
  effectiveConfig?: EffectiveConfigSnapshot
  app: string
  split: 'dev' | 'held-out' | 'sealed'
  mode: string
  llm: 'agentic' | 'deterministic-no-llm'
  seed: number
  repeat: number
  certifying: boolean
  reportable: boolean
  status: 'VALID' | 'INVALID'
  cellState?: 'ok_with_claims' | 'ok_no_claims' | 'failed_inert'
  targets: number
  confirmed: number
  recall: number | null
  headlinePrecision?: number | null
  rawPrecision: number | null
  strictPrecision: number | null
  precision: number | null
  decoyFalsePositives: number
  unmatchedFalsePositives: number
  validUnplantedCount?: number
  /** Observed spend in USD (`0` for legitimate `--no-llm` rows; `null` when agentic cost telemetry is absent). */
  costUsd: number | null
  /** Record-only cost efficiency (`costUsd / confirmed` when `costUsd` is present and `confirmed > 0`, else `null`). Never gated. */
  costPerConfirmed?: number | null
  /** Record-only wasted provider spend (stalls, retries, aborts, truncated calls). Never gated. */
  wastedUsd?: number | null
  durationMs?: number
  /** Optional R2-23 / R2-06 preservation & floor-vs-agentic fields. */
  preservationRatio?: number | null
  floorConfirmed?: number | null
  agenticConfirmed?: number | null
  /** Optional R2-06 worker image & SDK identity fields. */
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  exposedHeldoutSeeds?: number[]
  siteOutcomes?: Record<string, string>
  notes?: string[]
}

/**
 * Compute record-only `costPerConfirmed` (`costUsd / confirmed` when `costUsd` is finite non-negative
 * and `confirmed > 0`, else `null`). Absent cost telemetry (`null`/`undefined`) returns `null`, never `0`.
 * Record-only — never used as a pass/fail gate.
 */
export function computeCostPerConfirmed(costUsd: number | null | undefined, confirmed: number): number | null {
  if (costUsd === null || costUsd === undefined || !Number.isFinite(costUsd) || costUsd < 0) return null
  if (!Number.isFinite(confirmed) || confirmed <= 0) return null
  return costUsd / confirmed
}

export interface ValidateLedgerRowOptions {
  /** Git repository root used for commit existence & HEAD ancestry verification (default `REPO_ROOT`). */
  repoRoot?: string
  /**
   * Skip `git cat-file` / `git merge-base` provenance verification.
   * ONLY for pure unit-test fixtures that do not exercise git provenance — MUST stay `false` in production & promote.
   */
  skipGitCheck?: boolean
}

const GIT_HEX_SHA_RE = /^[0-9a-f]{7,40}$/i

/**
 * Verify that `gitSha` is a non-null 7..40-char hex commit SHA that resolves to a real commit
 * (`git cat-file -e <gitSha>^{commit}`) and is an ancestor of `HEAD`
 * (`git merge-base --is-ancestor <gitSha> HEAD`).
 */
export function verifyGitShaProvenance(gitSha: string, repoRoot: string = REPO_ROOT): void {
  const trimmed = typeof gitSha === 'string' ? gitSha.trim() : ''
  if (!trimmed || !GIT_HEX_SHA_RE.test(trimmed)) {
    throw new Error(`LedgerRow.gitSha must be a valid 7-40 hex commit SHA (got '${String(gitSha)}')`)
  }
  try {
    execFileSync('git', ['cat-file', '-e', `${trimmed}^{commit}`], {
      cwd: repoRoot,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
  } catch {
    throw new Error(`LedgerRow.gitSha '${trimmed}' does not resolve to a commit in git (git cat-file -e failed)`)
  }
  try {
    execFileSync('git', ['merge-base', '--is-ancestor', trimmed, 'HEAD'], {
      cwd: repoRoot,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
  } catch {
    throw new Error(`LedgerRow.gitSha '${trimmed}' is not an ancestor of HEAD (git merge-base --is-ancestor failed)`)
  }
}

function resolveRowWorkerSourceHash(row: LedgerRow): { provided: boolean; value: string | null } {
  const rec = row as unknown as Record<string, unknown>
  const candidates: unknown[] = [
    row.workerSourceHash,
    row.effectiveConfig?.workerSourceHash,
    rec.workerImageSourceHash,
  ]
  let provided = false
  for (const c of candidates) {
    if (c === undefined) continue
    provided = true
    if (typeof c === 'string') {
      const trimmed = c.trim()
      if (trimmed.toLowerCase() === 'unknown' || trimmed.length === 0) {
        return { provided: true, value: trimmed || '' }
      }
      return { provided: true, value: trimmed }
    }
  }
  return { provided, value: null }
}

function isDockerBackedLedgerRow(row: LedgerRow): boolean {
  const backend = row.effectiveConfig?.verifierBackend?.trim().toLowerCase()
  if (backend === 'docker') return true
  if (typeof row.workerImageId === 'string' && row.workerImageId.trim().length > 0) return true
  if (typeof row.effectiveConfig?.workerImageId === 'string' && row.effectiveConfig.workerImageId.trim().length > 0) {
    return true
  }
  return false
}

export function validateLedgerRow(row: LedgerRow, opts: ValidateLedgerRowOptions = {}): void {
  if (row.schemaVersion !== LEDGER_SCHEMA_VERSION) {
    throw new Error(`Unsupported ledger schemaVersion: ${String(row.schemaVersion)}`)
  }
  if (!row.suite || typeof row.suite !== 'string') throw new Error('LedgerRow.suite is required')
  if (!row.benchmarkVersion || !/^[0-9a-f]{16,64}$/i.test(row.benchmarkVersion)) {
    throw new Error(`LedgerRow.benchmarkVersion must be a hex hash (got '${String(row.benchmarkVersion)}')`)
  }
  if (!row.effectiveConfigHash || !/^[0-9a-f]{16,64}$/i.test(row.effectiveConfigHash)) {
    throw new Error(`LedgerRow.effectiveConfigHash must be a hex hash (got '${String(row.effectiveConfigHash)}')`)
  }
  if (!row.gitSha || typeof row.gitSha !== 'string' || !row.gitSha.trim()) {
    throw new Error('LedgerRow.gitSha is required')
  }
  if (!opts.skipGitCheck) {
    verifyGitShaProvenance(row.gitSha, opts.repoRoot ?? REPO_ROOT)
  }
  if (row.certifying === true && row.dirty === true) {
    throw new Error(
      `LedgerRow cannot be certifying=true while dirty=true (suite=${row.suite}, app=${row.app}, gitSha=${row.gitSha})`,
    )
  }
  if (row.certifying === true && row.split !== 'held-out') {
    throw new Error(
      `LedgerRow certifying=true requires split='held-out' (got split='${String(row.split)}', app=${row.app}, seed=${row.seed})`,
    )
  }
  if (row.certifying === true && !(Number.isInteger(row.seed) && row.seed >= HELDOUT_SEED_FLOOR)) {
    throw new Error(
      `LedgerRow certifying=true requires a held-out seed >= ${HELDOUT_SEED_FLOOR} (got seed=${String(row.seed)}, app=${row.app})`,
    )
  }
  if (row.certifying === true) {
    const hashInfo = resolveRowWorkerSourceHash(row)
    const dockerBacked = isDockerBackedLedgerRow(row)
    if (
      (hashInfo.value !== null && (hashInfo.value === '' || hashInfo.value.toLowerCase() === 'unknown'))
      || (dockerBacked && (!hashInfo.value || hashInfo.value.toLowerCase() === 'unknown'))
    ) {
      throw new Error(
        `Certifying Docker LedgerRow refuses unknown or missing workerSourceHash (got '${String(hashInfo.value)}'; build image via 'npm run worker:build')`,
      )
    }
  }
  if (row.status !== 'VALID' && row.status !== 'INVALID') {
    throw new Error(`LedgerRow.status must be 'VALID' or 'INVALID' (got '${String(row.status)}')`)
  }
  if (row.costPerConfirmed !== undefined && row.costPerConfirmed !== null) {
    if (typeof row.costPerConfirmed !== 'number' || !Number.isFinite(row.costPerConfirmed) || row.costPerConfirmed < 0) {
      throw new Error(`LedgerRow.costPerConfirmed must be a finite non-negative number or null (got '${String(row.costPerConfirmed)}')`)
    }
  }
  if (row.wastedUsd !== undefined && row.wastedUsd !== null) {
    if (typeof row.wastedUsd !== 'number' || !Number.isFinite(row.wastedUsd) || row.wastedUsd < 0) {
      throw new Error(`LedgerRow.wastedUsd must be a finite non-negative number or null (got '${String(row.wastedUsd)}')`)
    }
  }
}

/**
 * Resolve the default per-run ledger directory from `KOVO_LEDGER_ROOT` when set,
 * falling back to repo-relative `benchmarks/results/runs`.
 */
export function resolveDefaultPerRunLedgerDir(env: NodeJS.ProcessEnv = process.env): string {
  const override = env.KOVO_LEDGER_ROOT?.trim()
  if (override) return resolve(override)
  return DEFAULT_PER_RUN_LEDGER_DIR
}

/** Resolve a gitignored per-run JSONL ledger file path under `KOVO_LEDGER_ROOT` or `benchmarks/results/runs/<run-id>.jsonl`. */
export function perRunLedgerPath(
  runId?: string,
  runsDir?: string,
): string {
  const effectiveRunsDir = runsDir ?? resolveDefaultPerRunLedgerDir()
  const sanitized = (runId ?? '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
  const stem =
    sanitized || `${new Date().toISOString().replace(/[:.]/g, '-')}-${process.pid}-${randomBytes(3).toString('hex')}`
  const filename = stem.endsWith('.jsonl') ? stem : `${stem}.jsonl`
  return join(effectiveRunsDir, filename)
}

/** Append one validated row to a gitignored per-run JSONL file (default `KOVO_LEDGER_ROOT` or `benchmarks/results/runs/<run-id>.jsonl`). */
export function appendPerRunLedgerRow(
  row: LedgerRow,
  opts: { runId?: string; runsDir?: string; repoRoot?: string; skipGitCheck?: boolean } = {},
): { path: string; row: LedgerRow } {
  const repoRoot = opts.repoRoot ?? REPO_ROOT
  const relPath = perRunLedgerPath(opts.runId, opts.runsDir)
  const written = appendLedgerRow(row, relPath, repoRoot, { repoRoot, skipGitCheck: opts.skipGitCheck })
  return { path: resolveRepoPath(relPath, repoRoot), row: written }
}

/**
 * Append one validated row to the append-only JSONL ledger (default `benchmarks/results/ledger.jsonl`).
 * Every row (including legacy rows re-appended by `promoteLedgerRows`) passes `scrubLedgerRowSecrets`
 * first, so credential material can never reach a per-run or tracked ledger file.
 */
export function appendLedgerRow(
  row: LedgerRow,
  ledgerPath: string = DEFAULT_LEDGER_PATH,
  repoRoot: string = REPO_ROOT,
  validateOpts: ValidateLedgerRowOptions = {},
): LedgerRow {
  const normalized: LedgerRow = scrubLedgerRowSecrets({
    ...row,
    costPerConfirmed: row.costPerConfirmed !== undefined
      ? row.costPerConfirmed
      : computeCostPerConfirmed(row.costUsd, row.confirmed),
    wastedUsd: row.wastedUsd !== undefined ? row.wastedUsd : null,
  })
  validateLedgerRow(normalized, { repoRoot, ...validateOpts })
  const abs = resolveRepoPath(ledgerPath, repoRoot)
  mkdirSync(dirname(abs), { recursive: true })
  appendFileSync(abs, `${JSON.stringify(normalized)}\n`, { encoding: 'utf8', mode: 0o644 })
  return normalized
}

export interface PromoteLedgerOptions {
  targetLedgerPath?: string
  repoRoot?: string
  /** Skip INVALID rows during promotion (default true). */
  requireValid?: boolean
  /** Require certifying === true during promotion (default false). */
  requireCertifying?: boolean
  /**
   * Skip git SHA existence/ancestry checks (unit-test only; default `false` in production promote).
   */
  skipGitCheck?: boolean
}

export interface PromoteLedgerResult {
  promoted: number
  skippedInvalid: number
  skippedNonCertifying: number
  skippedDuplicate: number
  targetPath: string
  rows: LedgerRow[]
}

function ledgerRowFingerprint(row: LedgerRow): string {
  return [
    row.suite,
    row.gitSha,
    row.benchmarkVersion,
    row.effectiveConfigHash,
    row.app,
    row.split,
    row.mode,
    row.llm,
    row.seed,
    row.repeat,
    row.recordedAt,
  ].join('|')
}

function collectJsonlFiles(sourcePath: string): string[] {
  if (!existsSync(sourcePath)) return []
  const st = statSync(sourcePath)
  if (st.isFile()) return [sourcePath]
  if (!st.isDirectory()) return []
  const out: string[] = []
  for (const entry of readdirSync(sourcePath).sort()) {
    const full = join(sourcePath, entry)
    if (statSync(full).isFile() && entry.endsWith('.jsonl')) out.push(full)
  }
  return out
}

/**
 * Promote validated per-run ledger rows into the append-only ledger (local default `benchmarks/results/ledger.jsonl`).
 * Idempotent: rows already present in the target ledger (same fingerprint) are skipped.
 */
export function promoteLedgerRows(
  sourcePaths: string | readonly string[],
  opts: PromoteLedgerOptions = {},
): PromoteLedgerResult {
  const repoRoot = opts.repoRoot ?? REPO_ROOT
  const targetLedgerPath = opts.targetLedgerPath ?? DEFAULT_LEDGER_PATH
  const targetAbs = resolveRepoPath(targetLedgerPath, repoRoot)
  const requireValid = opts.requireValid ?? true
  const requireCertifying = opts.requireCertifying ?? false
  const validateOpts: ValidateLedgerRowOptions = {
    repoRoot,
    skipGitCheck: opts.skipGitCheck ?? false,
  }

  const existingRows = readLedgerRows(targetLedgerPath, repoRoot)
  const seen = new Set(existingRows.map(ledgerRowFingerprint))

  const sources = Array.isArray(sourcePaths) ? sourcePaths : [sourcePaths]
  const files: string[] = []
  for (const src of sources) {
    files.push(...collectJsonlFiles(resolveRepoPath(src, repoRoot)))
  }

  let promoted = 0
  let skippedInvalid = 0
  let skippedNonCertifying = 0
  let skippedDuplicate = 0
  const promotedRows: LedgerRow[] = []

  for (const file of files) {
    // Schema-checked on read; git provenance is enforced once, by `appendLedgerRow`, on rows actually promoted.
    for (const row of readLedgerRows(file, repoRoot)) {
      if (requireValid && row.status !== 'VALID') {
        skippedInvalid += 1
        continue
      }
      if (requireCertifying && !row.certifying) {
        skippedNonCertifying += 1
        continue
      }
      const fp = ledgerRowFingerprint(row)
      if (seen.has(fp)) {
        skippedDuplicate += 1
        continue
      }
      seen.add(fp)
      appendLedgerRow(row, targetLedgerPath, repoRoot, validateOpts)
      promoted += 1
      promotedRows.push(row)
    }
  }

  return {
    promoted,
    skippedInvalid,
    skippedNonCertifying,
    skippedDuplicate,
    targetPath: targetAbs,
    rows: promotedRows,
  }
}

/**
 * Read all rows from a JSONL ledger file (returns `[]` if missing or empty). Rows are schema-checked
 * only: git provenance is an append-time invariant, so historical rows whose commit is not an
 * ancestor of the current HEAD (bisect, older checkout) still read and render.
 */
export function readLedgerRows(ledgerPath: string = DEFAULT_LEDGER_PATH, repoRoot: string = REPO_ROOT): LedgerRow[] {
  const abs = resolveRepoPath(ledgerPath, repoRoot)
  if (!existsSync(abs)) return []
  const raw = readFileSync(abs, 'utf8')
  const rows: LedgerRow[] = []
  const lines = raw.split(/\r?\n/)
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim()
    if (!line || line.startsWith('#')) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch (err) {
      throw new Error(`Invalid JSON on line ${i + 1} of ${abs}: ${(err as Error).message}`)
    }
    const row = parsed as LedgerRow
    validateLedgerRow(row, { repoRoot, skipGitCheck: true })
    rows.push(row)
  }
  return rows
}

export class LedgerComparisonError extends Error {
  readonly reason: 'suite_mismatch' | 'benchmark_version_mismatch' | 'effective_config_mismatch' | 'invalid_row'
  constructor(
    reason: 'suite_mismatch' | 'benchmark_version_mismatch' | 'effective_config_mismatch' | 'invalid_row',
    message: string,
  ) {
    super(message)
    this.name = 'LedgerComparisonError'
    this.reason = reason
  }
}

export interface LedgerComparison {
  suite: BenchmarkSuiteName
  benchmarkVersion: string
  effectiveConfigHash: string
  baselineSha: string
  candidateSha: string
  confirmedDelta: number
  targetsDelta: number
  recallDelta: number | null
  rawPrecisionDelta: number | null
  strictPrecisionDelta: number | null
  fpDelta: number
  costDeltaUsd: number | null
  /** Record-only delta of `costPerConfirmed` (`b - a`), or `null` if unavailable. Never gated. */
  costPerConfirmedDelta?: number | null
  /** Record-only delta of `wastedUsd` (`b - a`), or `null` if unavailable. Never gated. */
  wastedUsdDelta?: number | null
}

/**
 * Compare two ledger rows (baseline `a` -> candidate `b`).
 * Refuses to compare rows across mismatched `suite`, `benchmarkVersion`, or `effectiveConfigHash`,
 * or if either row has `status: 'INVALID'`.
 */
export function compareLedgerRows(a: LedgerRow, b: LedgerRow): LedgerComparison {
  if (a.status === 'INVALID' || b.status === 'INVALID') {
    throw new LedgerComparisonError(
      'invalid_row',
      `Refusing to compare INVALID ledger row(s): a=${a.status} (${a.gitSha}), b=${b.status} (${b.gitSha})`,
    )
  }
  if (a.suite !== b.suite) {
    throw new LedgerComparisonError(
      'suite_mismatch',
      `Refusing to compare rows from different suites: '${a.suite}' vs '${b.suite}'`,
    )
  }
  if (a.benchmarkVersion !== b.benchmarkVersion) {
    throw new LedgerComparisonError(
      'benchmark_version_mismatch',
      `Refusing to compare rows across mismatched benchmarkVersion: ${a.benchmarkVersion.slice(0, 12)} vs ${b.benchmarkVersion.slice(0, 12)}`,
    )
  }
  if (a.effectiveConfigHash !== b.effectiveConfigHash) {
    throw new LedgerComparisonError(
      'effective_config_mismatch',
      `Refusing to compare rows across mismatched effectiveConfigHash: ${a.effectiveConfigHash.slice(0, 12)} vs ${b.effectiveConfigHash.slice(0, 12)}`,
    )
  }

  const aFp = a.decoyFalsePositives + a.unmatchedFalsePositives
  const bFp = b.decoyFalsePositives + b.unmatchedFalsePositives
  const aCpc = a.costPerConfirmed !== undefined ? a.costPerConfirmed : computeCostPerConfirmed(a.costUsd, a.confirmed)
  const bCpc = b.costPerConfirmed !== undefined ? b.costPerConfirmed : computeCostPerConfirmed(b.costUsd, b.confirmed)
  const aWaste = typeof a.wastedUsd === 'number' && Number.isFinite(a.wastedUsd) ? a.wastedUsd : null
  const bWaste = typeof b.wastedUsd === 'number' && Number.isFinite(b.wastedUsd) ? b.wastedUsd : null
  return {
    suite: a.suite,
    benchmarkVersion: a.benchmarkVersion,
    effectiveConfigHash: a.effectiveConfigHash,
    baselineSha: a.gitSha,
    candidateSha: b.gitSha,
    confirmedDelta: b.confirmed - a.confirmed,
    targetsDelta: b.targets - a.targets,
    recallDelta: a.recall !== null && b.recall !== null ? b.recall - a.recall : null,
    rawPrecisionDelta:
      a.rawPrecision !== null && b.rawPrecision !== null ? b.rawPrecision - a.rawPrecision : null,
    strictPrecisionDelta:
      a.strictPrecision !== null && b.strictPrecision !== null
        ? b.strictPrecision - a.strictPrecision
        : null,
    fpDelta: bFp - aFp,
    costDeltaUsd: a.costUsd !== null && b.costUsd !== null ? b.costUsd - a.costUsd : null,
    costPerConfirmedDelta: aCpc !== null && bCpc !== null ? bCpc - aCpc : null,
    wastedUsdDelta: aWaste !== null && bWaste !== null ? bWaste - aWaste : null,
  }
}
