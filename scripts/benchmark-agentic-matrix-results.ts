/**
 * Agentic matrix results: reading a cell's scorecard + meta, matrix totals, the exit code and the rendered tables
 * (split from `benchmark-agentic-matrix.ts`, which re-exports the public symbols).
 */
import { existsSync, readFileSync } from 'node:fs'
import type { EffectiveConfigSnapshot } from './bench-ledger.ts'
import type { MatrixApp, MatrixArgs, MatrixMode } from './benchmark-agentic-matrix-args.ts'
import {
  type CellRunOutcome,
  cellArtifactPaths,
  type MatrixCell,
} from './benchmark-agentic-matrix-cells.ts'
import type { AimdStats } from './benchmark-parallel.ts'
import { type CellReadState, ratioOrNull, ScorecardReader } from './score-primitives.ts'

export interface AssignmentCounts {
  total: number
  completed: number
  failed: number
  canceled: number
  investigationTotal: number
  investigationCompleted: number
  investigationFailed: number
}

export interface FunnelCounts {
  targetVulns: number
  surfaceDiscovered: number
  hypothesisFormed: number
  signalObserved: number
  specSubmitted: number
  zeroLlmConfirmed: number
}

export interface MatrixCellResult {
  app: MatrixApp
  seed: number
  mode: MatrixMode
  seedSet: 'dev' | 'held-out'
  label: string
  ok: boolean
  exitCode: number | null
  runtimeMs: number
  confirmed: number
  targets: number
  precision: number | null
  rawPrecision?: number | null
  strictPrecision?: number | null
  cellState?: CellReadState
  decoyFp: number
  decoys: number
  unmatchedFp: number
  misclassifiedCount?: number
  costUsd: number
  wallMs: number
  surface: number
  facts: number
  assignments: AssignmentCounts
  funnel: FunnelCounts
  failureBuckets: Record<string, number>
  inert: boolean
  workerSessions: boolean
  agenticExpected: boolean
  modelMode: 'agentic' | 'deterministic-no-llm' | 'unknown'
  verifierBackend: string
  timedOut: boolean
  terminalStatus: string
  jsonPath: string
  metaPath: string
  /** Short redacted reason only; never raw child output. */
  error?: string
  lockError: boolean
  /** True when the cell failed closed on configuration (inert/worker/lock/profile). */
  configError: boolean
  /** Observed run.effective_config metadata propagated from benchmark-realistic cell meta. */
  effectiveConfigHash?: string | null
  effectiveConfig?: EffectiveConfigSnapshot
  effectiveConfigObserved?: boolean
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  wordlistOn?: boolean
}

export interface MatrixTotals {
  status: 'VALID' | 'INVALID'
  cells: number
  ok: number
  failed: number
  inert: number
  workerSessionFailures: number
  lockErrors: number
  confirmed: number
  targets: number
  recall: number | null
  precision: number | null
  decoyFp: number
  decoys: number
  unmatchedFp: number
  costUsd: number
  wallMs: number
  surface: number
  facts: number
  assignmentsCompleted: number
  assignmentsFailed: number
  workerFailureRate: number
  costPerFinding: number | null
  funnel: FunnelCounts
  failureBuckets: Record<string, number>
}

interface RawScorecard {
  confirmed?: unknown
  targets?: unknown
  precision?: unknown
  decoyFalsePositives?: unknown
  decoys?: unknown
  unmatchedFalsePositives?: unknown
  totalCostUsd?: unknown
  funnel?: unknown
  failureBuckets?: unknown
}

interface RawMeta {
  model?: { mode?: unknown } | null
  workerSessions?: unknown
  verifierBackend?: unknown
  inert?: unknown
  endpointsDiscovered?: unknown
  facts?: unknown
  assignments?: unknown
  durationMs?: unknown
  timedOut?: unknown
  terminalStatus?: unknown
  effectiveConfigHash?: unknown
  effectiveConfig?: unknown
  effectiveConfigObserved?: unknown
  workerImageId?: unknown
  workerSourceHash?: unknown
  sdkVersion?: unknown
  wordlistOn?: unknown
}

function finite(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

function readJson<T>(path: string): T | null {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T
  } catch {
    return null
  }
}

function emptyFunnel(): FunnelCounts {
  return {
    targetVulns: 0,
    surfaceDiscovered: 0,
    hypothesisFormed: 0,
    signalObserved: 0,
    specSubmitted: 0,
    zeroLlmConfirmed: 0,
  }
}

function readAssignments(raw: unknown): AssignmentCounts {
  const a = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
  return {
    total: finite(a.total),
    completed: finite(a.completed),
    failed: finite(a.failed),
    canceled: finite(a.canceled),
    investigationTotal: finite(a.investigationTotal),
    investigationCompleted: finite(a.investigationCompleted),
    investigationFailed: finite(a.investigationFailed),
  }
}

function readFunnel(raw: unknown): FunnelCounts {
  const f = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
  return {
    targetVulns: finite(f.targetVulns),
    surfaceDiscovered: finite(f.surfaceDiscovered),
    hypothesisFormed: finite(f.hypothesisFormed),
    signalObserved: finite(f.signalObserved),
    specSubmitted: finite(f.specSubmitted),
    zeroLlmConfirmed: finite(f.zeroLlmConfirmed),
  }
}

function readBuckets(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {}
  if (!raw || typeof raw !== 'object') return out
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    const n = finite(value)
    if (n > 0) out[key] = n
  }
  return out
}

/** Extract one short diagnostic line from capped child output (no raw dump kept). */
export function summarizeChildFailure(
  text: string,
  exitCode: number | null,
): { error?: string; lockError: boolean } {
  const lines = text
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
  const errorLine =
    lines.find(line => /^error:/i.test(line)) ??
    lines.find(line => /lock|EADDRINUSE|worker session|inert|preflight/i.test(line))
  const error = (errorLine ?? (exitCode === null ? 'process error' : `exit ${exitCode}`))
    .replace(/\s+/g, ' ')
    .slice(0, 200)
  return {
    error,
    lockError: /lock|process-lock|isolate-data-dir|EADDRINUSE/i.test(error),
  }
}

/** Read a cell's scorecard + meta into structured metrics. */
export function collectCellResult(
  cell: MatrixCell,
  args: Pick<MatrixArgs, 'outDir' | 'noLlm'>,
  outcome: CellRunOutcome,
): MatrixCellResult {
  const { jsonPath, metaPath } = cellArtifactPaths(args.outDir, cell)
  const artifacts = {
    card: readJson<RawScorecard>(jsonPath),
    meta: readJson<RawMeta>(metaPath),
  }
  return buildCellResult(cell, args, outcome, artifacts)
}

/** Failed result of a cell that never launched; artifacts an earlier run left in the out-dir are not its own. */
export function unlaunchedCellResult(
  cell: MatrixCell,
  args: Pick<MatrixArgs, 'outDir' | 'noLlm'>,
  reason: string,
): MatrixCellResult {
  const outcome = { exitCode: null, runtimeMs: 0, output: `error: not launched: ${reason}` }
  return buildCellResult(cell, args, outcome, { card: null, meta: null })
}

function buildCellResult(
  cell: MatrixCell,
  args: Pick<MatrixArgs, 'outDir' | 'noLlm'>,
  outcome: CellRunOutcome,
  { card, meta }: { card: RawScorecard | null; meta: RawMeta | null },
): MatrixCellResult {
  const { jsonPath, metaPath } = cellArtifactPaths(args.outDir, cell)
  const failure = summarizeChildFailure(outcome.output, outcome.exitCode)
  const modelModeRaw = meta?.model?.mode
  const modelMode =
    modelModeRaw === 'agentic' || modelModeRaw === 'deterministic-no-llm' ? modelModeRaw : 'unknown'
  const expectedAgentic = !args.noLlm
  const inert = meta?.inert === true
  const workerSessions = meta?.workerSessions === true
  const costUsd = finite(card?.totalCostUsd)
  const confirmed = finite(card?.confirmed)
  const targets = finite(card?.targets)
  const decoyFp = finite(card?.decoyFalsePositives)
  const decoys = finite(card?.decoys)
  const unmatchedFp = finite(card?.unmatchedFalsePositives)
  const surface = finite(meta?.endpointsDiscovered)
  const facts = finite(meta?.facts)
  const assignments = readAssignments(meta?.assignments)
  const wallMs = finite(meta?.durationMs, outcome.runtimeMs)

  const lockError = failure.lockError
  const producedArtifacts = outcome.exitCode === 0 && card !== null
  const missingProfile = expectedAgentic && modelMode === 'deterministic-no-llm'
  const missingMeta = expectedAgentic && meta === null
  const noWorkerSessions = expectedAgentic && meta !== null && !workerSessions
  const configError =
    inert || lockError || (producedArtifacts && (missingProfile || missingMeta || noWorkerSessions))

  let error: string | undefined
  if (!card) error = `scorecard missing (${failure.error ?? 'no artifact'})`
  else if (outcome.exitCode !== 0) error = failure.error
  else if (inert) error = 'inert agentic run (no facts, findings, or completed investigation)'
  else if (missingProfile) error = 'agentic run missing a model profile (deterministic fallback)'
  else if (missingMeta) error = 'cell meta missing (cannot prove worker sessions)'
  else if (noWorkerSessions) error = 'worker sessions unavailable (verifier cannot run agents)'

  const normalized = ScorecardReader.read(card, {
    exitCode: outcome.exitCode,
    failed: outcome.exitCode !== 0 || card === null,
    inert,
    configError,
    app: cell.app,
    seed: cell.seed,
    split: cell.seedSet,
    mode: cell.mode,
    llm: modelMode === 'deterministic-no-llm' ? 'deterministic-no-llm' : 'agentic',
    durationMs: wallMs,
    error,
  })
  const ok = normalized.state !== 'failed_inert'
  const precision = normalized.headlinePrecision

  const rawEffCfg =
    meta?.effectiveConfig &&
    typeof meta.effectiveConfig === 'object' &&
    !Array.isArray(meta.effectiveConfig)
      ? (meta.effectiveConfig as EffectiveConfigSnapshot)
      : undefined
  const effectiveConfigObserved = meta?.effectiveConfigObserved === true || Boolean(rawEffCfg)
  const effectiveConfigHash =
    typeof meta?.effectiveConfigHash === 'string' && meta.effectiveConfigHash.trim()
      ? meta.effectiveConfigHash.trim()
      : null
  const workerImageId =
    typeof meta?.workerImageId === 'string' && meta.workerImageId.trim()
      ? meta.workerImageId.trim()
      : (rawEffCfg?.workerImageId ?? null)
  const workerSourceHash =
    typeof meta?.workerSourceHash === 'string' && meta.workerSourceHash.trim()
      ? meta.workerSourceHash.trim()
      : (rawEffCfg?.workerSourceHash ?? null)
  const sdkVersion =
    typeof meta?.sdkVersion === 'string' && meta.sdkVersion.trim()
      ? meta.sdkVersion.trim()
      : (rawEffCfg?.sdkVersion ?? null)
  const wordlistOn =
    typeof rawEffCfg?.wordlistOn === 'boolean'
      ? rawEffCfg.wordlistOn
      : typeof meta?.wordlistOn === 'boolean'
        ? meta.wordlistOn
        : undefined

  return {
    app: cell.app,
    seed: cell.seed,
    mode: cell.mode,
    seedSet: cell.seedSet,
    label: cell.label,
    ok,
    exitCode: outcome.exitCode,
    runtimeMs: outcome.runtimeMs,
    confirmed: normalized.confirmed,
    targets: normalized.targets,
    precision,
    rawPrecision: normalized.rawPrecision,
    strictPrecision: normalized.strictPrecision,
    cellState: normalized.state,
    decoyFp: normalized.decoyFalsePositives,
    decoys: normalized.decoys,
    unmatchedFp: normalized.unmatchedFalsePositives,
    misclassifiedCount: normalized.misclassifiedCount,
    costUsd,
    wallMs,
    surface,
    facts,
    assignments,
    funnel: readFunnel(card?.funnel),
    failureBuckets: readBuckets(card?.failureBuckets),
    inert,
    workerSessions,
    agenticExpected: expectedAgentic,
    modelMode,
    verifierBackend: typeof meta?.verifierBackend === 'string' ? meta.verifierBackend : 'unknown',
    timedOut: meta?.timedOut === true,
    terminalStatus: typeof meta?.terminalStatus === 'string' ? meta.terminalStatus : 'unknown',
    jsonPath,
    metaPath,
    ...(error ? { error } : {}),
    lockError,
    configError,
    ...(effectiveConfigHash ? { effectiveConfigHash } : {}),
    ...(rawEffCfg ? { effectiveConfig: rawEffCfg } : {}),
    effectiveConfigObserved,
    ...(workerImageId !== null ? { workerImageId } : {}),
    ...(workerSourceHash !== null ? { workerSourceHash } : {}),
    ...(sdkVersion !== null ? { sdkVersion } : {}),
    ...(wordlistOn !== undefined ? { wordlistOn } : {}),
  }
}

function sumBuckets(results: readonly MatrixCellResult[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const result of results) {
    for (const [key, count] of Object.entries(result.failureBuckets))
      out[key] = (out[key] ?? 0) + count
  }
  return out
}

export function summarizeMatrix(results: readonly MatrixCellResult[]): MatrixTotals {
  const funnel = emptyFunnel()
  for (const result of results) {
    for (const key of Object.keys(funnel) as Array<keyof FunnelCounts>)
      funnel[key] += result.funnel[key]
  }
  const confirmed = results.reduce((n, r) => n + r.confirmed, 0)
  const decoyFp = results.reduce((n, r) => n + r.decoyFp, 0)
  const unmatchedFp = results.reduce((n, r) => n + r.unmatchedFp, 0)
  const assignmentsCompleted = results.reduce((n, r) => n + r.assignments.investigationCompleted, 0)
  const assignmentsFailed = results.reduce((n, r) => n + r.assignments.investigationFailed, 0)
  const agentic = results.filter(r => r.modelMode !== 'deterministic-no-llm')
  const agenticCompleted = agentic.reduce((n, r) => n + r.assignments.investigationCompleted, 0)
  const agenticFailed = agentic.reduce((n, r) => n + r.assignments.investigationFailed, 0)
  const costUsd = results.reduce((n, r) => n + r.costUsd, 0)
  const tpPlusFp = confirmed + decoyFp + unmatchedFp
  const failed = results.filter(r => !r.ok || r.cellState === 'failed_inert').length
  const status: 'VALID' | 'INVALID' = failed > 0 ? 'INVALID' : 'VALID'
  const targets = results.reduce((n, r) => n + r.targets, 0)
  const recall = failed > 0 ? null : ratioOrNull(confirmed, targets)
  return {
    status,
    cells: results.length,
    ok: results.length - failed,
    failed,
    inert: results.filter(r => r.inert).length,
    workerSessionFailures: results.filter(r => r.agenticExpected && !r.workerSessions).length,
    lockErrors: results.filter(r => r.lockError).length,
    confirmed,
    targets,
    recall,
    precision: ratioOrNull(confirmed, tpPlusFp),
    decoyFp,
    decoys: results.reduce((n, r) => n + r.decoys, 0),
    unmatchedFp,
    costUsd,
    wallMs: results.reduce((n, r) => n + r.wallMs, 0),
    surface: results.reduce((n, r) => n + r.surface, 0),
    facts: results.reduce((n, r) => n + r.facts, 0),
    assignmentsCompleted,
    assignmentsFailed,
    workerFailureRate:
      agenticCompleted + agenticFailed ? agenticFailed / (agenticCompleted + agenticFailed) : 0,
    costPerFinding: confirmed ? costUsd / confirmed : null,
    funnel,
    failureBuckets: sumBuckets(results),
  }
}

/** Configuration failures are exit 2 (fail closed); ordinary cell failures are exit 1. */
export function matrixExitCode(results: readonly MatrixCellResult[]): number {
  if (results.some(r => r.configError)) return 2
  return results.some(r => !r.ok) ? 1 : 0
}

const pct = (n: number | null): string => (n === null ? 'n/a' : `${(n * 100).toFixed(1)}%`)

export function renderMatrixTable(results: readonly MatrixCellResult[]): string {
  const header = [
    'cell'.padEnd(34),
    'conf'.padEnd(9),
    'prec'.padEnd(7),
    'decoyFP'.padEnd(8),
    'unmFP'.padEnd(6),
    'cost'.padEnd(8),
    'wall'.padEnd(7),
    'surf'.padEnd(5),
    'facts'.padEnd(6),
    'assign'.padEnd(9),
    'inert'.padEnd(6),
    'ws'.padEnd(3),
    'status',
  ].join(' ')
  const lines = ['', header, '-'.repeat(header.length)]
  for (const r of results) {
    const wall = `${Math.round(r.wallMs / 1000)}s`
    lines.push(
      [
        r.label.padEnd(34),
        `${r.confirmed}/${r.targets}`.padEnd(9),
        pct(r.precision).padEnd(7),
        String(r.decoyFp).padEnd(8),
        String(r.unmatchedFp).padEnd(6),
        `$${r.costUsd.toFixed(3)}`.padEnd(8),
        wall.padEnd(7),
        String(r.surface).padEnd(5),
        String(r.facts).padEnd(6),
        `${r.assignments.investigationCompleted}/${r.assignments.investigationFailed}`.padEnd(9),
        (r.inert ? 'YES' : 'no').padEnd(6),
        (r.workerSessions ? 'yes' : 'no').padEnd(3),
        r.ok ? 'ok' : 'FAIL',
      ].join(' '),
    )
    if (!r.ok) lines.push(`  ! ${r.label}: ${r.error ?? 'failed'}`)
  }
  return lines.join('\n')
}

export function renderMatrixSummary(totals: MatrixTotals): string {
  const costPerFinding =
    totals.costPerFinding === null ? 'n/a' : `$${totals.costPerFinding.toFixed(3)}`
  const metricsLine =
    totals.status === 'INVALID'
      ? `INVALID (${totals.failed}/${totals.cells} cell(s) failed; aggregate recall suppressed) ` +
        `precision=${pct(totals.precision)} decoyFP=${totals.decoyFp}/${totals.decoys} unmatchedFP=${totals.unmatchedFp} ` +
        `cost=$${totals.costUsd.toFixed(3)} cost/finding=${costPerFinding} wall=${Math.round(totals.wallMs / 1000)}s ` +
        `surface=${totals.surface} facts=${totals.facts}`
      : `confirmed=${totals.confirmed}/${totals.targets} recall=${pct(totals.recall)} precision=${pct(totals.precision)} ` +
        `decoyFP=${totals.decoyFp}/${totals.decoys} unmatchedFP=${totals.unmatchedFp} cost=$${totals.costUsd.toFixed(3)} ` +
        `cost/finding=${costPerFinding} wall=${Math.round(totals.wallMs / 1000)}s surface=${totals.surface} facts=${totals.facts}`
  return [
    '',
    `TOTAL cells=${totals.cells} ok=${totals.ok} failed=${totals.failed} inert=${totals.inert} ` +
      `workerSessionFailures=${totals.workerSessionFailures} lockErrors=${totals.lockErrors} status=${totals.status}`,
    metricsLine,
    `assignments completed=${totals.assignmentsCompleted} failed=${totals.assignmentsFailed} ` +
      `workerFailureRate=${pct(totals.workerFailureRate)}`,
    `funnel=${JSON.stringify(totals.funnel)}`,
    `failureBuckets=${JSON.stringify(totals.failureBuckets)}`,
  ].join('\n')
}

export interface ParallelStatus {
  gate: AimdStats | null
  gatePort: number | null
  pauses: Array<{ at: number; reason: string; memGiB: number; workers: number; resumedAt?: number }>
  orphans: number | null
}

export function renderParallelStatus(status: ParallelStatus): string {
  const gate = status.gate
    ? `gate=max${status.gate.limit} peak=${status.gate.peak} queued=${status.gate.queued} ` +
      `429=${status.gate.rateLimited} retries=${status.gate.retries}`
    : 'gate=off'
  const pauses = status.pauses.length
    ? status.pauses
        .map(
          p =>
            `${p.reason}@${Math.round(p.at / 1000)}s(` +
            `${p.memGiB.toFixed(1)}GiB/${p.workers}w${p.resumedAt ? ` resume@${Math.round(p.resumedAt / 1000)}s` : ',open'})`,
        )
        .join(' ')
    : 'none'
  return `parallel ${gate} pauses=${status.pauses.length} [${pauses}] orphans=${status.orphans ?? 'unknown (docker ps failed)'}`
}
