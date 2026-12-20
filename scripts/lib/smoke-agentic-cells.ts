// Scorecard accounting, Tier 1 cell planning and cell runners for the smoke battery.

import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

import { normalizeRole } from '../../src/server/oracle-invariants.ts'
import { start as startZeroVulnTrap } from '../../tests/fixtures/fp-traps/zero-vuln.ts'
import {
  bestSnapshotDir,
  computeCellAccounting,
  countCrashes,
  metaPath,
  readJson,
  readLog,
  resolveLiftBaseline,
  scorecardPath,
  snapshotDir,
  type MetaLike,
  type ResolvedLiftBaseline,
  type ScorecardLike,
} from './smoke-agentic-accounting.ts'
import { rotateSecondApp } from './smoke-agentic-corpus.ts'
import { selectWorseLiftRun, type CellMetrics } from './smoke-agentic-gates.ts'
import { spawnLogged } from './smoke-agentic-process.ts'
import { DEFAULT_OUT, HARDENED_NODE_FLAGS, type SmokeArgs } from './smoke-agentic-shared.ts'
import {
  assignmentP50Ms,
  confirmedVulnerabilityCounts,
  latestRunState,
  runtimeConfirmedFindingIds,
  spentUsd,
  type VulnerabilityCounts,
} from './smoke-agentic-sqlite.ts'

interface CellPlan {
  id: string
  kind: CellMetrics['kind']
  app: string
  source: 'snapshot' | 'cold' | 'local'
  outDir: string
  args: string[]
  snapshot?: string
  command: string
}

export function planTierOne(opts: SmokeArgs): CellPlan[] {
  const rotation = rotateSecondApp({ cellIndex: opts.cellIndex })
  const liftSnapshot = bestSnapshotDir(snapshotDir(opts.snapshotRoot, 'acme-saas', opts.seed))
  const rotationSnapshot = bestSnapshotDir(snapshotDir(opts.snapshotRoot, rotation, opts.seed))
  return [
    {
      id: 'lift',
      kind: 'lift',
      app: 'acme-saas',
      source: liftSnapshot ? 'snapshot' : 'cold',
      outDir: join(opts.outDir, 'cells', 'lift'),
      ...(liftSnapshot
        ? { snapshot: liftSnapshot }
        : { snapshot: snapshotDir(opts.snapshotRoot, 'acme-saas', opts.seed) }),
      command: 'node scripts/benchmark-realistic.ts',
      args: ['--app', 'acme-saas'],
    },
    {
      id: 'rotation',
      kind: 'rotation',
      app: rotation,
      source: rotationSnapshot ? 'snapshot' : 'cold',
      outDir: join(opts.outDir, 'cells', 'rotation'),
      ...(rotationSnapshot
        ? { snapshot: rotationSnapshot }
        : { snapshot: snapshotDir(opts.snapshotRoot, rotation, opts.seed) }),
      command: 'node scripts/benchmark-realistic.ts',
      args: ['--app', rotation],
    },
    {
      id: 'trap',
      kind: 'trap',
      app: 'zero-vuln',
      source: 'local',
      outDir: join(opts.outDir, 'cells', 'trap'),
      command: `node ${HARDENED_NODE_FLAGS.join(' ')} scripts/cli.ts`,
      args: ['scan'],
    },
  ]
}

function realisticArgs(plan: CellPlan, opts: SmokeArgs): string[] {
  const durationMs = opts.durationSec * 1000
  return [
    '--app',
    plan.app,
    '--seed',
    String(opts.seed),
    '--mode',
    'grey-box',
    '--max-duration-ms',
    String(durationMs),
    '--budget-usd',
    String(opts.budgetUsdPerCell),
    '--max-rps',
    '50',
    '--concurrency',
    '1',
    '--worker-concurrency',
    '6',
    '--out-dir',
    plan.outDir,
    '--data-dir',
    join(plan.outDir, 'data'),
    ...(plan.source === 'snapshot'
      ? ['--resume-snapshot', plan.snapshot!]
      : ['--snapshot-after-floor', plan.snapshot!]),
  ]
}

function baseEnv(opts: SmokeArgs): NodeJS.ProcessEnv {
  return {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_DATA_DIR: opts.dataDir,
  }
}

async function prepareIsolated(
  sourceDataDir: string,
  dataDir: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  try {
    const { prepareIsolatedDataDir } = await import('../benchmark-realistic.ts')
    prepareIsolatedDataDir({ sourceDataDir, targetDir: dataDir })
    return { ok: true }
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) }
  }
}

// ---------------------------------------------------------------------------
// Tier 1 cells
// ---------------------------------------------------------------------------

export async function runRealisticCell(plan: CellPlan, opts: SmokeArgs): Promise<CellMetrics> {
  mkdirSync(plan.outDir, { recursive: true, mode: 0o700 })
  const dataDir = join(plan.outDir, 'data')
  const prepared = await prepareIsolated(opts.dataDir, dataDir)
  if (!prepared.ok) {
    return emptyCell(plan, { error: `data dir preflight failed: ${prepared.reason}` })
  }
  const logPath = join(plan.outDir, 'run.log')
  // The out dir is fixed per cell: a previous run's card must never be scored for a run that crashed or hard-stopped.
  for (const stale of [
    scorecardPath(plan.outDir, plan.app, opts.seed),
    metaPath(plan.outDir, plan.app, opts.seed),
  ]) {
    rmSync(stale, { force: true })
  }
  const result = await spawnLogged({
    command: 'node',
    args: ['scripts/benchmark-realistic.ts', ...realisticArgs(plan, opts)],
    cwd: opts.repoRoot,
    env: baseEnv(opts),
    logPath,
    docker: true,
    killAfterMs: opts.durationSec * 1000 + 180_000,
  })
  const card = readJson<ScorecardLike>(scorecardPath(plan.outDir, plan.app, opts.seed))
  const meta = readJson<MetaLike>(metaPath(plan.outDir, plan.app, opts.seed))
  const resolvedBaseline =
    plan.kind === 'lift'
      ? resolveLiftBaseline({
          floorScorecard: opts.floorScorecard,
          snapshotRoot: opts.snapshotRoot,
          defaultSnapshotRoot: join(DEFAULT_OUT, 'snapshots'),
          snapshotDir: plan.snapshot,
          app: plan.app,
          seed: opts.seed,
          liftTargets: card?.targets,
        })
      : null
  if (
    plan.kind === 'lift' &&
    plan.source === 'cold' &&
    resolvedBaseline?.source === 'snapshot-counts'
  ) {
    const baselineDest = join(
      opts.snapshotRoot,
      'baseline',
      `${plan.app}-seed${opts.seed}-grey-box.json`,
    )
    if (!existsSync(baselineDest)) {
      mkdirSync(dirname(baselineDest), { recursive: true, mode: 0o700 })
      const capturedSnapDir = plan.snapshot
        ? (bestSnapshotDir(plan.snapshot) ?? plan.snapshot)
        : null
      const capturedSnapIds = capturedSnapDir
        ? runtimeConfirmedFindingIds(join(capturedSnapDir, 'kovo.sqlite'))
        : new Set<string>()
      const floorVulns =
        capturedSnapIds.size > 0
          ? (card?.vulns ?? [])
              .filter(vuln => (vuln.matchedFindingIds ?? []).some(id => capturedSnapIds.has(id)))
              .map(vuln => ({
                siteId: vuln.siteId,
                outcome: 'confirmed',
                matchedFindingIds: vuln.matchedFindingIds,
              }))
          : []
      const baselineCard: ScorecardLike = {
        ...resolvedBaseline.card,
        ...(floorVulns.length > 0 ? { confirmed: floorVulns.length, vulns: floorVulns } : {}),
      }
      writeFileSync(
        baselineDest,
        `${JSON.stringify({ ...baselineCard, source: 'snapshot-after-floor' }, null, 2)}\n`,
        { mode: 0o600 },
      )
    }
  }
  const dbPath =
    plan.source === 'snapshot'
      ? join(plan.outDir, 'data', `${plan.app}-seed${opts.seed}-grey-box-resume`, 'kovo.sqlite')
      : join(dataDir, 'kovo.sqlite')
  const snapshotDbDir =
    plan.source === 'snapshot' && plan.snapshot
      ? (bestSnapshotDir(plan.snapshot) ?? plan.snapshot)
      : null
  const snapshotFindingIds = snapshotDbDir
    ? runtimeConfirmedFindingIds(join(snapshotDbDir, 'kovo.sqlite'))
    : undefined
  const resumedFindingIds =
    plan.source === 'snapshot' && existsSync(dbPath)
      ? runtimeConfirmedFindingIds(dbPath)
      : undefined
  const baseline = resolvedBaseline?.card ?? null
  const accounting = computeCellAccounting({
    kind: plan.kind,
    source: plan.source,
    card,
    baseline,
    liftBaseline: opts.liftBaseline,
    snapshotFindingIds,
    resumedFindingIds,
  })
  const log = readLog(logPath)
  const costUsd = card?.totalCostUsd ?? spentUsd(dbPath)
  const error =
    realisticCellError(result) ??
    (costUsd === null ? 'cell DB unreadable (cost not measurable)' : undefined)
  return {
    id: plan.id,
    kind: plan.kind,
    app: plan.app,
    source: plan.source,
    targets: card?.targets ?? 0,
    confirmed: accounting.confirmed,
    precision: card?.precision ?? 0,
    decoyFalsePositives: card?.decoyFalsePositives ?? 0,
    unmatchedFalsePositives: card?.unmatchedFalsePositives ?? 0,
    netNew: accounting.netNew,
    floorConfirmed: accounting.floorConfirmed,
    floorPreserved: accounting.floorPreserved,
    conversion: accounting.conversion,
    costUsd: costUsd ?? 0,
    p50AssignmentMs: assignmentP50Ms(dbPath),
    completedAssignments: meta?.assignments?.completed ?? 0,
    wallMs: meta?.durationMs ?? result.wallMs,
    crashes: countCrashes(`${log}\n${(meta?.notes ?? []).join('\n')}`),
    ...(error ? { error } : {}),
  }
}

/** A non-zero harness exit or the battery's hard stop is a cell error even when a (fresh) scorecard was written. */
export function realisticCellError(result: {
  code: number | null
  timedOut: boolean
}): string | undefined {
  if (result.timedOut)
    return `battery hard stop: harness exceeded its wall budget (exit ${result.code})`
  return result.code !== 0 ? `harness exit ${result.code}` : undefined
}

/** Run statuses a deliberate CLI budget / deadline stop persists alongside exit 1 (any other exit 1 is a crash). */
const BUDGET_STOP_RUN_STATUSES: ReadonlySet<string> = new Set(['budget_paused', 'stopped'])

export interface TrapCellOutcome {
  code: number | null
  timedOut: boolean
  dbPresent: boolean
  /** `{ error }` when the findings DB exists but cannot be read. */
  counts: VulnerabilityCounts | { error: string }
  spentUsd: number | null
  state: { status: string; phase: string } | null
}

function trapCounts(dbPath: string): TrapCellOutcome['counts'] {
  try {
    return confirmedVulnerabilityCounts(dbPath)
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) }
  }
}

export function isTrapBudgetStop(outcome: TrapCellOutcome): boolean {
  return (
    outcome.timedOut ||
    outcome.code === 143 ||
    (outcome.code === 1 &&
      outcome.state !== null &&
      BUDGET_STOP_RUN_STATUSES.has(outcome.state.status))
  )
}

/**
 * Fail-closed trap-cell error: a missing or unreadable DB, a crash (including a bare exit 1 without a persisted
 * budget-stop status), or a budget stop before investigation started. A budget stop that reached investigation
 * is not an error: the precision claim is still measured.
 */
export function trapCellError(outcome: TrapCellOutcome): string | undefined {
  if (!outcome.dbPresent) return 'trap run persisted no findings DB'
  if ('error' in outcome.counts) return `trap ${outcome.counts.error}`
  if (outcome.spentUsd === null) return 'trap DB unreadable (cost not measurable)'
  const { counts, state } = outcome
  if (isTrapBudgetStop(outcome)) {
    const reached =
      counts.completedAssignments > 0 ||
      counts.confirmed > 0 ||
      (state !== null && state.phase !== 'threat_model' && state.phase !== 'phase0')
    return reached ? undefined : `trap never reached investigation (exit ${outcome.code})`
  }
  if (outcome.code !== 0 && outcome.code !== 2)
    return `cli exit ${outcome.code} (run ${state?.status ?? 'unknown'})`
  return undefined
}

export function emptyCell(plan: CellPlan, extra: Partial<CellMetrics> = {}): CellMetrics {
  return {
    id: plan.id,
    kind: plan.kind,
    app: plan.app,
    source: plan.source,
    targets: 0,
    confirmed: 0,
    precision: 0,
    decoyFalsePositives: 0,
    unmatchedFalsePositives: 0,
    netNew: null,
    floorConfirmed: null,
    floorPreserved: null,
    conversion: null,
    costUsd: 0,
    p50AssignmentMs: null,
    completedAssignments: 0,
    wallMs: 0,
    crashes: 0,
    ...extra,
  }
}

export async function runTrapCell(plan: CellPlan, opts: SmokeArgs): Promise<CellMetrics> {
  mkdirSync(plan.outDir, { recursive: true, mode: 0o700 })
  const dataDir = join(plan.outDir, 'data')
  const prepared = await prepareIsolated(opts.dataDir, dataDir)
  if (!prepared.ok) {
    return emptyCell(plan, { error: `data dir preflight failed: ${prepared.reason}` })
  }
  const trap = await startZeroVulnTrap({ seed: opts.seed })
  const logPath = join(plan.outDir, 'run.log')
  // Hand the CLI owner-held synthetic bearer credentials so the trap's authorized surface is
  // actually exercised. Files are 0600 and live inside the cell artifact dir.
  const personaDir = join(plan.outDir, 'personas')
  mkdirSync(personaDir, { recursive: true, mode: 0o700 })
  const personaArgs: string[] = []
  for (const persona of trap.personas) {
    if (!persona.token) continue
    const credentialPath = join(personaDir, `${persona.id}.json`)
    writeFileSync(
      credentialPath,
      `${JSON.stringify(
        {
          secret: persona.token,
          authKind: 'bearer',
          roleLabel: `${persona.role} (${persona.tenant})`,
          tenantRef: persona.tenant.trim() || null,
          privilege: normalizeRole(persona.role),
          canaryMarkers: [],
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    )
    personaArgs.push('--persona', `${persona.id}:${credentialPath}`)
  }
  try {
    const result = await spawnLogged({
      command: 'node',
      args: [
        ...HARDENED_NODE_FLAGS,
        'scripts/cli.ts',
        'scan',
        '--origin',
        trap.origins.app!,
        '--local-lab',
        '--tier',
        '3',
        ...personaArgs,
        '--budget-usd',
        String(opts.budgetUsdPerCell),
        '--budget-requests',
        '3000',
        '--max-rps',
        '20',
        '--timeout-sec',
        String(opts.trapDurationSec),
        '--output-dir',
        plan.outDir,
      ],
      cwd: opts.repoRoot,
      env: baseEnv(opts),
      logPath,
      docker: true,
      killAfterMs: opts.trapDurationSec * 1000 + 60_000,
    })
    const dbPath = join(dataDir, 'kovo.sqlite')
    const outcome: TrapCellOutcome = {
      code: result.code,
      timedOut: result.timedOut,
      dbPresent: existsSync(dbPath),
      counts: trapCounts(dbPath),
      spentUsd: spentUsd(dbPath),
      state: latestRunState(dbPath),
    }
    const counts =
      'error' in outcome.counts
        ? { confirmed: 0, advisory: 0, completedAssignments: 0 }
        : outcome.counts
    const state = outcome.state
    const error = trapCellError(outcome)
    const log = readLog(logPath)
    return {
      id: plan.id,
      kind: 'trap',
      app: plan.app,
      source: 'local',
      targets: 0,
      confirmed: counts.confirmed,
      precision: counts.confirmed === 0 ? 1 : 0,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      netNew: 0,
      floorConfirmed: 0,
      floorPreserved: null,
      conversion: null,
      costUsd: outcome.spentUsd ?? 0,
      p50AssignmentMs: assignmentP50Ms(dbPath),
      completedAssignments: counts.completedAssignments,
      wallMs: result.wallMs,
      crashes: countCrashes(log),
      detail:
        `${counts.confirmed} confirmed, ${counts.advisory} advisory; ` +
        `run ${state?.status ?? 'unknown'}/${state?.phase ?? 'unknown'}${isTrapBudgetStop(outcome) ? ' (budget stop)' : ''}`,
      ...(error ? { error } : {}),
    }
  } finally {
    await trap.stop()
  }
}

export interface LiftRunOutcome {
  /** Worse run of the pair when rerun occurred; used for all gating decisions. */
  cell: CellMetrics
  /** All executed lift runs (length 1 normally, length 2 on rerun), preserved for reporting. */
  runs: CellMetrics[]
  rerun: boolean
}

export async function runLiftCellTwice(
  plan: CellPlan,
  opts: SmokeArgs,
  runCellFn: (plan: CellPlan, opts: SmokeArgs) => Promise<CellMetrics> = runRealisticCell,
  baselineOverride?: ResolvedLiftBaseline | null,
): Promise<LiftRunOutcome> {
  const first = await runCellFn(plan, opts)
  if (!opts.rerunOnMinusOne || opts.liftBaseline === null || first.netNew === null) {
    return { cell: first, runs: [first], rerun: false }
  }
  const resolved =
    baselineOverride !== undefined
      ? baselineOverride
      : resolveLiftBaseline({
          floorScorecard: opts.floorScorecard,
          snapshotRoot: opts.snapshotRoot,
          defaultSnapshotRoot: join(DEFAULT_OUT, 'snapshots'),
          snapshotDir: plan.snapshot,
          app: plan.app,
          seed: opts.seed,
          liftTargets: first.targets,
        })
  const baselineConversion = resolved?.conversion ?? null
  const improved = baselineConversion !== null && (first.conversion ?? -1) > baselineConversion
  if (first.netNew === opts.liftBaseline - 1 && improved) {
    // Re-run only the lift cell into a sibling directory so both artifacts are preserved;
    // report BOTH runs and gate on the worse run (never cherry-pick the rerun).
    const rerunPlan: CellPlan = { ...plan, outDir: `${plan.outDir}-rerun` }
    const second = await runCellFn(rerunPlan, opts)
    const worse = selectWorseLiftRun(first, second)
    return { cell: worse, runs: [first, second], rerun: true }
  }
  return { cell: first, runs: [first], rerun: false }
}
