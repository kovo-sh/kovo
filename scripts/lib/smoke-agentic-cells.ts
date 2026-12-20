// Scorecard accounting, Tier 1 cell planning and cell runners for the smoke battery.

import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

import { normalizeRole } from '../../src/server/oracle-invariants.ts'
import { start as startZeroVulnTrap } from '../../tests/fixtures/fp-traps/zero-vuln.ts'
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

// ---------------------------------------------------------------------------
// Artifact readers (structured only; never dump raw bodies)
// ---------------------------------------------------------------------------

interface ScorecardLike {
  app?: string
  seed?: number
  targets?: number
  confirmed?: number
  precision?: number
  decoyFalsePositives?: number
  unmatchedFalsePositives?: number
  totalCostUsd?: number
  funnel?: { specSubmitted?: number; zeroLlmConfirmed?: number }
  vulns?: Array<{ siteId: string; outcome: string; matchedFindingIds?: string[] }>
}

interface MetaLike {
  durationMs?: number
  resumedFrom?: string | null
  notes?: string[]
  assignments?: { completed?: number }
}

export function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T
  } catch {
    return null
  }
}

export function confirmedSiteIds(card: ScorecardLike | null): string[] {
  return (card?.vulns ?? []).filter(vuln => vuln.outcome === 'confirmed').map(vuln => vuln.siteId)
}

export function preservedSiteIds(card: ScorecardLike | null, baselineIds: string[]): number {
  const confirmed = new Set(
    (card?.vulns ?? []).filter(vuln => vuln.outcome === 'confirmed').map(vuln => vuln.siteId),
  )
  return baselineIds.filter(id => confirmed.has(id)).length
}

export interface CellAccountingInput {
  kind: CellMetrics['kind']
  source: CellMetrics['source']
  card: ScorecardLike | null
  baseline: ScorecardLike | null
  liftBaseline: number | null
  /** Finding IDs already `runtime_confirmed` inside the resumed snapshot's `kovo.sqlite`. */
  snapshotFindingIds?: ReadonlySet<string>
  /** Finding IDs currently `runtime_confirmed` inside the resumed run's `kovo.sqlite`. */
  resumedFindingIds?: ReadonlySet<string>
}

export interface CellAccounting {
  confirmed: number
  floorConfirmed: number | null
  floorPreserved: number | null
  netNew: number | null
  effectiveConfirmed: number
  conversion: number | null
}

/**
 * Pure accounting for lift/rotation cells (both cold and `--resume-snapshot`).
 *
 * On `--resume-snapshot`, the target app's oracle starts empty so preserved floor findings in
 * `kovo.sqlite` match their planted `card.vulns` sites with `outcome: 'claimed_without_impact'`
 * and `matchedFindingIds` populated, while only post-resume findings earn `outcome: 'confirmed'`.
 * Preserved floor sites are identified strictly by:
 *   1. explicit baseline scorecard `vulns` (`baselineIds`), OR
 *   2. exact finding IDs that were already `runtime_confirmed` in `<snapshot>/kovo.sqlite`
 *      and still match a planted vuln site in `card.vulns` (or still exist in `resumedFindingIds`
 *      when `card.vulns` is omitted).
 *
 * Effective confirmed sites take the union `preservedSites ∪ confirmedSites` (zero double-counting;
 * lost floor findings genuinely drop conversion and fail the `conversion drop <= 10pp` gate).
 */
export function computeCellAccounting(input: CellAccountingInput): CellAccounting {
  const { kind, source, card, baseline } = input
  const confirmed = card?.confirmed ?? 0
  const baselineIds = confirmedSiteIds(baseline)
  const snapIds = input.snapshotFindingIds ?? new Set<string>()
  const resumedIds = input.resumedFindingIds
  const floorConfirmed =
    baseline?.confirmed ?? (source === 'snapshot' && snapIds.size > 0 ? snapIds.size : null)

  if (source !== 'snapshot') {
    const floorPreserved =
      kind === 'lift' && baselineIds.length > 0 ? preservedSiteIds(card, baselineIds) : null
    const netNew =
      kind === 'lift'
        ? card && floorConfirmed !== null
          ? confirmed - floorConfirmed
          : null
        : card
          ? confirmed
          : null
    const conversion = (card?.targets ?? 0) > 0 ? confirmed / card!.targets! : conversionOf(card)
    return {
      confirmed,
      floorConfirmed,
      floorPreserved,
      netNew,
      effectiveConfirmed: confirmed,
      conversion,
    }
  }

  const vulns = card?.vulns ?? []
  const confirmedSites = new Set(confirmedSiteIds(card))
  let preservedSites: Set<string> | null = null

  if (baselineIds.length > 0) {
    const matched = new Set(
      vulns
        .filter(
          vuln =>
            vuln.outcome === 'confirmed' ||
            (snapIds.size > 0 &&
              (vuln.matchedFindingIds ?? []).some(
                id => snapIds.has(id) && (!resumedIds || resumedIds.has(id)),
              )),
        )
        .map(vuln => vuln.siteId),
    )
    preservedSites = new Set(baselineIds.filter(id => matched.has(id)))
  } else if (snapIds.size > 0 && vulns.length > 0) {
    preservedSites = new Set(
      vulns
        .filter(vuln =>
          (vuln.matchedFindingIds ?? []).some(
            id => snapIds.has(id) && (!resumedIds || resumedIds.has(id)),
          ),
        )
        .map(vuln => vuln.siteId),
    )
  }

  let floorPreserved: number | null = null
  let effectiveConfirmed: number
  let netNew: number | null

  if (preservedSites !== null) {
    floorPreserved = preservedSites.size
    const effectiveSites = new Set<string>([...preservedSites, ...confirmedSites])
    effectiveConfirmed = effectiveSites.size
    const freshConfirmed = [...confirmedSites].filter(siteId => !preservedSites.has(siteId)).length
    netNew = kind === 'lift' || card ? freshConfirmed : null
  } else if (snapIds.size > 0 && resumedIds) {
    // No `card.vulns` to map the scorecard count to findings: credit the finding-id union (surviving snapshot ids ∪
    // resumed persisted ids), never `confirmed + surviving` (a re-proven surviving finding would count twice).
    const surviving = [...snapIds].filter(id => resumedIds.has(id))
    floorPreserved = surviving.length
    const cap = (card?.targets ?? 0) > 0 ? card!.targets! : Number.POSITIVE_INFINITY
    const unionIds = new Set<string>([...surviving, ...resumedIds])
    effectiveConfirmed = Math.min(cap, unionIds.size)
    netNew = card ? [...unionIds].filter(id => !snapIds.has(id)).length : null
  } else {
    floorPreserved = null
    effectiveConfirmed = confirmed
    netNew = kind === 'lift' || card ? confirmed : null
  }

  const conversion =
    (card?.targets ?? 0) > 0 ? effectiveConfirmed / card!.targets! : conversionOf(card)
  return { confirmed, floorConfirmed, floorPreserved, netNew, effectiveConfirmed, conversion }
}

export interface ResolvedLiftBaseline {
  card: ScorecardLike
  conversion: number | null
  source: 'floor-scorecard' | 'snapshot-baseline' | 'default-baseline' | 'snapshot-counts'
  path: string
}

/**
 * Resolve the floor baseline scorecard / conversion for the lift cell without weakening any gate:
 * 1. explicit `--floor-scorecard`
 * 2. `<snapshotRoot>/baseline/<app>-seed<seed>-grey-box.json`
 * 3. `<defaultSnapshotRoot>/baseline/<app>-seed<seed>-grey-box.json` (when `--out-dir` moved snapshotRoot)
 * 4. post-floor `snapshot.json` captured in the same run (`counts.runtimeConfirmed / liftTargets`)
 */
export function resolveLiftBaseline(input: {
  floorScorecard?: string
  snapshotRoot: string
  defaultSnapshotRoot?: string
  snapshotDir?: string
  app: string
  seed: number
  liftTargets?: number
}): ResolvedLiftBaseline | null {
  const filename = `${input.app}-seed${input.seed}-grey-box.json`
  if (input.floorScorecard) {
    const card = readJson<ScorecardLike>(input.floorScorecard)
    if (card)
      return {
        card,
        conversion: conversionOf(card),
        source: 'floor-scorecard',
        path: input.floorScorecard,
      }
  }
  const localPath = join(input.snapshotRoot, 'baseline', filename)
  const localCard = readJson<ScorecardLike>(localPath)
  if (localCard)
    return {
      card: localCard,
      conversion: conversionOf(localCard),
      source: 'snapshot-baseline',
      path: localPath,
    }

  if (
    input.defaultSnapshotRoot &&
    resolve(input.defaultSnapshotRoot) !== resolve(input.snapshotRoot)
  ) {
    const defaultPath = join(input.defaultSnapshotRoot, 'baseline', filename)
    const defaultCard = readJson<ScorecardLike>(defaultPath)
    if (defaultCard)
      return {
        card: defaultCard,
        conversion: conversionOf(defaultCard),
        source: 'default-baseline',
        path: defaultPath,
      }
  }

  if (input.snapshotDir && (input.liftTargets ?? 0) > 0) {
    const snapDir =
      bestSnapshotDir(input.snapshotDir) ??
      (hasSnapshot(input.snapshotDir) ? input.snapshotDir : null)
    if (snapDir) {
      const snapPath = join(snapDir, 'snapshot.json')
      const snap = readJson<{ counts?: { runtimeConfirmed?: number } }>(snapPath)
      const confirmed = snap?.counts?.runtimeConfirmed
      if (typeof confirmed === 'number' && Number.isFinite(confirmed) && confirmed >= 0) {
        const card: ScorecardLike = {
          app: input.app,
          seed: input.seed,
          targets: input.liftTargets!,
          confirmed,
        }
        return { card, conversion: conversionOf(card), source: 'snapshot-counts', path: snapPath }
      }
    }
  }
  return null
}

export function conversionOf(card: ScorecardLike | null): number | null {
  if (!card) return null
  // Prefer overall target conversion (confirmed/targets); fall back to spec conversion when a
  // caller only has funnel counters. The lift gate compares this with the floor baseline.
  if ((card.targets ?? 0) > 0) return (card.confirmed ?? 0) / card.targets!
  if (!card.funnel) return null
  const submitted = card.funnel.specSubmitted ?? 0
  const confirmed = card.funnel.zeroLlmConfirmed ?? 0
  return submitted > 0 ? confirmed / submitted : confirmed > 0 ? 1 : 0
}

export function countCrashes(text: string): number {
  const patterns = [
    /\brpc\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|crash(?:ed|es)?|timeout)\b/gi,
    /\bsandbox\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|crash(?:ed|es)?|died)\b/gi,
    /\bworker backend\b[^\n]{0,40}\b(?:fail(?:ed|ure)?|error|unavailable)\b/gi,
  ]
  let count = 0
  for (const pattern of patterns) count += (text.match(pattern) ?? []).length
  return count
}

function readLog(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return ''
  }
}

function scorecardPath(outDir: string, app: string, seed: number): string {
  return join(outDir, `${app}-seed${seed}-grey-box.json`)
}

function metaPath(outDir: string, app: string, seed: number): string {
  return join(outDir, `${app}-seed${seed}-grey-box.meta.json`)
}

function snapshotDir(root: string, app: string, seed: number): string {
  return join(root, `${app}-seed${seed}-grey-box`)
}

export function hasSnapshot(dir: string): boolean {
  return existsSync(join(dir, 'snapshot.json'))
}

/**
 * Prefer the checkpoint with the most runtime-confirmed floor findings. The post-floor capture
 * is taken at the boundary and can precede floor confirmations; `planner-round-N` carries them.
 * Falling back to the base directory keeps old single-checkpoint snapshots working.
 */
export function bestSnapshotDir(dir: string): string | null {
  if (!existsSync(dir)) return null
  const runtimeConfirmed = (candidate: string): number => {
    const snapshot = readJson<{ counts?: { runtimeConfirmed?: number } }>(
      join(candidate, 'snapshot.json'),
    )
    return snapshot?.counts?.runtimeConfirmed ?? 0
  }
  let best: string | null = hasSnapshot(dir) ? dir : null
  let bestCount = best ? runtimeConfirmed(best) : -1
  try {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^planner-round-\d+$/.test(entry.name)) continue
      const candidate = join(dir, entry.name)
      if (!hasSnapshot(candidate)) continue
      const count = runtimeConfirmed(candidate)
      if (count > bestCount) {
        best = candidate
        bestCount = count
      }
    }
  } catch {
    /* unreadable directory means no checkpoint */
  }
  return best
}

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
