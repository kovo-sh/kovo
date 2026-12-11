/**
 * kovo-milestones-live — `$0` Pino `<pino-live>` Markdown view of the interleaved milestone ladder (M0 -> M5):
 * Gate 0.2 feasibility per cohort, OSS arena race scorecards, the kovo-bench ledger, and live workers.
 *
 * Read-only on every source; any missing source renders as `—` / `pending`, and unparseable sources are listed
 * under `## Source Warnings` (never silently dropped). Rendering is a pure function of the sources (no wall clock),
 * so `--out` is rewritten (temp file + rename) ONLY when the content changed and Pino bumps `rev` on real changes.
 *
 * Sources (all optional; on-disk shapes are documented in `scripts/lib/kovo-milestones-sources.mts`):
 *   <guardian-repo> / <foundry>  `git rev-parse --short origin/main`
 *   <foundry>/benchmarks/results/kovo-bench-ledger.jsonl    latest `kovo-bench-ledger/v1` row per suite/app/split/variant
 *   <foundry>/benchmarks/{feasibility/**,results/*}/*.json   Gate 0.2 reports: SHA-keyed `proofGt` / `overlays` /
 *       app-gate ledgers (any filename), Layer-2 `kovo-proof-gt-micro-scorecard-v1` scorecards, `{ cohort, cases }`
 *       reports; cohort = `cohort` field > case `split` > cohort token in the path (`dev-*.json`, `track_c/…`)
 *   <wave-dir>/*.json                                        Layer-2 micro scorecards
 *   <wave-dir>|<foundry>|<race-root>/{w<N>,wave<N>,*-clean}-*[.json|/scorecard.json]
 *                                                            `kovo-arena-cluster-scorecard/v1` OSS race scorecards
 *       (newest valid clean-twin run per app supersedes older waves' twin FP)
 *   <state-dir>/worker-registry.json                        running + recently finished streams
 *   <state-dir>/next-council-ledger.json                    last sweep stamp, clean-twin FP, active councils
 *   <state-dir>/milestones-state.json                       optional overrides:
 *       { "milestones": { "M3": { "title"?, "status"?, "note"? } } }
 *
 *   node scripts/kovo-milestones-live.mts [--out <path>] [--once | --watch [intervalSec]] [--json]
 *     [--guardian-repo <dir>] [--foundry <dir>] [--wave-dir <dir>] [--state-dir <dir>] [--race-root <dir>]...
 * Defaults: --out ~/runs/kovo-milestones.md, --guardian-repo ~/guardian, --foundry ~/foundry, --wave-dir ~/wave3,
 *   --state-dir ${KOVO_STATE_DIR:-~/.config/kovo}, --race-root $TMPDIR (repeatable; the first use replaces the
 *   default), --watch interval 15s.
 * Exit: 0 ok | 1 bad arguments.
 */
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  type BenchCell,
  type ClassCoverage,
  cmp,
  type FeasibilityCohort,
  type Json,
  num,
  obj,
  type RaceCell,
  readBenchLedger,
  readGate02,
  readJson,
  readRaceScorecards,
  str,
} from './lib/kovo-milestones-sources.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

export type MilestoneStatus = 'done' | 'active' | 'pending' | 'alarm'

export interface SourcePaths {
  guardianRepo: string
  foundryRoot: string
  waveDir: string
  stateDir: string
  /** Extra race-scorecard roots scanned after `waveDir` and `foundryRoot` (clean-twin runs land in `$TMPDIR`). */
  raceRoots: string[]
}

export interface WorkerEntry {
  stream: string
  status: string
  model: string | null
  title: string | null
  startedAt: string | null
  finishedAt: string | null
  exitCode: number | null
}

export interface CouncilState {
  lastSweepAt: string | null
  lastSweepSha: string | null
  recallPct: number | null
  cleanTwinFp: number | null
  active: { topic: string; status: string }[]
}

export interface MilestoneOverride {
  title?: string
  status?: MilestoneStatus
  note?: string
}

export interface MilestoneRow {
  id: string
  title: string
  track: string
  status: MilestoneStatus
  evidence: string
  note: string
}

export interface FpAlarm {
  cleanTwinFp: number | null
  raceTwinFp: number
  fpP0: number
  benchFp: number
  alarm: boolean
}

export interface Snapshot {
  guardianSha: string | null
  foundrySha: string | null
  bench: BenchCell[]
  feasibility: FeasibilityCohort[]
  classes: ClassCoverage[]
  races: RaceCell[]
  running: WorkerEntry[]
  recentFinished: WorkerEntry[]
  council: CouncilState
  milestones: MilestoneRow[]
  fpAlarm: FpAlarm
  warnings: string[]
}

/** Display-only ceilings for the rendered view (keeps the Pino document well under 32 KB). */
const RECENT_FINISHED_SHOWN = 8
const TABLE_ROWS_SHOWN = 60
const MILESTONE_STATUSES: readonly MilestoneStatus[] = ['done', 'active', 'pending', 'alarm']
/** The interleaved ladder's fixed targets (pair / app counts the operator committed to). */
const LADDER = {
  devPairs: 46,
  heldoutPairs: 20,
  canonicalApps: 8,
  canonicalAppsToPass: 6,
  overlays: 16,
  unseenOssApps: 14,
} as const

export function defaultPaths(): SourcePaths {
  const home = homedir()
  return {
    guardianRepo: join(home, 'guardian'),
    foundryRoot: join(home, 'foundry'),
    waveDir: join(home, 'wave3'),
    stateDir: resolveKovoStateDir(),
    raceRoots: [tmpdir()],
  }
}

function originMainSha(repo: string, warnings: string[]): string | null {
  if (!existsSync(join(repo, '.git'))) return null
  try {
    const out = execFileSync('git', ['-C', repo, 'rev-parse', '--short', 'origin/main'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    })
    return out.trim() || null
  } catch {
    warnings.push(`${basename(repo)}: git rev-parse origin/main failed`)
    return null
  }
}

export function readWorkers(
  path: string,
  warnings: string[],
): { running: WorkerEntry[]; recentFinished: WorkerEntry[] } {
  const workers = obj(obj(readJson(path, warnings))?.workers)
  const all: WorkerEntry[] = []
  for (const [id, raw] of Object.entries(workers ?? {})) {
    const w = obj(raw)
    if (!w) continue
    const status = str(w.status) ?? 'unknown'
    all.push({
      stream: str(w.stream) ?? id,
      status,
      model: str(w.model),
      title: str(w.title),
      startedAt: str(w.startedAt),
      // `exited (stale pid)` entries never get `finishedAt`; their last `updatedAt` is when they were seen.
      finishedAt: str(w.finishedAt) ?? (status === 'running' ? null : str(w.updatedAt)),
      exitCode: num(w.exitCode),
    })
  }
  const running = all
    .filter(w => w.status === 'running')
    .sort((a, b) => cmp(a.startedAt ?? '', b.startedAt ?? '') || cmp(a.stream, b.stream))
  const recentFinished = all
    .filter(w => w.status !== 'running' && w.finishedAt !== null)
    .sort((a, b) => cmp(b.finishedAt ?? '', a.finishedAt ?? '') || cmp(a.stream, b.stream))
  return { running, recentFinished }
}

export function readCouncil(path: string, warnings: string[]): CouncilState {
  const doc = obj(readJson(path, warnings))
  const proposals = Array.isArray(doc?.proposals) ? doc.proposals : []
  const active = proposals
    .map(obj)
    .filter(
      (p): p is Json => p !== null && (p.status === 'deliberating' || p.status === 'launched'),
    )
    .map(p => ({ topic: str(p.topic) ?? '?', status: str(p.status) ?? '?' }))
    .sort((a, b) => cmp(a.topic, b.topic))
  return {
    lastSweepAt: str(doc?.lastSweepAt),
    lastSweepSha: str(doc?.lastSweepSha),
    recallPct: num(doc?.recallPct),
    cleanTwinFp: num(doc?.cleanTwinFp),
    active,
  }
}

export function readMilestoneOverrides(
  path: string,
  warnings: string[],
): Record<string, MilestoneOverride> {
  const doc = obj(readJson(path, warnings))
  const milestones: Record<string, MilestoneOverride> = {}
  for (const [id, raw] of Object.entries(obj(doc?.milestones) ?? {})) {
    const m = obj(raw)
    if (!m) continue
    const status = MILESTONE_STATUSES.find(s => s === m.status)
    if (m.status !== undefined && !status)
      warnings.push(`milestones-state.json: ${id} has unknown status`)
    milestones[id] = {
      ...(str(m.title) ? { title: str(m.title) ?? '' } : {}),
      ...(status ? { status } : {}),
      ...(str(m.note) ? { note: str(m.note) ?? '' } : {}),
    }
  }
  return milestones
}

// ---------------------------------------------------------------------------------------------
// Milestone derivation
// ---------------------------------------------------------------------------------------------

/** alarm if any part alarms; done only when every part is done; pending only when nothing has started. */
function combine(statuses: MilestoneStatus[]): MilestoneStatus {
  if (statuses.includes('alarm')) return 'alarm'
  if (statuses.every(s => s === 'done')) return 'done'
  if (statuses.every(s => s === 'pending')) return 'pending'
  return 'active'
}

/** A cohort is done when every case it ran is PROVABLE_0FP and it ran at least `target` cases. */
function cohortStatus(c: FeasibilityCohort | undefined, target: number): MilestoneStatus {
  if (!c) return 'pending'
  if (c.fpP0 > 0) return 'alarm'
  return c.provable >= target && c.provable === c.total ? 'done' : 'active'
}

function cohortEvidence(
  c: FeasibilityCohort | undefined,
  name: string,
  target: number | null,
): string {
  if (!c) return `${name} —`
  const of = target === null ? `${c.total}` : `${target} (${c.total} run)`
  return `${name} ${c.provable}/${of} PROVABLE_0FP, ${c.fpP0} FP_P0`
}

function canonicalOss(
  races: RaceCell[],
  oss: FeasibilityCohort | undefined,
): Omit<MilestoneRow, 'id' | 'note'> {
  const twinFp = races.reduce((a, r) => a + (r.twinFp ?? 0), 0)
  const passing = races.filter(r => r.status === 'ok' && (r.confirmed ?? 0) > 0).length
  const status: MilestoneStatus =
    races.length === 0 && !oss
      ? 'pending'
      : twinFp > 0 || (oss?.fpP0 ?? 0) > 0
        ? 'alarm'
        : passing >= LADDER.canonicalAppsToPass
          ? 'done'
          : 'active'
  return {
    title: `Canonical OSS (${LADDER.canonicalApps} apps, >= ${LADDER.canonicalAppsToPass}/${LADDER.canonicalApps} @ 0.0% FP)`,
    track: 'OSS',
    status,
    evidence:
      `${passing}/${LADDER.canonicalApps} apps confirmed · ${races.length} raced · ` +
      `${races.filter(r => r.status !== 'ok').length} failed · twin FP ${twinFp} · ` +
      cohortEvidence(oss, 'Gate 0.2 oss', null),
  }
}

function unseenOss(
  bench: BenchCell[],
  trackC: FeasibilityCohort | undefined,
): Omit<MilestoneRow, 'id' | 'note'> {
  const heldOut = bench.filter(c => c.split !== 'dev')
  const apps = [...new Set(heldOut.map(c => c.app))]
  const fp = heldOut.some(c => (c.fp ?? 0) > 0 || (c.twinFp ?? 0) > 0)
  const full = apps.filter(a => heldOut.filter(c => c.app === a).every(c => (c.recall ?? 0) >= 1))
  const benchStatus: MilestoneStatus =
    heldOut.length === 0
      ? 'pending'
      : fp
        ? 'alarm'
        : full.length >= LADDER.unseenOssApps && full.length === apps.length
          ? 'done'
          : 'active'
  return {
    title: `Stage 2 Unseen Held-Out OSS (${LADDER.unseenOssApps}+)`,
    track: 'OSS',
    status: trackC ? combine([benchStatus, cohortStatus(trackC, 1)]) : benchStatus,
    evidence:
      `${full.length}/${LADDER.unseenOssApps} held-out apps full recall (${apps.length} benched) · ` +
      cohortEvidence(trackC, 'track_c', null),
  }
}

/** Live oracle classes confirmed by OSS vuln cells whose clean twin shows no FP (an FP-tainted app proves nothing). */
function liveOssClasses(races: RaceCell[]): string[] {
  return [...new Set(races.filter(r => (r.twinFp ?? 0) === 0).flatMap(r => r.classes))].sort(cmp)
}

function classCoverage(
  classes: ClassCoverage[],
  races: RaceCell[],
  fpP0: number,
): Omit<MilestoneRow, 'id' | 'note'> {
  const proven = classes.filter(c => c.provable > 0)
  const live = liveOssClasses(races)
  return {
    title: 'Stage 3 Full Oracle-Class Coverage',
    track: 'coverage',
    status:
      classes.length === 0 && live.length === 0
        ? 'pending'
        : fpP0 > 0
          ? 'alarm'
          : classes.length > 0 && proven.length === classes.length
            ? 'done'
            : 'active',
    evidence:
      `live OSS ${live.length} oracle classes confirmed across ${races.length} raced apps` +
      (live.length > 0 ? ` (${live.join(', ')})` : '') +
      ` · Gate 0.2 ${proven.length}/${classes.length} vuln classes with >= 1 PROVABLE_0FP` +
      (proven.length > 0 ? ` (${proven.map(c => c.vulnClass).join(', ')})` : ''),
  }
}

export function deriveMilestones(
  s: Pick<Snapshot, 'bench' | 'feasibility' | 'classes' | 'races' | 'fpAlarm'>,
  overrides: Record<string, MilestoneOverride>,
): MilestoneRow[] {
  const cohort = (name: string): FeasibilityCohort | undefined =>
    s.feasibility.find(c => c.cohort === name)
  const gate = (
    name: string,
    target: number,
    title: string,
  ): Omit<MilestoneRow, 'id' | 'note'> => ({
    title,
    track: 'Gate 0.2',
    status: cohortStatus(cohort(name), target),
    evidence: cohortEvidence(cohort(name), name, target),
  })
  const rows = [
    gate('dev', LADDER.devPairs, `Layer-2 Mini-Apps dev (${LADDER.devPairs} pairs)`),
    canonicalOss(s.races, cohort('oss')),
    gate(
      'frozen_heldout',
      LADDER.heldoutPairs,
      `Layer-2 frozen_heldout (${LADDER.heldoutPairs} pairs)`,
    ),
    gate('overlays', LADDER.overlays, `Stage 1 Multi-Vuln Overlays (${LADDER.overlays})`),
    unseenOss(s.bench, cohort('track_c')),
    classCoverage(s.classes, s.races, s.fpAlarm.fpP0),
  ].map((r, i) => ({ ...r, id: `M${i}`, note: '' }))
  return rows.map(r => {
    const o = overrides[r.id]
    if (!o) return r
    return { ...r, title: o.title ?? r.title, status: o.status ?? r.status, note: o.note ?? '' }
  })
}

// ---------------------------------------------------------------------------------------------
// Snapshot + render
// ---------------------------------------------------------------------------------------------

export function collectSnapshot(paths: SourcePaths): Snapshot {
  const warnings: string[] = []
  const overrides = readMilestoneOverrides(join(paths.stateDir, 'milestones-state.json'), warnings)
  const bench = readBenchLedger(
    join(paths.foundryRoot, 'benchmarks', 'results', 'kovo-bench-ledger.jsonl'),
    warnings,
  )
  const gate02 = readGate02(
    {
      feasibilityDir: join(paths.foundryRoot, 'benchmarks', 'feasibility'),
      resultsDir: join(paths.foundryRoot, 'benchmarks', 'results'),
      waveDir: paths.waveDir,
    },
    warnings,
  )
  const races = readRaceScorecards([paths.waveDir, paths.foundryRoot, ...paths.raceRoots], warnings)
  const workers = readWorkers(join(paths.stateDir, 'worker-registry.json'), warnings)
  const council = readCouncil(join(paths.stateDir, 'next-council-ledger.json'), warnings)
  const fpP0 = gate02.cohorts.reduce((a, c) => a + c.fpP0, 0)
  const benchFp = bench.reduce((a, c) => a + (c.fp ?? 0) + (c.twinFp ?? 0), 0)
  const raceTwinFp = races.reduce((a, r) => a + (r.twinFp ?? 0), 0)
  const cleanTwinFp = council.cleanTwinFp
  const fpAlarm: FpAlarm = {
    cleanTwinFp,
    raceTwinFp,
    fpP0,
    benchFp,
    alarm: (cleanTwinFp ?? 0) > 0 || raceTwinFp > 0 || fpP0 > 0 || benchFp > 0,
  }
  const base = { bench, feasibility: gate02.cohorts, classes: gate02.classes, races, fpAlarm }
  return {
    guardianSha: originMainSha(paths.guardianRepo, warnings),
    foundrySha: originMainSha(paths.foundryRoot, warnings),
    ...base,
    running: workers.running,
    recentFinished: workers.recentFinished.slice(0, RECENT_FINISHED_SHOWN),
    council,
    milestones: deriveMilestones(base, overrides),
    warnings,
  }
}

const cell = (v: string | number | null): string =>
  v === null || v === '' ? '—' : String(v).replaceAll('|', '\\|').replaceAll('\n', ' ')
const pct = (v: number | null): string => (v === null ? '—' : `${Math.round(v * 1000) / 10}%`)
const usd = (v: number | null): string => (v === null ? '—' : `$${v.toFixed(2)}`)
const dur = (sec: number | null): string => {
  if (sec === null) return '—'
  const s = Math.round(sec)
  return s >= 60 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s` : `${s}s`
}

function capped<T>(rows: T[], line: (r: T) => string): string[] {
  const out = rows.slice(0, TABLE_ROWS_SHOWN).map(line)
  if (rows.length > TABLE_ROWS_SHOWN)
    out.push('', `_${rows.length - TABLE_ROWS_SHOWN} more row(s) omitted_`)
  return out
}

function raceTable(races: RaceCell[]): string[] {
  if (races.length === 0) return ['_no race scorecards_']
  return [
    '| App | Status | Confirmed | Oracle classes | Twin FP | Cost | Elapsed | Run | Recorded |',
    '| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- | :--- |',
    ...capped(races, r => {
      const status =
        r.status === 'ok' && r.stopReason && r.stopReason !== 'finished'
          ? `ok (${r.stopReason})`
          : r.status
      const twin =
        r.twinFp === null
          ? '—'
          : r.twinRunId && r.twinRunId !== r.runId
            ? `${r.twinFp} (${r.twinRunId})`
            : `${r.twinFp}`
      return (
        `| \`${cell(r.app)}\` | ${cell(r.twinFp ? 'alarm' : status)} | ${cell(r.confirmed)} | ${cell(r.classes.join(', '))} | ` +
        `${cell(twin)} | ${usd(r.costUsd)} | ${dur(r.elapsedSec)} | ${cell(r.runId)} | ${cell(r.recordedAt)} |`
      )
    }),
  ]
}

function benchTable(cells: BenchCell[]): string[] {
  if (cells.length === 0) return ['_no bench ledger rows_']
  return [
    '| Suite | App | Split | Variant | Status | Recall | FP | Twin FP | Cost | Duration | Recorded |',
    '| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |',
    ...capped(cells, c => {
      const status =
        (c.fp ?? 0) + (c.twinFp ?? 0) > 0
          ? 'alarm'
          : c.failedRuns > 0
            ? `${c.failedRuns} failed run(s)`
            : 'ok'
      return (
        `| ${cell(c.suite)} | \`${cell(c.app)}\` | ${cell(c.split)} | ${cell(c.variant)} | ${status} | ${pct(c.recall)} | ` +
        `${cell(c.fp)} | ${cell(c.twinFp)} | ${usd(c.costUsd)} | ${dur(c.durationSec)} | ${cell(c.recordedAt)} |`
      )
    }),
  ]
}

function workerLine(w: WorkerEntry): string {
  const when =
    w.status === 'running' ? `since ${w.startedAt ?? '?'}` : `finished ${w.finishedAt ?? '?'}`
  const exit = w.exitCode !== null && w.exitCode !== 0 ? ` · exit ${w.exitCode}` : ''
  const title = w.title ? ` · ${w.title}` : ''
  return `- \`${w.stream}\` — ${w.status}${exit} · ${w.model ?? '?'} · ${when}${title}`
}

export function renderFacts(s: Snapshot): string {
  const done = s.milestones.filter(m => m.status === 'done').length
  const twin = (s.fpAlarm.cleanTwinFp ?? 0) + s.fpAlarm.raceTwinFp
  const fp = s.fpAlarm.alarm
    ? `🚨 FP_P0 alarm (twin ${twin}, P0 ${s.fpAlarm.fpP0})`
    : s.fpAlarm.cleanTwinFp !== null ||
        s.feasibility.length > 0 ||
        s.bench.length > 0 ||
        s.races.length > 0
      ? '0 FP_P0'
      : 'FP_P0 —'
  const items = [
    `main ${s.guardianSha ?? '—'}`,
    `foundry ${s.foundrySha ?? '—'}`,
    fp,
    `${s.running.length} running`,
    `${done}/${s.milestones.length} milestones done`,
  ]
  return `<pino-facts>${items.join(' · ')}</pino-facts>`
}

export function renderMarkdown(s: Snapshot): string {
  const lines: string[] = [renderFacts(s), '', '# Kovo Milestones (live)', '']
  lines.push('## Interleaved Milestone Ladder (M0 -> M5)', '')
  lines.push(
    '| # | Milestone | Track | Status | Evidence | Note |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
  )
  for (const m of s.milestones)
    lines.push(
      `| ${m.id} | ${cell(m.title)} | ${m.track} | ${m.status} | ${cell(m.evidence)} | ${cell(m.note)} |`,
    )
  lines.push('', '## Gate 0.2 Feasibility', '')
  if (s.feasibility.length === 0) lines.push('_no feasibility reports_')
  else {
    lines.push(
      '| Cohort | Status | PROVABLE_0FP | FP_P0 | Total | Generated | Source |',
      '| :--- | :--- | ---: | ---: | ---: | :--- | :--- |',
    )
    for (const c of s.feasibility)
      lines.push(
        `| ${cell(c.cohort)} | ${cohortStatus(c, 1)} | ${c.provable} | ${c.fpP0} | ${c.total} | ` +
          `${cell(c.generatedAt)} | ${cell(c.source)} |`,
      )
    if (s.classes.length > 0)
      lines.push(
        '',
        `Classes: ${s.classes.map(c => `${cell(c.vulnClass)} ${c.provable}/${c.total}`).join(' · ')}`,
      )
  }
  lines.push('', '## OSS Race Scorecards', '', ...raceTable(s.races))
  lines.push('', '## Bench Ledger', '', ...benchTable(s.bench))
  lines.push('', '## Live Active Workers', '')
  if (s.running.length === 0) lines.push('- _no running streams_')
  for (const w of s.running) lines.push(workerLine(w))
  if (s.recentFinished.length > 0) {
    lines.push('', '**Recently finished**', '')
    for (const w of s.recentFinished) lines.push(workerLine(w))
  }
  lines.push('', '## Next Council', '')
  const c = s.council
  lines.push(
    `- Last sweep: ${c.lastSweepAt ?? '—'} @ \`${c.lastSweepSha ?? '—'}\` · recall ${c.recallPct ?? '—'}% · ` +
      `clean-twin FP ${c.cleanTwinFp ?? '—'}`,
  )
  for (const a of c.active) lines.push(`- \`${a.topic}\` — ${a.status}`)
  if (s.warnings.length > 0) {
    lines.push('', '## Source Warnings', '')
    for (const w of s.warnings) lines.push(`- ${w}`)
  }
  return `${lines.join('\n')}\n`
}

/** Atomic (temp + rename) write that leaves the file — and its mtime — untouched when content is unchanged. */
export function writeIfChanged(path: string, content: string): boolean {
  if (existsSync(path) && readFileSync(path, 'utf8') === content) return false
  mkdirSync(dirname(path), { recursive: true })
  const tmp = join(dirname(path), `.${basename(path)}.${process.pid}.tmp`)
  writeFileSync(tmp, content)
  renameSync(tmp, path)
  return true
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export interface CliOptions {
  out: string
  watchSec: number | null
  json: boolean
  paths: SourcePaths
}

export function parseCli(argv: readonly string[]): CliOptions {
  const paths = defaultPaths()
  const opts: CliOptions = {
    out: join(homedir(), 'runs', 'kovo-milestones.md'),
    watchSec: null,
    json: false,
    paths,
  }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} needs a value`)
    return v
  }
  let raceRootSet = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--once') opts.watchSec = null
    else if (a === '--json') opts.json = true
    else if (a === '--watch') {
      const next = argv[i + 1]
      opts.watchSec = 15
      if (next !== undefined && !next.startsWith('--')) {
        const sec = Number(next)
        if (!Number.isFinite(sec) || sec <= 0)
          throw new Error(`--watch interval must be > 0 seconds`)
        opts.watchSec = sec
        i++
      }
    } else if (a === '--out') opts.out = resolve(value(i++, a))
    else if (a === '--guardian-repo') paths.guardianRepo = resolve(value(i++, a))
    else if (a === '--foundry') paths.foundryRoot = resolve(value(i++, a))
    else if (a === '--wave-dir') paths.waveDir = resolve(value(i++, a))
    else if (a === '--state-dir') paths.stateDir = resolve(value(i++, a))
    else if (a === '--race-root') {
      if (!raceRootSet) paths.raceRoots = []
      raceRootSet = true
      paths.raceRoots.push(resolve(value(i++, a)))
    } else throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

function tick(opts: CliOptions): void {
  const snapshot = collectSnapshot(opts.paths)
  const changed = writeIfChanged(opts.out, renderMarkdown(snapshot))
  if (opts.json) process.stdout.write(`${JSON.stringify({ out: opts.out, changed, snapshot })}\n`)
  else if (changed) process.stderr.write(`kovo-milestones-live: wrote ${opts.out}\n`)
}

function main(): void {
  let opts: CliOptions
  try {
    opts = parseCli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`kovo-milestones-live: ${(err as Error).message}\n`)
    process.exit(1)
  }
  tick(opts)
  if (opts.watchSec === null) return
  const timer = setInterval(() => {
    try {
      tick(opts)
    } catch (err) {
      process.stderr.write(`kovo-milestones-live: tick failed: ${(err as Error).message}\n`)
    }
  }, opts.watchSec * 1000)
  const stop = (): void => {
    clearInterval(timer)
    process.exit(0)
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href)
  main()
