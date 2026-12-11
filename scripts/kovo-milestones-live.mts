/**
 * kovo-milestones-live — `$0` Pino `<pino-live>` Markdown view of the interleaved milestone ladder (M0 -> M5):
 * north-star OSS recall, Gate 0.2 feasibility, Layer-2 mini-apps, and live workers.
 *
 * Read-only on every source; any missing source renders as `—` / `pending`, and unparseable sources are listed
 * under `## Source Warnings` (never silently dropped). Rendering is a pure function of the sources (no wall clock),
 * so `--out` is rewritten (temp file + rename) ONLY when the content changed and Pino bumps `rev` on real changes.
 *
 * Sources (all optional):
 *   <guardian-repo> / <foundry>  `git rev-parse --short origin/main`
 *   <foundry>/benchmarks/results/kovo-bench-ledger.jsonl   latest row per (suite, app, split)
 *   <foundry>/benchmarks/feasibility/**.json               latest Gate 0.2 PROVABLE_0FP / FP_P0 counts per cohort
 *   <state-dir>/worker-registry.json                       running + recently finished streams
 *   <state-dir>/next-council-ledger.json                   last sweep stamp, clean-twin FP, active councils
 *   <state-dir>/milestones-state.json                      optional overrides:
 *       { "miniApps": ["app-id"], "milestones": { "M3": { "title"?, "status"?, "note"? } } }
 *
 *   node scripts/kovo-milestones-live.mts [--out <path>] [--once | --watch [intervalSec]] [--json]
 *     [--guardian-repo <dir>] [--foundry <dir>] [--state-dir <dir>]
 * Defaults: --out ~/runs/kovo-milestones.md, --guardian-repo ~/guardian, --foundry ~/foundry,
 *   --state-dir ${KOVO_STATE_DIR:-~/.config/kovo}, --watch interval 15s.
 * Exit: 0 ok | 1 bad arguments.
 */
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

type Json = Record<string, unknown>
export type MilestoneStatus = 'done' | 'active' | 'pending' | 'alarm'

export interface SourcePaths {
  guardianRepo: string
  foundryRoot: string
  stateDir: string
}

export interface BenchCell {
  suite: string
  app: string
  split: string
  recordedAt: string | null
  status: string | null
  confirmed: number | null
  targets: number | null
  recall: number | null
  fp: number | null
  cwe: string[]
  costUsd: number | null
  durationMs: number | null
  miniApp: boolean
}

export interface FeasibilityCohort {
  cohort: string
  provable: number
  fpP0: number
  total: number
  generatedAt: string
  source: string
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

export interface MilestonesState {
  miniApps: string[]
  milestones: Record<string, MilestoneOverride>
}

export interface MilestoneRow {
  id: string
  title: string
  track: string
  status: MilestoneStatus
  evidence: string
  note: string
}

export interface Snapshot {
  guardianSha: string | null
  foundrySha: string | null
  bench: BenchCell[]
  feasibility: FeasibilityCohort[]
  running: WorkerEntry[]
  recentFinished: WorkerEntry[]
  council: CouncilState
  milestones: MilestoneRow[]
  fpAlarm: { cleanTwinFp: number | null; fpP0: number; benchFp: number; alarm: boolean }
  warnings: string[]
}

/** Display-only ceilings for the rendered view (keeps the Pino document well under 32 KB). */
const RECENT_FINISHED_SHOWN = 8
const TABLE_ROWS_SHOWN = 60
const FEASIBILITY_SCAN_DEPTH = 3
const MILESTONE_STATUSES: readonly MilestoneStatus[] = ['done', 'active', 'pending', 'alarm']
/** Gate 0.2 cohorts, longest first so `frozen_heldout` / `track_c` win over shorter substrings. */
const COHORTS = ['frozen_heldout', 'overlays', 'track_c', 'dev', 'oss'] as const

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null)
const obj = (v: unknown): Json | null =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Json) : null
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

export function defaultPaths(): SourcePaths {
  const home = homedir()
  return {
    guardianRepo: join(home, 'guardian'),
    foundryRoot: join(home, 'foundry'),
    stateDir: resolveKovoStateDir(),
  }
}

/** Reads a JSON file: missing -> `null` silently, unparseable -> `null` + a recorded warning. */
function readJson(path: string, warnings: string[]): unknown {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    warnings.push(`${basename(path)}: unparseable JSON (${(err as Error).message.slice(0, 80)})`)
    return null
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

function cweList(r: Json): string[] {
  const raw = r.cwe ?? r.cwes
  const list = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : []
  const byCwe = obj(r.confirmedByCwe)
  const all = [
    ...list.filter((c): c is string => typeof c === 'string'),
    ...Object.keys(byCwe ?? {}),
  ]
  return [...new Set(all)].sort(cmp)
}

export function normalizeBenchRow(r: Json, miniApps: ReadonlySet<string>): BenchCell | null {
  const app = str(r.app) ?? str(r.target)
  if (!app) return null
  const decoy = num(r.decoyFalsePositives)
  const unmatched = num(r.unmatchedFalsePositives)
  const sumFp = decoy === null && unmatched === null ? null : (decoy ?? 0) + (unmatched ?? 0)
  const durationSec = num(r.durationSec)
  return {
    suite: str(r.suite) ?? '',
    app,
    split: str(r.split) ?? str(r.cohort) ?? 'dev',
    recordedAt: str(r.recordedAt) ?? str(r.ts) ?? str(r.finishedAt),
    status: str(r.status) ?? str(r.cellState),
    confirmed: num(r.confirmed),
    targets: num(r.targets),
    recall: num(r.recall),
    fp: num(r.cleanTwinFp) ?? num(r.fp) ?? sumFp,
    cwe: cweList(r),
    costUsd: num(r.costUsd),
    durationMs: num(r.durationMs) ?? (durationSec === null ? null : durationSec * 1000),
    miniApp: miniApps.has(app) || r.layer === 2 || r.layer === 'L2' || r.kind === 'mini-app',
  }
}

/** Latest row per (suite, app, split); later ledger lines win ties on `recordedAt`. */
export function readBenchLedger(
  path: string,
  miniApps: ReadonlySet<string>,
  warnings: string[],
): BenchCell[] {
  if (!existsSync(path)) return []
  const latest = new Map<string, BenchCell>()
  let bad = 0
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    if (!line.trim()) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      bad++
      continue
    }
    const row = obj(parsed)
    const cell = row ? normalizeBenchRow(row, miniApps) : null
    if (!cell) {
      bad++
      continue
    }
    const key = `${cell.suite}|${cell.app}|${cell.split}`
    const prev = latest.get(key)
    if (!prev || cmp(cell.recordedAt ?? '', prev.recordedAt ?? '') >= 0) latest.set(key, cell)
  }
  if (bad > 0) warnings.push(`kovo-bench-ledger.jsonl: ${bad} unparseable row(s) skipped`)
  return [...latest.values()].sort(
    (a, b) => cmp(a.app, b.app) || cmp(a.split, b.split) || cmp(a.suite, b.suite),
  )
}

function cohortOf(declared: string | null, file: string): string | null {
  const token = (declared ?? basename(file)).toLowerCase().replaceAll('-', '_')
  return COHORTS.find(c => token.includes(c)) ?? declared
}

function countClasses(doc: Json): { provable: number; fpP0: number; total: number } | null {
  const counts = obj(doc.counts) ?? obj(doc.summary) ?? obj(doc.classCounts)
  if (counts && (num(counts.PROVABLE_0FP) !== null || num(counts.FP_P0) !== null)) {
    const total = Object.values(counts).reduce<number>((a, v) => a + (num(v) ?? 0), 0)
    return { provable: num(counts.PROVABLE_0FP) ?? 0, fpP0: num(counts.FP_P0) ?? 0, total }
  }
  const rows = [doc.apps, doc.rows, doc.results].find(Array.isArray)
  if (!rows) return null
  let provable = 0
  let fpP0 = 0
  for (const item of rows) {
    const r = obj(item)
    const cls = r
      ? (str(r.classification) ?? str(r.class) ?? str(r.verdict) ?? str(r.status))
      : null
    if (cls === 'PROVABLE_0FP') provable++
    else if (cls === 'FP_P0') fpP0++
  }
  return { provable, fpP0, total: rows.length }
}

function feasibilityFiles(dir: string, depth: number): string[] {
  if (depth < 0 || !existsSync(dir)) return []
  const out: string[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...feasibilityFiles(abs, depth - 1))
    else if (ent.isFile() && ent.name.endsWith('.json')) out.push(abs)
  }
  return out.sort(cmp)
}

/** Latest Gate 0.2 counts per cohort (`generatedAt` / `recordedAt`, falling back to file mtime). */
export function readFeasibility(dir: string, warnings: string[]): FeasibilityCohort[] {
  const latest = new Map<string, FeasibilityCohort>()
  const consider = (doc: Json, declared: string | null, file: string, fallbackAt: string): void => {
    const cohort = cohortOf(declared, file)
    const counts = countClasses(doc)
    if (!cohort || !counts) return
    const generatedAt = str(doc.generatedAt) ?? str(doc.recordedAt) ?? fallbackAt
    const prev = latest.get(cohort)
    if (!prev || cmp(generatedAt, prev.generatedAt) >= 0)
      latest.set(cohort, { cohort, ...counts, generatedAt, source: relative(dir, file) })
  }
  for (const file of feasibilityFiles(dir, FEASIBILITY_SCAN_DEPTH)) {
    const doc = obj(readJson(file, warnings))
    if (!doc) continue
    const fallbackAt = statSync(file).mtime.toISOString()
    const nested = obj(doc.cohorts)
    if (nested) {
      for (const [name, sub] of Object.entries(nested)) {
        const subDoc = obj(sub)
        if (subDoc) consider({ generatedAt: doc.generatedAt, ...subDoc }, name, file, fallbackAt)
      }
    } else consider(doc, str(doc.cohort) ?? str(doc.split) ?? str(doc.track), file, fallbackAt)
  }
  const order = (c: string): number => {
    const i = (COHORTS as readonly string[]).indexOf(c)
    return i < 0 ? COHORTS.length : i
  }
  return [...latest.values()].sort(
    (a, b) => order(a.cohort) - order(b.cohort) || cmp(a.cohort, b.cohort),
  )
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
    all.push({
      stream: str(w.stream) ?? id,
      status: str(w.status) ?? 'unknown',
      model: str(w.model),
      title: str(w.title),
      startedAt: str(w.startedAt),
      finishedAt: str(w.finishedAt),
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

export function readMilestonesState(path: string, warnings: string[]): MilestonesState {
  const doc = obj(readJson(path, warnings))
  const miniApps = Array.isArray(doc?.miniApps)
    ? doc.miniApps.filter((a): a is string => typeof a === 'string')
    : []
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
  return { miniApps, milestones }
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

function recallStatus(cells: BenchCell[]): MilestoneStatus {
  if (cells.length === 0) return 'pending'
  if (cells.some(c => (c.fp ?? 0) > 0)) return 'alarm'
  return cells.every(fullRecall) ? 'done' : 'active'
}

function fullRecall(c: BenchCell): boolean {
  if (c.recall !== null) return c.recall >= 1
  return c.targets !== null && c.targets > 0 && (c.confirmed ?? 0) >= c.targets
}

function feasibilityStatus(cohorts: FeasibilityCohort[]): MilestoneStatus {
  if (cohorts.length === 0) return 'pending'
  if (cohorts.some(c => c.fpP0 > 0)) return 'alarm'
  return cohorts.every(c => c.total > 0 && c.provable === c.total) ? 'done' : 'active'
}

function recallEvidence(cells: BenchCell[]): string {
  if (cells.length === 0) return 'no ledger rows'
  const confirmed = cells.reduce((a, c) => a + (c.confirmed ?? 0), 0)
  const targets = cells.reduce((a, c) => a + (c.targets ?? 0), 0)
  return `${cells.filter(fullRecall).length}/${cells.length} apps full recall · ${confirmed}/${targets} confirmed`
}

function feasibilityEvidence(cohorts: FeasibilityCohort[], names: readonly string[]): string {
  return names
    .map(n => {
      const c = cohorts.find(x => x.cohort === n)
      return c ? `${n} ${c.provable}/${c.total} PROVABLE_0FP, ${c.fpP0} FP_P0` : `${n} —`
    })
    .join(' · ')
}

export function deriveMilestones(
  bench: BenchCell[],
  feasibility: FeasibilityCohort[],
  fpAlarm: Snapshot['fpAlarm'],
  state: MilestonesState,
): MilestoneRow[] {
  const oss = bench.filter(c => !c.miniApp)
  const mini = bench.filter(c => c.miniApp)
  const canonical = oss.filter(c => c.split === 'dev')
  const heldOut = oss.filter(c => c.split !== 'dev')
  const cohorts = (names: readonly string[]): FeasibilityCohort[] =>
    feasibility.filter(c => names.includes(c.cohort))
  const floorStatus: MilestoneStatus = fpAlarm.alarm
    ? 'alarm'
    : fpAlarm.cleanTwinFp === 0
      ? 'done'
      : 'pending'
  const rows: MilestoneRow[] = [
    {
      id: 'M0',
      title: '0-FP floor (clean twins + Gate 0.2)',
      track: 'kernel',
      status: floorStatus,
      evidence: `cleanTwinFp ${fpAlarm.cleanTwinFp ?? '—'} · FP_P0 ${fpAlarm.fpP0} · bench FP ${fpAlarm.benchFp}`,
    },
    {
      id: 'M1',
      title: 'Layer-2 mini-apps graduate',
      track: 'mini-apps',
      status: recallStatus(mini),
      evidence: recallEvidence(mini),
    },
    {
      id: 'M2',
      title: 'Gate 0.2 dev feasibility',
      track: 'north star',
      status: feasibilityStatus(cohorts(['dev'])),
      evidence: feasibilityEvidence(feasibility, ['dev']),
    },
    {
      id: 'M3',
      title: 'Canonical OSS recall (dev split)',
      track: 'north star',
      status: recallStatus(canonical),
      evidence: recallEvidence(canonical),
    },
    {
      id: 'M4',
      title: 'Frozen held-out recall',
      track: 'north star',
      status: combine([feasibilityStatus(cohorts(['frozen_heldout'])), recallStatus(heldOut)]),
      evidence: `${feasibilityEvidence(feasibility, ['frozen_heldout'])} · ${recallEvidence(heldOut)}`,
    },
    {
      id: 'M5',
      title: 'Real-world OSS + overlays + Track C at 0 FP',
      track: 'north star',
      status: feasibilityStatus(cohorts(['oss', 'overlays', 'track_c'])),
      evidence: feasibilityEvidence(feasibility, ['oss', 'overlays', 'track_c']),
    },
  ].map(r => ({ ...r, note: '' }))
  return rows.map(r => {
    const o = state.milestones[r.id]
    if (!o) return r
    return { ...r, title: o.title ?? r.title, status: o.status ?? r.status, note: o.note ?? '' }
  })
}

// ---------------------------------------------------------------------------------------------
// Snapshot + render
// ---------------------------------------------------------------------------------------------

export function collectSnapshot(paths: SourcePaths): Snapshot {
  const warnings: string[] = []
  const state = readMilestonesState(join(paths.stateDir, 'milestones-state.json'), warnings)
  const results = join(paths.foundryRoot, 'benchmarks', 'results', 'kovo-bench-ledger.jsonl')
  const bench = readBenchLedger(results, new Set(state.miniApps), warnings)
  const feasibility = readFeasibility(
    join(paths.foundryRoot, 'benchmarks', 'feasibility'),
    warnings,
  )
  const workers = readWorkers(join(paths.stateDir, 'worker-registry.json'), warnings)
  const council = readCouncil(join(paths.stateDir, 'next-council-ledger.json'), warnings)
  const fpP0 = feasibility.reduce((a, c) => a + c.fpP0, 0)
  const benchFp = bench.reduce((a, c) => a + (c.fp ?? 0), 0)
  const cleanTwinFp = council.cleanTwinFp
  const fpAlarm = {
    cleanTwinFp,
    fpP0,
    benchFp,
    alarm: (cleanTwinFp ?? 0) > 0 || fpP0 > 0 || benchFp > 0,
  }
  return {
    guardianSha: originMainSha(paths.guardianRepo, warnings),
    foundrySha: originMainSha(paths.foundryRoot, warnings),
    bench,
    feasibility,
    running: workers.running,
    recentFinished: workers.recentFinished.slice(0, RECENT_FINISHED_SHOWN),
    council,
    milestones: deriveMilestones(bench, feasibility, fpAlarm, state),
    fpAlarm,
    warnings,
  }
}

const cell = (v: string | number | null): string =>
  v === null || v === '' ? '—' : String(v).replaceAll('|', '\\|').replaceAll('\n', ' ')
const pct = (v: number | null): string => (v === null ? '—' : `${Math.round(v * 1000) / 10}%`)
const usd = (v: number | null): string => (v === null ? '—' : `$${v.toFixed(2)}`)
const dur = (ms: number | null): string => {
  if (ms === null) return '—'
  const s = Math.round(ms / 1000)
  return s >= 60 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s` : `${s}s`
}

function benchStatus(c: BenchCell): string {
  if ((c.fp ?? 0) > 0) return 'alarm'
  return c.status ?? '—'
}

function benchTable(cells: BenchCell[], empty: string): string[] {
  if (cells.length === 0) return [`_${empty}_`]
  const out = [
    '| App | Split | Status | Confirmed | Recall | FP | CWE | Cost | Duration | Recorded |',
    '| :--- | :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: | :--- |',
  ]
  for (const c of cells.slice(0, TABLE_ROWS_SHOWN)) {
    const confirmed = c.confirmed === null ? null : `${c.confirmed}/${c.targets ?? '?'}`
    out.push(
      `| \`${cell(c.app)}\` | ${cell(c.split)} | ${cell(benchStatus(c))} | ${cell(confirmed)} | ${pct(c.recall)} | ` +
        `${cell(c.fp)} | ${cell(c.cwe.join(', '))} | ${usd(c.costUsd)} | ${dur(c.durationMs)} | ${cell(c.recordedAt)} |`,
    )
  }
  if (cells.length > TABLE_ROWS_SHOWN)
    out.push('', `_${cells.length - TABLE_ROWS_SHOWN} more row(s) omitted_`)
  return out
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
  const fp = s.fpAlarm.alarm
    ? `🚨 FP_P0 alarm (twin ${s.fpAlarm.cleanTwinFp ?? 0}, P0 ${s.fpAlarm.fpP0})`
    : s.fpAlarm.cleanTwinFp !== null || s.feasibility.length > 0 || s.bench.length > 0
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
      '| Cohort | Status | PROVABLE_0FP | FP_P0 | Apps | Generated |',
      '| :--- | :--- | ---: | ---: | ---: | :--- |',
    )
    for (const c of s.feasibility)
      lines.push(
        `| ${cell(c.cohort)} | ${feasibilityStatus([c])} | ${c.provable} | ${c.fpP0} | ${c.total} | ${cell(c.generatedAt)} |`,
      )
  }
  lines.push('', '## Real-World OSS Recall', '')
  lines.push(
    ...benchTable(
      s.bench.filter(c => !c.miniApp),
      'no OSS bench ledger rows',
    ),
  )
  lines.push('', '## Layer-2 Mini-Apps', '')
  lines.push(
    ...benchTable(
      s.bench.filter(c => c.miniApp),
      'no mini-app ledger rows',
    ),
  )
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
    else if (a === '--state-dir') paths.stateDir = resolve(value(i++, a))
    else throw new Error(`unknown argument: ${a}`)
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
