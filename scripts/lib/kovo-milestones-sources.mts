/**
 * Read-only parsers for the real on-disk benchmark sources behind `scripts/kovo-milestones-live.mts`:
 *
 *   <foundry>/benchmarks/results/kovo-bench-ledger.jsonl   `kovo-bench-ledger/v1` rows (latest per suite/app/split/variant)
 *   <foundry>/benchmarks/feasibility/feasibility-ledger.json
 *       `{ <sha>: { proofGt?: { <caseId>: {verdict, split?, vulnClass, ts}, recall }, overlays?: {...},
 *                   <app>: {verdict, ts} } }` (the Gate 0.2 writer `bench-proof-feasibility-gate.mjs`)
 *   <foundry>/benchmarks/feasibility/** + <wave-dir>/*.json   `kovo-proof-gt-micro-scorecard-v1` Layer-2 scorecards
 *       `{ format, startedAt, cases: { <caseId>: {verdict, split, vulnClass} } }` (`proof-gt-micro.mjs --out`)
 *   <wave-dir>/{w<N>,wave<N>}-*.json                         `kovo-arena-cluster-scorecard/v1` race scorecards
 *
 * Every parser records unreadable/unknown-shaped inputs in `warnings` (never silently dropped).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'

export type Json = Record<string, unknown>

export const num = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null
export const str = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null)
export const obj = (v: unknown): Json | null =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Json) : null
export const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Reads a JSON file: missing -> `null` silently, unparseable -> `null` + a recorded warning. */
export function readJson(path: string, warnings: string[]): unknown {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    warnings.push(`${basename(path)}: unparseable JSON (${(err as Error).message.slice(0, 80)})`)
    return null
  }
}

// ---------------------------------------------------------------------------------------------
// kovo-bench ledger
// ---------------------------------------------------------------------------------------------

export interface BenchCell {
  suite: string
  app: string
  split: string
  /** `mode[/briefing][/authMode]`, e.g. `agentic/white_box/authenticated`. */
  variant: string
  recordedAt: string | null
  gitSha: string | null
  recall: number | null
  fp: number | null
  twinFp: number | null
  failedRuns: number
  costUsd: number | null
  durationSec: number | null
}

export const BENCH_SCHEMA = 'kovo-bench-ledger/v1'

/** One `kovo-bench-ledger/v1` row; suite-level rows (no `app`) are keyed by their suite. */
export function normalizeBenchRow(r: Json): BenchCell | null {
  if (r.schema !== BENCH_SCHEMA) return null
  const suite = str(r.suite)
  if (!suite) return null
  return {
    suite,
    app: str(r.app) ?? suite,
    split: str(r.split) ?? 'dev',
    variant: [str(r.mode), str(r.briefing), str(r.authMode)].filter(Boolean).join('/'),
    recordedAt: str(r.timestamp),
    gitSha: str(r.gitSha),
    recall: num(r.recall),
    fp: num(r.fpCount),
    twinFp: num(r.cleanTwinFpCount),
    failedRuns: (num(r.failedRunCount) ?? 0) + (num(r.missingRunCount) ?? 0),
    costUsd: num(r.costUsd),
    durationSec: num(r.durationSec),
  }
}

/** Latest row per (suite, app, split, variant); later ledger lines win `timestamp` ties. */
export function readBenchLedger(path: string, warnings: string[]): BenchCell[] {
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
    const c = row ? normalizeBenchRow(row) : null
    if (!c) {
      bad++
      continue
    }
    const key = `${c.suite}|${c.app}|${c.split}|${c.variant}`
    const prev = latest.get(key)
    if (!prev || cmp(c.recordedAt ?? '', prev.recordedAt ?? '') >= 0) latest.set(key, c)
  }
  if (bad > 0)
    warnings.push(`${basename(path)}: ${bad} unparseable or non-${BENCH_SCHEMA} row(s) skipped`)
  return [...latest.values()].sort(
    (a, b) =>
      cmp(a.suite, b.suite) ||
      cmp(a.app, b.app) ||
      cmp(a.split, b.split) ||
      cmp(a.variant, b.variant),
  )
}

// ---------------------------------------------------------------------------------------------
// Gate 0.2 feasibility (ledger + Layer-2 micro scorecards)
// ---------------------------------------------------------------------------------------------

export interface FeasibilityCohort {
  cohort: string
  provable: number
  fpP0: number
  total: number
  generatedAt: string
  source: string
}

export interface ClassCoverage {
  vulnClass: string
  provable: number
  total: number
}

export interface Gate02 {
  cohorts: FeasibilityCohort[]
  classes: ClassCoverage[]
}

interface Gate02Case {
  cohort: string
  id: string
  verdict: string
  vulnClass: string | null
  ts: string
  source: string
}

export const LEDGER_FILE = 'feasibility-ledger.json'
export const MICRO_SCORECARD_FORMAT = 'kovo-proof-gt-micro-scorecard-v1'
/** Gate 0.2 cohort display order; unknown cohorts sort after these. */
export const COHORTS = ['dev', 'frozen_heldout', 'oss', 'oss_apps', 'overlays', 'track_c'] as const
/** Ledger sub-objects keyed by case id (each carries a non-case `recall` sibling). */
const CASE_MAPS: Record<string, string> = { proofGt: 'oss', overlays: 'overlays' }
const NON_CASE_KEYS = new Set(['recall'])
const FEASIBILITY_SCAN_DEPTH = 3

const cohortOfSplit = (split: string | null, fallback: string): string =>
  split === null ? fallback : split === 'heldout' ? 'frozen_heldout' : split

function jsonFiles(dir: string, depth: number): string[] {
  if (depth < 0 || !existsSync(dir)) return []
  const out: string[] = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const abs = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...jsonFiles(abs, depth - 1))
    else if (ent.isFile() && ent.name.endsWith('.json')) out.push(abs)
  }
  return out.sort(cmp)
}

function caseMap(
  map: Json,
  fallbackCohort: string,
  fallbackTs: string,
  source: string,
  out: Gate02Case[],
  warnings: string[],
): void {
  for (const [id, raw] of Object.entries(map)) {
    if (NON_CASE_KEYS.has(id)) continue
    const r = obj(raw)
    const verdict = str(r?.verdict)
    if (!r || !verdict) {
      warnings.push(`${source}: case ${id} has no verdict`)
      continue
    }
    out.push({
      cohort: cohortOfSplit(str(r.split), fallbackCohort),
      id,
      verdict,
      vulnClass: str(r.vulnClass),
      ts: str(r.ts) ?? fallbackTs,
      source,
    })
  }
}

/** `{ <sha>: { proofGt?, overlays?, <app>: {verdict} } }` -> per-case rows (farm app-gate rows -> `oss_apps`). */
function ledgerCases(doc: Json, fallbackTs: string, out: Gate02Case[], warnings: string[]): void {
  for (const [sha, rawBucket] of Object.entries(doc)) {
    const bucket = obj(rawBucket)
    const source = `${LEDGER_FILE}@${sha.slice(0, 9)}`
    if (!bucket) {
      warnings.push(`${source}: SHA bucket is not an object`)
      continue
    }
    const apps: Json = {}
    for (const [key, value] of Object.entries(bucket)) {
      const cohort = CASE_MAPS[key]
      const sub = obj(value)
      if (cohort && sub) caseMap(sub, cohort, fallbackTs, source, out, warnings)
      else if (sub && str(sub.verdict)) apps[key] = { ...sub, split: null }
      else warnings.push(`${source}: unknown key ${key}`)
    }
    caseMap(apps, 'oss_apps', fallbackTs, source, out, warnings)
  }
}

/** Latest Gate 0.2 verdict per (cohort, case id) across the ledger and every Layer-2 micro scorecard. */
export function readGate02(feasibilityDir: string, waveDir: string, warnings: string[]): Gate02 {
  const cases: Gate02Case[] = []
  const files = [...jsonFiles(feasibilityDir, FEASIBILITY_SCAN_DEPTH), ...jsonFiles(waveDir, 0)]
  for (const file of files) {
    const doc = obj(readJson(file, warnings))
    if (!doc) continue
    const mtime = statSync(file).mtime.toISOString()
    if (basename(file) === LEDGER_FILE) ledgerCases(doc, mtime, cases, warnings)
    else if (doc.format === MICRO_SCORECARD_FORMAT) {
      const map = obj(doc.cases)
      const split = str(doc.split)
      const source = relative(file.startsWith(waveDir) ? waveDir : feasibilityDir, file)
      if (map)
        caseMap(
          map,
          split === 'all' ? 'dev' : (split ?? 'dev'),
          str(doc.startedAt) ?? mtime,
          source,
          cases,
          warnings,
        )
      else warnings.push(`${source}: micro scorecard has no cases map`)
    }
  }
  const latest = new Map<string, Gate02Case>()
  for (const c of cases) {
    const key = `${c.cohort}|${c.id}`
    const prev = latest.get(key)
    if (!prev || cmp(c.ts, prev.ts) >= 0) latest.set(key, c)
  }
  const byCohort = new Map<string, FeasibilityCohort>()
  const byClass = new Map<string, ClassCoverage>()
  for (const c of latest.values()) {
    const agg = byCohort.get(c.cohort) ?? {
      cohort: c.cohort,
      provable: 0,
      fpP0: 0,
      total: 0,
      generatedAt: c.ts,
      source: c.source,
    }
    agg.total++
    if (c.verdict === 'PROVABLE_0FP') agg.provable++
    if (c.verdict === 'FP_P0') agg.fpP0++
    if (cmp(c.ts, agg.generatedAt) > 0) Object.assign(agg, { generatedAt: c.ts, source: c.source })
    byCohort.set(c.cohort, agg)
    if (!c.vulnClass) continue
    const cls = byClass.get(c.vulnClass) ?? { vulnClass: c.vulnClass, provable: 0, total: 0 }
    cls.total++
    if (c.verdict === 'PROVABLE_0FP') cls.provable++
    byClass.set(c.vulnClass, cls)
  }
  const order = (c: string): number => {
    const i = (COHORTS as readonly string[]).indexOf(c)
    return i < 0 ? COHORTS.length : i
  }
  return {
    cohorts: [...byCohort.values()].sort(
      (a, b) => order(a.cohort) - order(b.cohort) || cmp(a.cohort, b.cohort),
    ),
    classes: [...byClass.values()].sort((a, b) => cmp(a.vulnClass, b.vulnClass)),
  }
}

// ---------------------------------------------------------------------------------------------
// Arena race scorecards (`~/wave3/w<N>-<app>-<sha>.json`, `wave<N>-*.json`)
// ---------------------------------------------------------------------------------------------

export interface RaceCell {
  app: string
  runId: string
  recordedAt: string
  /** `ok` for a non-failed cell, else the engine stop reason (`root_failed`, `cell_failed`, ...). */
  status: string
  stopReason: string | null
  confirmed: number | null
  classes: string[]
  twinFp: number | null
  twinRunId: string | null
  costUsd: number | null
  elapsedSec: number | null
}

export const RACE_SCHEMA = 'kovo-arena-cluster-scorecard/v1'
/** Race scorecards only; `-babysitter.json` / `.arena-merged.json` siblings carry other schemas. */
const RACE_FILE_RE = /^(?:w\d+|wave\d*)-.+(?<!-babysitter|\.arena-merged)\.json$/
/** foundry's twin naming contract (`bench-proof-feasibility-gate.mjs` CLEAN_SUFFIX). */
const CLEAN_SUFFIX = '-clean'

interface RaceRecord {
  app: string
  twin: boolean
  runId: string
  recordedAt: string
  failed: boolean
  result: Json | null
}

function raceRecords(waveDir: string, warnings: string[]): RaceRecord[] {
  if (!existsSync(waveDir)) return []
  const out: RaceRecord[] = []
  for (const name of readdirSync(waveDir)
    .filter(n => RACE_FILE_RE.test(n))
    .sort(cmp)) {
    const file = join(waveDir, name)
    if (!statSync(file).isFile()) continue
    const doc = obj(readJson(file, warnings))
    if (!doc) continue
    if (doc.schema !== RACE_SCHEMA) {
      warnings.push(`${name}: not a ${RACE_SCHEMA} scorecard`)
      continue
    }
    const runId = str(doc.runId) ?? name.replace(/\.json$/, '')
    const recordedAt = statSync(file).mtime.toISOString()
    for (const raw of Array.isArray(doc.records) ? doc.records : []) {
      const r = obj(raw)
      const target = str(r?.target)
      if (!r || !target) continue
      const twin = r.role === 'twin'
      const app =
        twin && target.endsWith(CLEAN_SUFFIX) ? target.slice(0, -CLEAN_SUFFIX.length) : target
      out.push({ app, twin, runId, recordedAt, failed: r.failed === true, result: obj(r.result) })
    }
  }
  return out
}

const newer = (a: RaceRecord, b: RaceRecord | undefined): boolean =>
  !b ||
  cmp(a.recordedAt, b.recordedAt) > 0 ||
  (a.recordedAt === b.recordedAt && cmp(a.runId, b.runId) >= 0)

/** Latest vuln-cell race result per app, joined with that app's latest clean-twin cell (confirmed = FP). */
export function readRaceScorecards(waveDir: string, warnings: string[]): RaceCell[] {
  const vuln = new Map<string, RaceRecord>()
  const twin = new Map<string, RaceRecord>()
  for (const r of raceRecords(waveDir, warnings)) {
    const into = r.twin ? twin : vuln
    if (newer(r, into.get(r.app))) into.set(r.app, r)
  }
  const cells: RaceCell[] = []
  for (const [app, r] of vuln) {
    const res = r.result
    const stopReason = str(res?.stopReason)
    const byOracle = obj(res?.confirmedByOracle) ?? {}
    const t = twin.get(app)
    const twinConfirmed = t ? num(t.result?.confirmedCount) : null
    cells.push({
      app,
      runId: r.runId,
      recordedAt: r.recordedAt,
      status: r.failed ? (stopReason ?? 'failed') : 'ok',
      stopReason,
      confirmed: num(res?.confirmedCount),
      classes: Object.keys(byOracle)
        .filter(k => (num(byOracle[k]) ?? 0) > 0)
        .sort(cmp),
      twinFp: t && !t.failed ? (twinConfirmed ?? 0) : twinConfirmed,
      twinRunId: t?.runId ?? null,
      costUsd: num(res?.spendUsd),
      elapsedSec: num(res?.elapsedSec),
    })
  }
  return cells.sort((a, b) => cmp(a.app, b.app))
}
