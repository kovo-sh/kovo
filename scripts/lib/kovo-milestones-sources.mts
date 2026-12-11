/**
 * Read-only parsers for the real on-disk benchmark sources behind `scripts/kovo-milestones-live.mts`:
 *
 *   <foundry>/benchmarks/results/kovo-bench-ledger.jsonl   `kovo-bench-ledger/v1` rows (latest per suite/app/split/variant)
 *   <foundry>/benchmarks/{feasibility/**,results/*}/*.json   Gate 0.2 reports (cohort-hinted by path tokens):
 *       SHA-keyed ledgers, any filename (`bench-proof-feasibility-gate.mjs --out`):
 *       `{ <sha>: { proofGt?: { <caseId>: {verdict, split?, vulnClass, ts}, recall }, overlays?: {...},
 *                   <app>: {verdict, ts} } }`
 *       `kovo-proof-gt-micro-scorecard-v1` Layer-2 scorecards (also top-level <wave-dir>/*.json)
 *       `{ format, startedAt, split, cases: { <caseId>: {verdict, split, vulnClass} } }` (`proof-gt-micro.mjs --out`)
 *       `{ cohort, cases: { <caseId>: {verdict, ...} } }` cohort-tagged reports
 *   <root>/{w<N>,wave<N>,*-clean-*}{.json,/scorecard.json}  `kovo-arena-cluster-scorecard/v1` race scorecards
 *
 * Every parser records unreadable/unknown-shaped inputs in `warnings` (never silently dropped); only JSON that is not a
 * Gate 0.2 / race document at all (other schemas in shared roots such as `$TMPDIR` or a run dir) is skipped.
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
/** Ledger sub-objects keyed by case id (each carries a non-case `recall` sibling): `explicit` beats every hint. */
const CASE_MAPS: Record<string, { cohort: string; explicit: boolean }> = {
  proofGt: { cohort: 'oss', explicit: false },
  overlays: { cohort: 'overlays', explicit: true },
}
const NON_CASE_KEYS = new Set(['recall'])
const FEASIBILITY_SCAN_DEPTH = 3
/** `benchmarks/results/` also holds bulky per-run artefacts: only its top level + one dir level is scanned. */
const RESULTS_SCAN_DEPTH = 1
/** A Gate 0.2 ledger is keyed by guardian git SHA (`bench-proof-feasibility-gate.mjs --out <any>.json`). */
const SHA_KEY_RE = /^[0-9a-f]{7,40}$/

const cohortOfSplit = (split: string | null): string | null =>
  split === null ? null : split === 'heldout' ? 'frozen_heldout' : split

/**
 * The cohort a report's path names (`dev-gate02.json`, `frozen_heldout/run.json`, `track_c.json`): the nearest
 * path segment carrying a `-`/`.`-delimited Gate 0.2 cohort token wins; `null` when no segment names one.
 */
export function cohortOfPath(relPath: string): string | null {
  for (const segment of relPath.split(/[\\/]/).reverse()) {
    for (const token of segment.replace(/\.json$/, '').split(/[^A-Za-z0-9_]+/)) {
      const cohort = cohortOfSplit(token)
      if (cohort && (COHORTS as readonly string[]).includes(cohort)) return cohort
    }
  }
  return null
}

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

/** Cohort resolution: `explicit` (doc `cohort` / ledger `overlays`) > case `split` > path `hint` > `fallback`. */
interface CohortRule {
  explicit: string | null
  hint: string | null
  fallback: string
}

function caseMap(
  map: Json,
  rule: CohortRule,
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
      cohort: rule.explicit ?? cohortOfSplit(str(r.split)) ?? rule.hint ?? rule.fallback,
      id,
      verdict,
      vulnClass: str(r.vulnClass),
      ts: str(r.ts) ?? fallbackTs,
      source,
    })
  }
}

const isLedgerShape = (doc: Json): boolean => {
  const keys = Object.keys(doc)
  return keys.length > 0 && keys.every(k => SHA_KEY_RE.test(k) && obj(doc[k]) !== null)
}

/** `{ <sha>: { proofGt?, overlays?, <app>: {verdict} } }` -> per-case rows (farm app-gate rows -> `oss_apps`). */
function ledgerCases(
  doc: Json,
  file: { name: string; hint: string | null; mtime: string },
  out: Gate02Case[],
  warnings: string[],
): void {
  for (const [sha, rawBucket] of Object.entries(doc)) {
    const bucket = obj(rawBucket)
    const source = `${file.name}@${sha.slice(0, 9)}`
    if (!bucket) {
      warnings.push(`${source}: SHA bucket is not an object`)
      continue
    }
    const apps: Json = {}
    for (const [key, value] of Object.entries(bucket)) {
      const mapped = CASE_MAPS[key]
      const sub = obj(value)
      if (mapped && sub) {
        const rule = mapped.explicit
          ? { explicit: mapped.cohort, hint: null, fallback: mapped.cohort }
          : { explicit: null, hint: file.hint, fallback: mapped.cohort }
        caseMap(sub, rule, file.mtime, source, out, warnings)
      } else if (sub && str(sub.verdict)) apps[key] = { ...sub, split: null }
      else warnings.push(`${source}: unknown key ${key}`)
    }
    const appRule = { explicit: 'oss_apps', hint: null, fallback: 'oss_apps' }
    caseMap(apps, appRule, file.mtime, source, out, warnings)
  }
}

/**
 * Latest Gate 0.2 verdict per (cohort, case id) across every SHA-keyed feasibility ledger (any filename), every
 * Layer-2 micro scorecard, and every cohort-tagged `{ cohort, cases }` report under `<foundry>/benchmarks/feasibility/`,
 * `<foundry>/benchmarks/results/`, and the top level of `<wave-dir>`.
 */
export function readGate02(
  scanDirs: { feasibilityDir: string; resultsDir: string; waveDir: string },
  warnings: string[],
): Gate02 {
  const cases: Gate02Case[] = []
  const roots: [string, number][] = [
    [scanDirs.feasibilityDir, FEASIBILITY_SCAN_DEPTH],
    [scanDirs.resultsDir, RESULTS_SCAN_DEPTH],
    [scanDirs.waveDir, 0],
  ]
  for (const [root, depth] of roots) {
    for (const file of jsonFiles(root, depth)) {
      const doc = obj(readJson(file, warnings))
      if (!doc) continue
      const source = relative(root, file)
      const mtime = statSync(file).mtime.toISOString()
      const hint = cohortOfPath(source)
      if (basename(file) === LEDGER_FILE || isLedgerShape(doc)) {
        ledgerCases(doc, { name: basename(file), hint, mtime }, cases, warnings)
        continue
      }
      const declared = str(doc.cohort)
      if (doc.format !== MICRO_SCORECARD_FORMAT && declared === null) continue
      const map = obj(doc.cases)
      if (!map) {
        warnings.push(`${source}: Gate 0.2 report has no cases map`)
        continue
      }
      const split = str(doc.split)
      const rule: CohortRule = {
        explicit: cohortOfSplit(declared),
        hint: hint ?? (split === 'all' ? null : cohortOfSplit(split)),
        fallback: 'dev',
      }
      caseMap(
        map,
        rule,
        str(doc.startedAt) ?? str(doc.generatedAt) ?? mtime,
        source,
        cases,
        warnings,
      )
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
/** Race run names: `w<N>-*` / `wave<N>-*` waves or a `*-clean-*` clean-twin certification run. */
const RACE_DIR_RE = /^(?:(?:w\d+|wave\d*)-.+|.+-clean-.+)$/
/** Race scorecard files (same names + `.json`); `-babysitter` / `.arena-merged` siblings carry other schemas. */
const RACE_FILE_RE = /^(?:(?:w\d+|wave\d*)-.+|.+-clean-.+)(?<!-babysitter|\.arena-merged)\.json$/
const RUN_DIR_SCORECARD = 'scorecard.json'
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

/** One race scorecard file; `strict` (the dedicated wave dir) warns on foreign schemas, shared roots skip them. */
function scorecardRecords(
  file: string,
  fallbackRunId: string,
  strict: boolean,
  out: RaceRecord[],
  warnings: string[],
): void {
  if (!statSync(file).isFile()) return
  const doc = obj(readJson(file, warnings))
  if (!doc) return
  if (doc.schema !== RACE_SCHEMA) {
    if (strict) warnings.push(`${basename(file)}: not a ${RACE_SCHEMA} scorecard`)
    return
  }
  const runId = str(doc.runId) ?? fallbackRunId
  const recordedAt = statSync(file).mtime.toISOString()
  for (const raw of Array.isArray(doc.records) ? doc.records : []) {
    const r = obj(raw)
    const target = str(r?.target)
    if (!r || !target) continue
    // A `-clean` target is the clean twin even when an older caller raced it as a plain `--apps` vuln cell.
    const clean = target.endsWith(CLEAN_SUFFIX)
    const twin = r.role === 'twin' || clean
    const app = clean ? target.slice(0, -CLEAN_SUFFIX.length) : target
    out.push({ app, twin, runId, recordedAt, failed: r.failed === true, result: obj(r.result) })
  }
}

/**
 * Race scorecards under each root: top-level `<race-name>.json` files plus `<race-name>/` run dirs (their
 * `scorecard.json` and `<race-name>.json` children). Only the first root (the wave dir) is `strict`.
 */
function raceRecords(roots: readonly string[], warnings: string[]): RaceRecord[] {
  const out: RaceRecord[] = []
  const seen = new Set<string>()
  roots.forEach((root, i) => {
    if (seen.has(root) || !existsSync(root)) return
    seen.add(root)
    for (const ent of readdirSync(root, { withFileTypes: true }).sort((a, b) =>
      cmp(a.name, b.name),
    )) {
      const abs = join(root, ent.name)
      if (ent.isFile() && RACE_FILE_RE.test(ent.name))
        scorecardRecords(abs, ent.name.replace(/\.json$/, ''), i === 0, out, warnings)
      else if (ent.isDirectory() && RACE_DIR_RE.test(ent.name)) {
        for (const name of readdirSync(abs).sort(cmp))
          if (name === RUN_DIR_SCORECARD || RACE_FILE_RE.test(name))
            scorecardRecords(join(abs, name), ent.name, false, out, warnings)
      }
    }
  })
  return out
}

const newer = (a: RaceRecord, b: RaceRecord | undefined): boolean =>
  !b ||
  cmp(a.recordedAt, b.recordedAt) > 0 ||
  (a.recordedAt === b.recordedAt && cmp(a.runId, b.runId) >= 0)

/** A twin run certifies (or refutes) 0 FP unless it failed without confirming anything. */
const validTwin = (r: RaceRecord): boolean => !r.failed || (num(r.result?.confirmedCount) ?? 0) > 0

/**
 * Latest vuln-cell race result per app, joined with that app's newest VALID clean-twin run (confirmed = FP): a newer
 * 0-FP twin supersedes an older wave's FP, a newer >= 1-FP twin re-alarms, and a failed twin run with no confirms
 * never clears an earlier FP (it only shows when no valid twin run exists).
 */
export function readRaceScorecards(roots: readonly string[], warnings: string[]): RaceCell[] {
  const vuln = new Map<string, RaceRecord>()
  const twin = new Map<string, RaceRecord>()
  const twinAny = new Map<string, RaceRecord>()
  for (const r of raceRecords(roots, warnings)) {
    if (!r.twin) {
      if (newer(r, vuln.get(r.app))) vuln.set(r.app, r)
      continue
    }
    if (newer(r, twinAny.get(r.app))) twinAny.set(r.app, r)
    if (validTwin(r) && newer(r, twin.get(r.app))) twin.set(r.app, r)
  }
  const cells: RaceCell[] = []
  for (const [app, r] of vuln) {
    const res = r.result
    const stopReason = str(res?.stopReason)
    const byOracle = obj(res?.confirmedByOracle) ?? {}
    const t = twin.get(app) ?? twinAny.get(app)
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
