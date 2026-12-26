#!/usr/bin/env node
// @coord-callable: Compute $0 5-layer fleet performance & throughput telemetry digest (~5s)
/**
 * perf-telemetry-digest (SYSTEMATIC-PERF-CADENCE a): a `$0`, deterministic, local-file-only 5-layer performance digest
 * run every 3h by the `kovo-perf-telemetry-digest` guardian timer (scripts/host-control-plane.json, `kovo-ops.slice`).
 * It spawns no LLM and no heavy compute (only a few `git log` / `ls-tree` reads), so it is safe on a devbox with
 * `local.disabled=true`.
 *
 *   node scripts/perf-telemetry-digest.mts [--window-hours <n>] [--state-dir <dir>] [--runs-dir <dir>] [--repo <dir>]
 *        [--out-md <path>] [--out-json <path>] [--json]
 *
 * Layers (reducers: scripts/lib/perf-telemetry-layers.mts; a missing source makes its layer `unavailable`):
 *   1 worker      `<state>/worker-logs/{kovo-dispatch,batch}-*.log` (mtime in window) + `<train>/merge-logs/r305-*`
 *   2 preEnqueue  PRE_ENQUEUE_* lines of the same dispatch logs + `scripts/fast-test-timings.json` vs `tests/*.test.ts`
 *   3 mergeTrain  `<train>/merge-logs/*` lines whose producer time is in the window (lib/merge-log-clock.mts: a
 *                 `MERGE_LOG_CLOCK` line or the file-name start; never mtime; a line with no producer time, e.g. a
 *                 long-lived log's lines before its first clock line, is never counted, only reported as
 *                 `unclockedTokenLines`), `<queue>/main-landings.jsonl`,
 *                 `<queue>/flake-ledger.jsonl` (timeout rows: run-fast-tests.mjs `isTimeoutFlakeRow`, joined to the
 *                 windowed landings' SHAs: rate = landed batches with a timeout flake / landed batches),
 *                 `<queue>/merge-train-queue.json` (queue wait: landed `updatedAt` - `enqueuedAt` per ticket landed in
 *                 the window), windowed `main` commit subjects, merged branch commits included (regen
 *                 share: generated-reset + enqueue-autofix bot commits) and first-parent commit count (invariants)
 *                 `conflictHotspots`: distinct conflict reports per file (lib/conflict-hotspots.mts) over the window and the
 *                 last 7 days, from the queue tickets + the standing consumer's log; deleted files read off `main`'s tree
 * `<state>` is the state root, `<train>` the merge-train state dir and `<queue>` the merge-train queue dir their writers
 * use (scripts/lib/kovo-state-dir.mts `resolveKovoStateDir()` / `resolveKovoStatePath('gate')` /
 * `resolveMergeTrainQueueDir()`); an explicit `--state-dir` is all three.
 *   4 warmFarm    `<runs>/proof-gt-rep12-latest.json`, else `<runs>/proof-gt-latest.json`
 *   5 alert       `status: ok | alert | unknown` + `breaches[]` (PERF_THRESHOLDS) over valid metrics only: an invariant break
 *                 (lib/perf-telemetry-layers.mts `mergeTrainViolations`) names its inputs, and each metric built on one of
 *                 them is listed in its layer's `invalid` with the reason, never a breach; other metrics still alert;
 *                 one breach per conflict hotspot (CONFLICT_HOTSPOT_THRESHOLD)
 *                 `cost`: worker self-check seconds, implement-worker CPU and pre-enqueue elapsed medians against the 7
 *                 days before the window (lib/cost-regression.mts). An alert names the landings that touched the
 *                 self-check, its selector, the dispatcher or the test runner since the last healthy window started, a
 *                 time carried over from the previous `--out-json` file. A median with too little data is `unknown`;
 *                 with no breach the digest is then `unknown`, not `ok`
 * Dispatch logs stay mtime-windowed: each is one run's log (dispatch-worker `resolveWorkerLogPath`), never a stream.
 * Writes `<runs>/perf-telemetry-latest.{md,json}` atomically (tmp + rename, mode 0600). Only counts, percentages and
 * metric names are emitted, plus the repo files and branches of `conflictHotspots`
 * and the commit subjects of cost suspects: no host paths, streams or log text. Exit: 0 written, 1 read/write failure, 2 usage.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import {
  HOTSPOT_DAYS,
  type ConflictHotspots,
  logConflicts,
  reduceConflictHotspots,
  renderConflictHotspots,
  renderHotspotBreach,
  ticketConflicts,
} from './lib/conflict-hotspots.mts'
import {
  BASELINE_DAYS,
  COST_METRIC_NAMES,
  type CostBreach,
  type CostMetric,
  type CostVerdict,
  compareCost,
  costBreach,
  type Landing,
  LANDINGS_LOG_ARGS,
  parseLandings,
  renderCostBreach,
  renderCostVerdict,
} from './lib/cost-regression.mts'
import {
  resolveKovoStateDir,
  resolveKovoStatePath,
  resolveMergeTrainQueueDir,
} from './lib/kovo-state-dir.mts'
import { dateMergeLogLines, mergeLogFileStartMs } from './lib/merge-log-clock.mts'
import { STANDING_LOG } from './lib/merge-train-critpath.mts'
import { readQueue } from './lib/merge-train-queue.mjs'
import {
  type Breach,
  evaluateBreaches,
  type Layer,
  MERGE_TRAIN_INPUTS,
  type MergeTrainHealth,
  measured,
  measuredSingle,
  mergeTrainViolations,
  type PerfMetrics,
  type PreEnqueueHealth,
  preEnqueueElapsedMs,
  type R305Health,
  reduceMergeTrain,
  reducePreEnqueue,
  reduceR305Logs,
  reduceWarmFarm,
  reduceWorkerLogs,
  type WarmFarmHealth,
  validMetric,
  type WorkerEfficiency,
  workerCostSamples,
} from './lib/perf-telemetry-layers.mts'
// run-fast-tests.mjs is untyped JS; import it through a typed dynamic import (no ambient .d.ts).
const { isTimeoutFlakeRow } = (await import('./run-fast-tests.mjs' as string)) as {
  isTimeoutFlakeRow(row: unknown): boolean
}

export const PERF_TELEMETRY_SCHEMA = 'kovo.perf-telemetry/v1' as const
const REPO_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))
const USAGE =
  'usage: node scripts/perf-telemetry-digest.mts [--window-hours <n>] [--state-dir <dir>] [--runs-dir <dir>]\n' +
  '         [--repo <dir>] [--out-md <path>] [--out-json <path>] [--json]\n'

export interface PerfTelemetryDigest {
  readonly schema: typeof PERF_TELEMETRY_SCHEMA
  readonly generatedAt: string
  readonly windowHours: number
  readonly status: 'ok' | 'alert' | 'unknown'
  readonly breaches: readonly Breach[]
  readonly cost: CostReport
  readonly layers: {
    readonly worker: Layer<WorkerEfficiency>
    readonly r305: Layer<R305Health>
    readonly preEnqueue: Layer<PreEnqueueHealth>
    readonly mergeTrain: Layer<MergeTrainHealth>
    readonly warmFarm: Layer<WarmFarmHealth>
  }
}

type CostReport = Readonly<
  Record<
    CostMetric,
    CostVerdict & {
      /** Window start of the last digest in which this metric was healthy (null: none on record). */
      readonly lastHealthySince: string | null
    }
  >
>

interface Sources {
  readonly stateDir: string
  /** Merge-train state dir: merge-logs. */
  readonly trainStateDir: string
  /** Merge-train queue dir: the landing bus and the flake ledger. */
  readonly queueDir: string
  readonly runsDir: string
  readonly repo: string
  readonly windowHours: number
  readonly nowMs: number
  /** The previous digest (parsed JSON), for its `cost.*.lastHealthySince`; null: none. */
  readonly previous: unknown
}

const unavailable = (reason: string) => ({ status: 'unavailable', reason }) as const

/** Name, text and mtime of `dir`'s regular files accepted by `keep`, modified since `sinceMs` (null: dir missing). */
function windowedFiles(
  dir: string,
  sinceMs: number,
  keep: (name: string) => boolean,
): { name: string; text: string; mtimeMs: number }[] | null {
  if (!existsSync(dir)) return null
  const out: { name: string; text: string; mtimeMs: number }[] = []
  for (const name of readdirSync(dir)) {
    if (!keep(name)) continue
    const st = statSync(join(dir, name), { throwIfNoEntry: false })
    if (st?.isFile() && st.mtimeMs >= sinceMs)
      out.push({ name, text: readFileSync(join(dir, name), 'utf8'), mtimeMs: st.mtimeMs })
  }
  return out
}

const windowedTexts = (dir: string, sinceMs: number, keep: (name: string) => boolean) =>
  windowedFiles(dir, sinceMs, keep)?.map(f => f.text) ?? null

/**
 * Merge-log lines dated inside the window by their producer clock, plus the lines of files modified in the window
 * whose time is unknown or only bounded by a clock inside the window (null: dir missing). A file last modified before
 * the window holds no in-window line, so it is never read.
 */
function windowedMergeLines(
  dir: string,
  sinceMs: number,
): { dated: string; unclocked: string } | null {
  const texts = windowedFiles(dir, sinceMs, n => !n.startsWith('r305-'))
  if (texts === null) return null
  const dated: string[] = []
  const unclocked: string[] = []
  for (const { name, text } of texts)
    for (const { line, time } of dateMergeLogLines(text, mergeLogFileStartMs(name))) {
      if (time.kind === 'at') {
        if (time.ms >= sinceMs) dated.push(line)
      } else if (time.kind === 'unknown' || time.ms >= sinceMs) unclocked.push(line)
      // else `before` the window: provably older than it, so dropped
    }
  return { dated: dated.join('\n'), unclocked: unclocked.join('\n') }
}

function readJsonl(path: string): Record<string, unknown>[] {
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
    .split('\n')
    .flatMap(line => {
      if (!line.trim()) return []
      try {
        const v: unknown = JSON.parse(line)
        return typeof v === 'object' && v !== null ? [v as Record<string, unknown>] : []
      } catch {
        return [] // a torn tail line of an append-only ledger is skipped, never fatal
      }
    })
}

const inWindow = (iso: unknown, sinceMs: number) =>
  typeof iso === 'string' && Number.isFinite(Date.parse(iso)) && Date.parse(iso) >= sinceMs

/** Windowed `main` commit subjects (`--first-parent` narrows to the landed chain); null: no `main` ref / not a repo. */
function mainCommitSubjects(repo: string, sinceMs: number, firstParent: boolean): string[] | null {
  try {
    const out = execFileSync(
      'git',
      [
        '-C',
        repo,
        'log',
        ...(firstParent ? ['--first-parent'] : []),
        `--since=@${Math.floor(sinceMs / 1000)}`,
        '--format=%s',
        'main',
      ],
      // No buffer ceiling: a long window's subjects (merged branch commits included) exceed the 1 MiB default.
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: Infinity },
    )
    return out.split('\n').filter(Boolean)
  } catch {
    return null // the regen share is reported as null (unmeasured) and the landings invariant is skipped
  }
}

/** Enqueue-to-land wait (ms) of each queue ticket landed (settle `updatedAt`) in the window; a ticket with no
 *  parseable `enqueuedAt` or landing before it is left out, never guessed. */
function landedQueueWaitsMs(queueFile: string, sinceMs: number, nowMs: number): number[] {
  return readQueue(queueFile).entries.flatMap(e => {
    if (e.state !== 'landed') return []
    const land = Date.parse(e.updatedAt ?? '')
    const enq = Date.parse(e.enqueuedAt ?? '')
    if (!(land >= sinceMs && land <= nowMs) || !(enq <= land)) return []
    return [land - enq]
  })
}

/** Every file of `main` (null: no `main` ref / not a repo). */
function mainTreeFiles(repo: string): ReadonlySet<string> | null {
  try {
    const args = ['-C', repo, 'ls-tree', '-r', '--name-only', '-z', '--full-tree', 'main']
    const out = execFileSync('git', args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: Infinity,
    })
    return new Set(out.split('\0').filter(Boolean))
  } catch {
    return null // reported as `onMain: null`; a hotspot then still alerts
  }
}

/** Conflict reports of the queue tickets and the standing consumer's log. */
function conflictHotspots(s: Sources, mergeDir: string, windowSinceMs: number): ConflictHotspots {
  const weekSinceMs = s.nowMs - HOTSPOT_DAYS * 24 * 3_600_000
  const path = join(mergeDir, STANDING_LOG)
  const text = existsSync(path) ? readFileSync(path, 'utf8') : ''
  const { sightings, undated } = logConflicts(
    dateMergeLogLines(text, mergeLogFileStartMs(STANDING_LOG)),
  )
  const tickets = readQueue(join(s.queueDir, 'merge-train-queue.json')).entries
  return reduceConflictHotspots({
    sightings: [...ticketConflicts(tickets), ...sightings],
    // A line only bounded by a clock older than both windows is provably outside them.
    undatedLines: undated.filter(
      l => l.time.kind === 'unknown' || l.time.ms >= Math.min(weekSinceMs, windowSinceMs),
    ).length,
    windowSinceMs,
    weekSinceMs,
    mainFiles: mainTreeFiles(s.repo),
  })
}

/** Commits that reached `main` in `sinceMs..untilMs`, by the landed chain's dates (null: no `main` / not a repo). */
function mainLandings(repo: string, sinceMs: number, untilMs: number): Landing[] | null {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: Infinity,
    })
  const tipAt = (ms: number) =>
    git('rev-list', '-1', '--first-parent', `--before=@${Math.floor(ms / 1000)}`, 'main').trim()
  try {
    const tip = tipAt(untilMs)
    const before = tipAt(sinceMs)
    if (!tip) return []
    return parseLandings(git('log', ...LANDINGS_LOG_ARGS, before ? `${before}..${tip}` : tip, '--'))
  } catch {
    return null // the alert stands and says its suspects are unknown
  }
}

/** Each cost median against its own last 7 days, and one breach per regression. */
function costReport(
  s: Sources,
  windowSinceMs: number,
  windowTexts: readonly string[],
  baselineTexts: readonly string[],
): { cost: CostReport; breaches: CostBreach[] } {
  const samples = (texts: readonly string[]): Record<CostMetric, readonly number[]> => {
    const worker = workerCostSamples(texts)
    return {
      selfCheckP50Sec: worker.selfCheckSec,
      implementCpuP50Sec: worker.implementCpuSec,
      p50ElapsedMs: preEnqueueElapsedMs(texts),
    }
  }
  const window = samples(windowTexts)
  const baseline = samples(baselineTexts)
  const breaches: CostBreach[] = []
  const report = (metric: CostMetric): CostReport[CostMetric] => {
    const verdict = compareCost(metric, window[metric], baseline[metric])
    const carried = rec(rec(rec(s.previous).cost)[metric]).lastHealthySince
    const carriedMs = typeof carried === 'string' ? Date.parse(carried) : NaN
    const sinceMs = Number.isFinite(carriedMs) ? Math.min(carriedMs, windowSinceMs) : null
    breaches.push(
      ...costBreach(metric, verdict, sinceMs ?? windowSinceMs, ms =>
        mainLandings(s.repo, ms, s.nowMs),
      ),
    )
    const healthyMs = verdict.status === 'healthy' ? windowSinceMs : sinceMs
    return {
      ...verdict,
      lastHealthySince: healthyMs === null ? null : new Date(healthyMs).toISOString(),
    }
  }
  const cost = Object.fromEntries(COST_METRIC_NAMES.map(m => [m, report(m)])) as CostReport
  return { cost, breaches }
}

function readJsonFile(path: string): unknown {
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null
}

export function computePerfTelemetry(s: Sources): PerfTelemetryDigest {
  const sinceMs = s.nowMs - s.windowHours * 3_600_000
  const dispatchLogs = windowedFiles(
    join(s.stateDir, 'worker-logs'),
    sinceMs - BASELINE_DAYS * 24 * 3_600_000,
    n => /^(kovo-dispatch|batch)-.*\.log$/.test(n),
  )
  const textsOf = (inWindow: boolean) =>
    (dispatchLogs ?? []).filter(f => f.mtimeMs >= sinceMs === inWindow).map(f => f.text)
  const dispatch = textsOf(true)
  const mergeDir = join(s.trainStateDir, 'merge-logs')
  const r305Texts = windowedTexts(mergeDir, sinceMs, n => n.startsWith('r305-'))
  const mergeLines = windowedMergeLines(mergeDir, sinceMs)
  const timingsPath = join(s.repo, 'scripts', 'fast-test-timings.json')
  const timings = rec(readJsonFile(timingsPath)).files
  const testsDir = join(s.repo, 'tests')
  const testFiles = existsSync(testsDir)
    ? readdirSync(testsDir)
        .filter(n => n.endsWith('.test.ts'))
        .map(n => `tests/${n}`)
    : []

  const landingsPath = join(s.queueDir, 'main-landings.jsonl')
  const landings = readJsonl(landingsPath).filter(e => inWindow(e.mergedAt, sinceMs))
  const flakeShas = new Set(
    readJsonl(join(s.queueDir, 'flake-ledger.jsonl'))
      .filter(isTimeoutFlakeRow)
      .map(r => String(r.sha)),
  )
  const worker: Layer<WorkerEfficiency> = dispatch.length
    ? measuredSingle(reduceWorkerLogs(dispatch))
    : unavailable('no dispatch logs in window')
  const r305: Layer<R305Health> = r305Texts?.length
    ? measuredSingle(reduceR305Logs(r305Texts))
    : unavailable('no r305 merge logs in window')
  const preEnqueue: Layer<PreEnqueueHealth> =
    dispatch.length || isRecord(timings)
      ? measuredSingle(
          reducePreEnqueue(
            dispatch,
            isRecord(timings) ? numRecord(timings) : null,
            testFiles,
          ),
        )
      : unavailable('no dispatch logs or fast-test timings')
  const firstParent = mainCommitSubjects(s.repo, sinceMs, true)
  const mergeTrain: Layer<MergeTrainHealth> =
    mergeLines === null && !existsSync(landingsPath)
      ? unavailable('no merge logs or main-landings ledger')
      : measuredMergeTrain(
          reduceMergeTrain({
            mergeLogTexts: mergeLines ? [mergeLines.dated] : [],
            unclockedLogTexts: mergeLines ? [mergeLines.unclocked] : [],
            landings: landings.map(e => ({
              sha: String(e.sha),
              batchId: String(e.batchId ?? e.sha),
            })),
            timeoutFlakeShas: flakeShas,
            queueWaitMs: landedQueueWaitsMs(
              join(s.queueDir, 'merge-train-queue.json'),
              sinceMs,
              s.nowMs,
            ),
            commitSubjects: mainCommitSubjects(s.repo, sinceMs, false),
            conflictHotspots: conflictHotspots(s, mergeDir, sinceMs),
          }),
          firstParent?.length ?? null,
        )
  const farmSnap =
    readJsonFile(join(s.runsDir, 'proof-gt-rep12-latest.json')) ??
    readJsonFile(join(s.runsDir, 'proof-gt-latest.json'))
  const farm = reduceWarmFarm(farmSnap)
  const warmFarm: Layer<WarmFarmHealth> = farm
    ? measuredSingle(farm)
    : unavailable('no warm-farm phase telemetry in proof-gt snapshots')
  const cost = costReport(s, sinceMs, dispatch, textsOf(false))
  return assembleDigest(s, { worker, r305, preEnqueue, mergeTrain, warmFarm }, cost)
}

const measuredMergeTrain = (h: MergeTrainHealth, firstParentCommits: number | null) =>
  measured(h, MERGE_TRAIN_INPUTS, mergeTrainViolations(h, firstParentCommits))

/** Thresholds run over valid metrics only: an invalid metric or an `unavailable` layer contributes `null`. */
function assembleDigest(
  s: Sources,
  layers: PerfTelemetryDigest['layers'],
  { cost, breaches: costBreaches }: ReturnType<typeof costReport>,
): PerfTelemetryDigest {
  const { worker, r305, preEnqueue, mergeTrain, warmFarm } = layers
  const metrics: PerfMetrics = {
    implementRun1PassPct: validMetric(worker, 'implementRun1PassPct'),
    r305TtlExpiryPct: validMetric(r305, 'r305TtlExpiryPct'),
    preEnqueueSingleNodeFallbackPct: validMetric(preEnqueue, 'preEnqueueSingleNodeFallbackPct'),
    trainTimeoutFlakePct: validMetric(mergeTrain, 'trainTimeoutFlakePct'),
    regenCommitSharePct: validMetric(mergeTrain, 'regenCommitSharePct'),
    warmFarmReseedSharePct: validMetric(warmFarm, 'warmFarmReseedSharePct'),
  }
  const breaches: Breach[] = [
    ...evaluateBreaches(metrics, validMetric(mergeTrain, 'conflictHotspots')),
    ...costBreaches,
  ]
  const unknown = COST_METRIC_NAMES.some(m => cost[m].status === 'unknown')
  return {
    schema: PERF_TELEMETRY_SCHEMA,
    generatedAt: new Date(s.nowMs).toISOString(),
    windowHours: s.windowHours,
    status: breaches.length ? 'alert' : unknown ? 'unknown' : 'ok',
    breaches,
    cost,
    layers,
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const rec = (v: unknown): Record<string, unknown> => (isRecord(v) ? v : {})
const numRecord = (v: Record<string, unknown>): Record<string, number> =>
  Object.fromEntries(
    Object.entries(v).filter((e): e is [string, number] => typeof e[1] === 'number'),
  )

const LAYER_TITLES = {
  worker: '1. Coding worker efficiency',
  r305: '1b. R3-05 review TTL',
  preEnqueue: '2. Pre-enqueue check health',
  mergeTrain: '3. Merge-train health',
  warmFarm: '4. Proof-GT warm-farm health',
} as const

/** The detail of a breach line beyond its threshold (none for a plain threshold breach). */
function breachDetail(b: Breach): string {
  if (b.metric === 'conflictHotspots') return ` ${renderHotspotBreach(b)}`
  return 'suspects' in b ? ` ${renderCostBreach(b)}` : ''
}

const cell = (v: unknown) => (v === null ? 'n/a' : isRecord(v) ? JSON.stringify(v) : String(v))

export function renderPerfTelemetryMarkdown(d: PerfTelemetryDigest): string {
  const out = [
    `# Perf telemetry digest (${d.generatedAt}, last ${d.windowHours}h)`,
    '',
    `**Status: ${d.status}** (${d.breaches.length} breach${d.breaches.length === 1 ? '' : 'es'})`,
    '',
  ]
  for (const b of d.breaches)
    out.push(
      `- BREACH \`${b.metric}\` = ${b.value} (threshold ${b.op} ${b.threshold})` +
        breachDetail(b),
    )
  if (d.breaches.length) out.push('')
  for (const key of Object.keys(LAYER_TITLES) as (keyof typeof LAYER_TITLES)[]) {
    const layer = d.layers[key]
    out.push(`## ${LAYER_TITLES[key]}`, '')
    if (layer.status === 'unavailable') {
      out.push(`_unavailable: ${layer.reason}_`, '')
      continue
    }
    const invalid: Readonly<Record<string, string | undefined>> = layer.invalid
    out.push('| metric | value |', '| --- | --- |')
    const cells: Record<string, unknown> = { ...layer.value }
    if ('conflictHotspots' in layer.value)
      cells.conflictHotspots = renderConflictHotspots(layer.value.conflictHotspots)
    for (const [k, v] of Object.entries(cells)) {
      const why = invalid[k]
      out.push(
        `| ${k} | ${cell(v)}${why === undefined ? '' : ` _(invalid, not thresholded: ${why})_`} |`,
      )
    }
    out.push('')
  }
  out.push('## 5. Alert evaluator', '', `status: ${d.status}`, '')
  for (const m of COST_METRIC_NAMES) out.push(`- ${m}: ${renderCostVerdict(d.cost[m])}`)
  out.push('')
  return out.join('\n')
}

/** The digest this run replaces (null: none, or unreadable: suspects are then listed from the window start). */
function previousDigest(path: string): unknown {
  try {
    return readJsonFile(path)
  } catch (err) {
    process.stderr.write(`perf-telemetry-digest: previous digest ignored: ${(err as Error).message}\n`)
    return null
  }
}

function main(argv: readonly string[]): number {
  let a
  try {
    a = parseArgs({
      args: [...argv],
      options: {
        'window-hours': { type: 'string', default: '4' },
        'state-dir': { type: 'string' },
        'runs-dir': { type: 'string' },
        repo: { type: 'string' },
        'out-md': { type: 'string' },
        'out-json': { type: 'string' },
        json: { type: 'boolean', default: false },
      },
      strict: true,
    }).values
  } catch (err) {
    process.stderr.write(`perf-telemetry-digest: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  const windowHours = Number(a['window-hours'])
  if (!Number.isFinite(windowHours) || windowHours <= 0) {
    process.stderr.write(
      `perf-telemetry-digest: --window-hours must be a positive number\n${USAGE}`,
    )
    return 2
  }
  const runsDir = resolve(a['runs-dir'] ?? join(homedir(), 'runs'))
  const explicitState = a['state-dir'] === undefined ? null : resolve(a['state-dir'])
  const outJson = resolve(a['out-json'] ?? join(runsDir, 'perf-telemetry-latest.json'))
  try {
    const digest = computePerfTelemetry({
      stateDir: explicitState ?? resolveKovoStateDir(),
      trainStateDir: explicitState ?? resolveKovoStatePath('gate'),
      queueDir: explicitState ?? resolveMergeTrainQueueDir(),
      runsDir,
      repo: resolve(a.repo ?? REPO_DIR),
      windowHours,
      nowMs: Date.now(),
      previous: previousDigest(outJson),
    })
    const json = `${JSON.stringify(digest, null, 2)}\n`
    for (const [path, body] of [
      [
        resolve(a['out-md'] ?? join(runsDir, 'perf-telemetry-latest.md')),
        renderPerfTelemetryMarkdown(digest),
      ],
      [outJson, json],
    ] as const) {
      mkdirSync(dirname(path), { recursive: true })
      writeFileAtomic(path, body, 0o600)
    }
    process.stdout.write(
      a.json
        ? json
        : `perf-telemetry-digest: status=${digest.status} breaches=${digest.breaches.length}\n`,
    )
    return 0
  } catch (err) {
    process.stderr.write(`perf-telemetry-digest: ${(err as Error).message}\n`)
    return 1
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2))
}
