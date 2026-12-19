/**
 * Agent friction census (FRICTION-AUDIT-FACTORY a + d, `$0`, deterministic): folds recent
 * `scripts/bench-trajectory-digest.mts` `overview.json` digests under a runs dir into one friction table.
 *
 *   - prove volume: `proveCalls`, `distinctOutcomeClasses` (a run's distinct prove outcome classes:
 *     `sdkFriction.proveResult` reasons plus `topRejectReasons` codes), repeat-loop ratio
 *     (`proveCalls / max(1, distinctOutcomeClasses)`: re-proving into the same outcome is the loop), median proves/app.
 *   - prove transitions: every run's `proveTransitions` (consecutive same-`(oracle, mode, opKey)` proves from the staged
 *     `exchanges/p<N>.json` records) grouped by the first step's `witnessKind` (`none` = no witness): per class the
 *     `fixRate` (the next prove left the outcome class) and `confirmRate` (the next prove confirmed).
 *   - clusters: every `proveResult:<reason>` and `reject:<reasonCode>` with total hits, distinct apps and the largest
 *     single-app tally and a `category` (`informational` | `kernel_refutation` | `non_kernel_friction`): reject codes
 *     are classified by the authoritative reject lattice (`isKernelRefutation`), prove states by the producer's closed
 *     state table. Only `non_kernel_friction` can breach: volume + per-prove rate (`hits >= 10 && apps >= 2 &&
 *     rate >= 1%`, or `maxSingleAppHits >= 15`) AND a rising trend vs the previous snapshot (`deltaHits > 0`, rate up
 *     > 0.2pp, or net-new at rate >= 2%); with no snapshot (baseline) only rate >= 2% or >= 25 single-app repeats.
 *   - trend: `deltaHits` / `direction` / `rateDelta` against the previous `--out-json` snapshot when one is readable.
 *   - coaching prose (META-AND-BL-COACHING d): the repo's current coaching-prose bytes vs the committed
 *     `scripts/check-coaching-prose-ratchet.mts` baseline, printed beside median proves/app and the top friction rate so
 *     c85 structural replacements track prose deletion and friction delta together (`unavailable` + reason, fail-open).
 *
 * Runs are deduped by `runDir` (the newest digest wins), so overlapping digest re-runs never double count. Missing,
 * corrupt, foreign-schema or oversized digests are skipped and counted (fail-open); directory walks are bounded and
 * report truncation in the output. Both outputs are written owner-only (tmp + chmod 0600 + rename).
 *
 *   node scripts/agent-friction-census.mts [--runs-dir <dir>] [--window-hours <n>] [--out-md <path>]
 *     [--out-json <path>] [--json] [--quiet] [--fail-on-breach]
 * Exit: 0 ok, 2 usage, 10 `--fail-on-breach` with at least one breached cluster.
 */
import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  opendirSync,
  readSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from '../src/server/core/scratch/shared-plane-files.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import {
  COACHING_PROSE_BASELINE_REL,
  measureCoachingProse,
  parseCoachingProseBaseline,
} from './check-coaching-prose-ratchet.mts'
import type { SCHEMA as DIGEST_SCHEMA_TYPE } from './lib/bench-trajectory-render.mts'

const CENSUS_SCHEMA = 'kovo.agent-friction-census/v1'
const CENSUS_JSON = 'agent-friction-census.json'
const DIGEST_SCHEMA: typeof DIGEST_SCHEMA_TYPE = 'kovo.bench-trajectory-digest/v1'
const OVERVIEW = 'overview.json'
// Physical read ceilings: a digest or snapshot above these bytes is skipped (counted), never partially parsed.
const OVERVIEW_BYTES = 32 * 1024 * 1024
const SNAPSHOT_BYTES = 8 * 1024 * 1024
const SCAN_DEPTH = 4
const DIR_ENTRIES = 4096 // kovo-cap: physical:friction-census-dir-entries
const SCAN_DIRS = 20_000 // kovo-cap: physical:friction-census-walk-dirs
// Breach thresholds (FRICTION-AUDIT-FACTORY brief): cross-app recurrence, or one app stuck in a loop.
const BREACH_HITS_ACROSS_APPS = 10
const BREACH_APPS = 2
const BREACH_SINGLE_APP_HITS = 15
const BREACH_MIN_RATE = 0.01
const BREACH_RISING_RATE_DELTA = 0.002
const BREACH_NEW_RATE = 0.02
const BASELINE_SINGLE_APP_HITS = 25
const HOUR_MS = 3_600_000
const EXIT_USAGE = 2
const EXIT_BREACH = 10
const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))

type ClusterSource = 'proveResult' | 'reject'
type Direction = 'up' | 'down' | 'flat' | 'new'
type ClusterCategory = 'non_kernel_friction' | 'kernel_refutation' | 'informational'
type ProveState = 'informational' | 'friction'

/** Closed table of the prove states the digest producer (`UNREAD_PROVE_CODES`) emits; success / filtered-success states
 * are informational. Any other proveResult reason (target-mismatch, grant-source, guard-anchor sub-reasons) is friction. */
const PROVE_STATE: Readonly<Record<string, ProveState>> = {
  dry_run_ready: 'informational',
  prove_result_filtered: 'informational',
  confirmed: 'informational',
}

function categoryOf(source: ClusterSource, reason: string): ClusterCategory {
  switch (source) {
    case 'proveResult':
      return Object.hasOwn(PROVE_STATE, reason) && PROVE_STATE[reason] === 'informational'
        ? 'informational'
        : 'non_kernel_friction'
    case 'reject':
      return isKernelRefutation(reason) ? 'kernel_refutation' : 'non_kernel_friction'
    default:
      return assertNever(source)
  }
}

function assertNever(v: never): never {
  throw new Error(`unhandled variant: ${JSON.stringify(v)}`)
}

interface PreviousSnapshot {
  readonly proveCalls: number
  readonly hits: ReadonlyMap<string, number>
}

interface FrictionCluster {
  readonly key: string
  readonly source: ClusterSource
  readonly reason: string
  readonly category: ClusterCategory
  readonly totalHits: number
  /** `totalHits / max(1, proveCalls)`. */
  readonly rate: number
  readonly rateDelta: number
  readonly distinctApps: number
  readonly maxSingleAppHits: number
  readonly breached: boolean
  readonly deltaHits: number
  readonly direction: Direction
}

interface AppProves {
  readonly app: string
  readonly runs: number
  readonly proveCalls: number
  readonly distinctOutcomeClasses: number
}

/** Consecutive-prove outcomes from one witness class (`proveTransitions[].from.witnessKind`). */
interface WitnessTransitions {
  readonly witnessKind: string
  readonly transitions: number
  readonly fixed: number
  readonly confirmed: number
  /** `fixed / transitions`. */
  readonly fixRate: number
  /** `confirmed / transitions`. */
  readonly confirmRate: number
}

/** The `p<N>.json` witness of a step without one (an errored / refused / witness-less rejection, or a confirmation). */
const NO_WITNESS = 'none'

type CoachingProseSummary =
  | {
      readonly kind: 'measured'
      readonly bytes: number
      readonly lines: number
      readonly baselineBytes: number
      readonly delta: number
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

interface FrictionCensus {
  readonly schema: typeof CENSUS_SCHEMA
  readonly generatedAt: string
  readonly windowHours: number
  readonly scan: {
    readonly digests: number
    readonly runs: number
    readonly skipped: {
      readonly stale: number
      readonly corrupt: number
      readonly oversized: number
    }
    readonly truncatedDirs: number
  }
  readonly proveCalls: number
  readonly distinctOutcomeClasses: number
  readonly repeatLoopRatio: number
  readonly medianProvesPerApp: number
  readonly proveTransitions: {
    readonly transitions: number
    readonly byWitnessKind: readonly WitnessTransitions[]
  }
  readonly apps: readonly AppProves[]
  readonly clusters: readonly FrictionCluster[]
  readonly breachedClusters: readonly string[]
  readonly coachingProse: CoachingProseSummary
}

interface RunDigest {
  readonly app: string
  readonly runDir: string
  readonly proveCalls: number | null
  readonly hits: ReadonlyMap<string, { source: ClusterSource; reason: string; count: number }>
  readonly transitions: readonly TransitionCell[]
}

interface TransitionCell {
  readonly witnessKind: string
  readonly fixed: boolean
  readonly confirmed: boolean
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const count = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 0)

type ReadResult = { kind: 'ok'; text: string; mtimeMs: number } | { kind: 'missing' | 'oversized' }

function readBounded(path: string, maxBytes: number): ReadResult {
  let fd
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (err) {
    if (isObject(err) && (err.code === 'ENOENT' || err.code === 'ENOTDIR'))
      return { kind: 'missing' }
    throw err
  }
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile()) return { kind: 'missing' }
    if (stat.size > maxBytes) return { kind: 'oversized' }
    const buffer = Buffer.allocUnsafe(stat.size)
    let offset = 0
    while (offset < buffer.length) {
      const bytes = readSync(fd, buffer, offset, buffer.length - offset, null)
      if (bytes === 0) break
      offset += bytes
    }
    return { kind: 'ok', text: buffer.toString('utf8', 0, offset), mtimeMs: stat.mtimeMs }
  } finally {
    closeSync(fd)
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined // corrupt digests fail open: the caller counts them as `corrupt`
  }
}

/** Bounded breadth-first walk for `overview.json` paths (no symlink follow, dot dirs skipped). */
function findOverviews(root: string): { paths: string[]; truncatedDirs: number } {
  const paths: string[] = []
  let truncatedDirs = 0
  let visited = 0
  const queue: { dir: string; depth: number }[] = [{ dir: root, depth: 0 }]
  while (queue.length > 0) {
    const { dir: path, depth } = queue.shift()!
    if (++visited > SCAN_DIRS) {
      truncatedDirs += queue.length + 1
      break
    }
    let dir
    try {
      dir = opendirSync(path)
    } catch (err) {
      if (
        isObject(err) &&
        (err.code === 'ENOENT' || err.code === 'EACCES' || err.code === 'ENOTDIR')
      )
        continue
      throw err
    }
    try {
      let entries = 0
      for (let entry; (entry = dir.readSync());) {
        if (++entries > DIR_ENTRIES) {
          truncatedDirs += 1
          break
        }
        if (entry.name.startsWith('.')) continue
        const child = join(path, entry.name)
        if (entry.isFile() && entry.name === OVERVIEW) paths.push(child)
        else if (entry.isDirectory() && depth < SCAN_DEPTH)
          queue.push({ dir: child, depth: depth + 1 })
      }
    } finally {
      dir.closeSync()
    }
  }
  return { paths: paths.sort(), truncatedDirs }
}

function runDigest(run: Record<string, unknown>): RunDigest | null {
  if (typeof run.app !== 'string' || typeof run.runDir !== 'string') return null
  const hits = new Map<string, { source: ClusterSource; reason: string; count: number }>()
  const add = (source: ClusterSource, reason: unknown, n: unknown) => {
    if (typeof reason !== 'string' || count(n) === 0) return
    const key = `${source}:${reason}`
    const cell = hits.get(key) ?? { source, reason, count: 0 }
    cell.count += count(n)
    hits.set(key, cell)
  }
  const prove =
    isObject(run.sdkFriction) && isObject(run.sdkFriction.proveResult)
      ? run.sdkFriction.proveResult
      : null
  if (prove && Array.isArray(prove.byReason))
    for (const c of prove.byReason) if (isObject(c)) add('proveResult', c.reason, c.count)
  if (Array.isArray(run.topRejectReasons))
    for (const r of run.topRejectReasons) if (isObject(r)) add('reject', r.reasonCode, r.count)
  const proveCalls = isObject(run.trajectory) ? count(run.trajectory.proveCalls) : null
  return { app: run.app, runDir: run.runDir, proveCalls, hits, transitions: transitionCells(run) }
}

/** A run's `proveTransitions` (`status: 'ok'`) as witness cells; a malformed transition is skipped (fail-open). */
function transitionCells(run: Record<string, unknown>): TransitionCell[] {
  const d = run.proveTransitions
  if (!isObject(d) || d.status !== 'ok' || !Array.isArray(d.transitions)) return []
  const cells: TransitionCell[] = []
  for (const t of d.transitions) {
    if (!isObject(t) || !isObject(t.from) || !isObject(t.to) || typeof t.fixed !== 'boolean')
      continue
    const w = t.from.witnessKind
    cells.push({
      witnessKind: typeof w === 'string' ? w : NO_WITNESS,
      fixed: t.fixed,
      confirmed: t.to.confirmed === true,
    })
  }
  return cells
}

/** Per-witness-class `fixRate` / `confirmRate`, busiest class first. */
function witnessTransitions(cells: readonly TransitionCell[]): WitnessTransitions[] {
  const by = new Map<string, { transitions: number; fixed: number; confirmed: number }>()
  for (const c of cells) {
    const row = by.get(c.witnessKind) ?? { transitions: 0, fixed: 0, confirmed: 0 }
    row.transitions += 1
    if (c.fixed) row.fixed += 1
    if (c.confirmed) row.confirmed += 1
    by.set(c.witnessKind, row)
  }
  return [...by.entries()]
    .map(([witnessKind, r]) => ({
      witnessKind,
      ...r,
      fixRate: round4(r.fixed / r.transitions),
      confirmRate: round4(r.confirmed / r.transitions),
    }))
    .sort((a, b) => b.transitions - a.transitions || (a.witnessKind < b.witnessKind ? -1 : 1))
}

function median(values: readonly number[]): number {
  if (values.length === 0) return 0
  const s = [...values].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return s.length % 2 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2
}

function previousSnapshot(path: string): PreviousSnapshot | null {
  const read = readBounded(path, SNAPSHOT_BYTES)
  if (read.kind !== 'ok') return null
  const prev = parseJson(read.text)
  if (!isObject(prev) || prev.schema !== CENSUS_SCHEMA || !Array.isArray(prev.clusters)) return null
  const out = new Map<string, number>()
  for (const c of prev.clusters)
    if (isObject(c) && typeof c.key === 'string') out.set(c.key, count(c.totalHits))
  return { proveCalls: count(prev.proveCalls), hits: out }
}

const round4 = (n: number) => Number(n.toFixed(4))

function isBreached(c: Omit<FrictionCluster, 'breached'>, baseline: boolean): boolean {
  if (c.category !== 'non_kernel_friction') return false
  const volume =
    (c.totalHits >= BREACH_HITS_ACROSS_APPS &&
      c.distinctApps >= BREACH_APPS &&
      c.rate >= BREACH_MIN_RATE) ||
    c.maxSingleAppHits >= BREACH_SINGLE_APP_HITS
  if (!volume) return false
  if (baseline) return c.rate >= BREACH_NEW_RATE || c.maxSingleAppHits >= BASELINE_SINGLE_APP_HITS
  if (c.direction === 'new') return c.rate >= BREACH_NEW_RATE
  return c.deltaHits > 0 || c.rateDelta > BREACH_RISING_RATE_DELTA
}

function buildCensus(opts: {
  runsDir: string
  windowHours: number
  now: number
  previous: PreviousSnapshot | null
  coachingProse: CoachingProseSummary
}): FrictionCensus {
  const { paths, truncatedDirs } = findOverviews(opts.runsDir)
  const skipped = { stale: 0, corrupt: 0, oversized: 0 }
  const since = opts.now - opts.windowHours * HOUR_MS
  const byRun = new Map<string, { mtimeMs: number; run: RunDigest }>()
  let digests = 0
  for (const path of paths) {
    const read = readBounded(path, OVERVIEW_BYTES)
    if (read.kind !== 'ok') {
      if (read.kind === 'oversized') skipped.oversized += 1
      continue
    }
    if (read.mtimeMs < since) {
      skipped.stale += 1
      continue
    }
    const overview = parseJson(read.text)
    if (!isObject(overview) || overview.schema !== DIGEST_SCHEMA || !Array.isArray(overview.runs)) {
      skipped.corrupt += 1
      continue
    }
    digests += 1
    for (const raw of overview.runs) {
      const run = isObject(raw) ? runDigest(raw) : null
      if (!run) continue
      const seen = byRun.get(run.runDir)
      if (!seen || seen.mtimeMs <= read.mtimeMs)
        byRun.set(run.runDir, { mtimeMs: read.mtimeMs, run })
    }
  }
  const apps = new Map<
    string,
    { runs: number; proveCalls: number; distinctOutcomeClasses: number; withProves: boolean }
  >()
  const clusters = new Map<
    string,
    { source: ClusterSource; reason: string; byApp: Map<string, number> }
  >()
  for (const { run } of [...byRun.values()].sort((a, b) =>
    a.run.runDir < b.run.runDir ? -1 : 1,
  )) {
    const app = apps.get(run.app) ?? {
      runs: 0,
      proveCalls: 0,
      distinctOutcomeClasses: 0,
      withProves: false,
    }
    app.runs += 1
    app.distinctOutcomeClasses += run.hits.size
    if (run.proveCalls !== null) {
      app.proveCalls += run.proveCalls
      app.withProves = true
    }
    apps.set(run.app, app)
    for (const [key, hit] of run.hits) {
      const cluster = clusters.get(key) ?? {
        source: hit.source,
        reason: hit.reason,
        byApp: new Map(),
      }
      cluster.byApp.set(run.app, (cluster.byApp.get(run.app) ?? 0) + hit.count)
      clusters.set(key, cluster)
    }
  }
  const appRows = [...apps.entries()]
    .map(([app, a]) => ({
      app,
      runs: a.runs,
      proveCalls: a.proveCalls,
      distinctOutcomeClasses: a.distinctOutcomeClasses,
    }))
    .sort((a, b) => (a.app < b.app ? -1 : 1))
  const proveCalls = appRows.reduce((n, a) => n + a.proveCalls, 0)
  const prevProveCalls = Math.max(1, opts.previous?.proveCalls ?? 0)
  const clusterRows = [...clusters.entries()]
    .map(([key, c]): FrictionCluster => {
      const tallies = [...c.byApp.values()]
      const totalHits = tallies.reduce((n, v) => n + v, 0)
      const distinctApps = tallies.length
      const maxSingleAppHits = Math.max(...tallies)
      const prev = opts.previous?.hits.get(key)
      const deltaHits = prev === undefined ? totalHits : totalHits - prev
      const rate = totalHits / Math.max(1, proveCalls)
      const direction: Direction =
        prev === undefined ? 'new' : deltaHits > 0 ? 'up' : deltaHits < 0 ? 'down' : 'flat'
      const row = {
        key,
        source: c.source,
        reason: c.reason,
        category: categoryOf(c.source, c.reason),
        totalHits,
        rate: round4(rate),
        rateDelta: round4(prev === undefined ? rate : rate - prev / prevProveCalls),
        distinctApps,
        maxSingleAppHits,
        deltaHits,
        direction,
      }
      return { ...row, breached: isBreached(row, opts.previous === null) }
    })
    .sort((a, b) => b.totalHits - a.totalHits || (a.key < b.key ? -1 : 1))
  const distinctOutcomeClasses = appRows.reduce((n, a) => n + a.distinctOutcomeClasses, 0)
  const cells = [...byRun.values()].flatMap(r => r.run.transitions)
  return {
    schema: CENSUS_SCHEMA,
    generatedAt: new Date(opts.now).toISOString(),
    windowHours: opts.windowHours,
    scan: { digests, runs: byRun.size, skipped, truncatedDirs },
    proveCalls,
    distinctOutcomeClasses,
    repeatLoopRatio: Number((proveCalls / Math.max(1, distinctOutcomeClasses)).toFixed(2)),
    medianProvesPerApp: median([...apps.values()].filter(a => a.withProves).map(a => a.proveCalls)),
    proveTransitions: { transitions: cells.length, byWitnessKind: witnessTransitions(cells) },
    apps: appRows,
    clusters: clusterRows,
    breachedClusters: clusterRows.filter(c => c.breached).map(c => c.key),
    coachingProse: opts.coachingProse,
  }
}

/** Current coaching-prose bytes vs the committed ratchet baseline; a missing / corrupt input is reported, not thrown. */
function coachingProseSummary(repoRoot: string): CoachingProseSummary {
  try {
    const current = measureCoachingProse(repoRoot)
    const path = join(repoRoot, COACHING_PROSE_BASELINE_REL)
    const read = readBounded(path, SNAPSHOT_BYTES)
    if (read.kind !== 'ok')
      return { kind: 'unavailable', reason: `${COACHING_PROSE_BASELINE_REL} ${read.kind}` }
    const baseline = parseCoachingProseBaseline(read.text, COACHING_PROSE_BASELINE_REL)
    return {
      kind: 'measured',
      bytes: current.totalProseBytes,
      lines: current.totalProseLines,
      baselineBytes: baseline.totalProseBytes,
      delta: current.totalProseBytes - baseline.totalProseBytes,
    }
  } catch (err) {
    return { kind: 'unavailable', reason: err instanceof Error ? err.message : String(err) }
  }
}

const cell = (text: string) => text.replaceAll('|', '\\|').replaceAll('\n', ' ')
const signed = (n: number) => (n > 0 ? `+${n}` : String(n))

/** One `$0` line: coaching prose vs baseline beside median proves/app and the top non-kernel friction rate. */
function renderCoachingProseLine(c: FrictionCensus): string {
  const p = c.coachingProse
  let prose: string
  switch (p.kind) {
    case 'measured':
      prose = `${p.bytes} B vs baseline ${p.baselineBytes} B (${signed(p.delta)})`
      break
    case 'unavailable':
      prose = `unavailable (${cell(p.reason)})`
      break
    default:
      return assertNever(p)
  }
  const top = c.clusters.find(r => r.category === 'non_kernel_friction')
  const topText = top ? `\`${cell(top.key)}\` ${(top.rate * 100).toFixed(2)}%` : 'none'
  return `- Coaching prose ${prose} · median ${c.medianProvesPerApp} proves/app · top friction rate ${topText}`
}

/** One line: consecutive-prove fix / confirm rates per witness class. */
function renderTransitionsLine(c: FrictionCensus): string {
  const t = c.proveTransitions
  const pct = (n: number) => `${(n * 100).toFixed(1)}%`
  const rows = t.byWitnessKind.map(
    w =>
      `\`${cell(w.witnessKind)}\` ${w.transitions} (fix ${pct(w.fixRate)}, confirm ${pct(w.confirmRate)})`,
  )
  return `- Prove transitions ${t.transitions}${rows.length ? `: ${rows.join(' · ')}` : ''}`
}

function renderCensusMarkdown(c: FrictionCensus): string {
  const { scan } = c
  const friction = c.clusters.filter(r => r.category === 'non_kernel_friction')
  return [
    `## Agent friction census (${c.windowHours}h window, $0)`,
    '',
    `- Generated ${c.generatedAt} · ${scan.digests} digest(s) · ${scan.runs} run(s) · ${c.apps.length} app(s)`,
    `- Skipped: ${scan.skipped.stale} stale · ${scan.skipped.corrupt} corrupt · ${scan.skipped.oversized} oversized` +
      ` · ${scan.truncatedDirs} truncated dir(s)`,
    `- proveCalls ${c.proveCalls} · distinct outcome classes ${c.distinctOutcomeClasses}` +
      ` · repeat-loop ratio ${c.repeatLoopRatio} · median ${c.medianProvesPerApp} proves/app`,
    renderTransitionsLine(c),
    renderCoachingProseLine(c),
    `- Actionable friction breached: ${c.breachedClusters.length}` +
      ` · ${c.clusters.length - friction.length} informational/kernel-refutation cluster(s) in JSON only`,
    '',
    ...(friction.length
      ? [
          '| Cluster | Category | Hits | Rate | Apps | Max/app | Δ | Trend | Breached |',
          '| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |',
          ...friction.map(
            r =>
              `| \`${cell(r.key)}\` | ${r.category} | ${r.totalHits} | ${(r.rate * 100).toFixed(2)}% | ` +
              `${r.distinctApps} | ${r.maxSingleAppHits} | ` +
              `${signed(r.deltaHits)} | ${r.direction} | ${r.breached ? '**yes**' : 'no'} |`,
          ),
        ]
      : ['_No friction clusters in window._']),
    '',
  ].join('\n')
}

/** The North Star `### Live operational metrics` line; `null` when the snapshot is absent or unreadable (fail-open). */
export function renderFrictionMetric(runsDir: string): string | null {
  const read = readBounded(join(runsDir, CENSUS_JSON), SNAPSHOT_BYTES)
  if (read.kind !== 'ok') return null
  const c = parseJson(read.text)
  if (!isObject(c) || c.schema !== CENSUS_SCHEMA || !Array.isArray(c.clusters)) return null
  const top = c.clusters.find(r => isObject(r) && r.category === 'non_kernel_friction')
  const breached = Array.isArray(c.breachedClusters) ? c.breachedClusters.length : 0
  const topText =
    top && typeof top.key === 'string'
      ? `${cell(top.key)} (${count(top.totalHits)}x across ${count(top.distinctApps)} apps)`
      : 'none'
  return `**agent-friction** · median ${count(c.medianProvesPerApp)} proves/app · top: ${topText} · ${breached} breached`
}

const USAGE = `usage: node scripts/agent-friction-census.mts [--runs-dir <dir>] [--window-hours <n>] [--out-md <path>]
  [--out-json <path>] [--json] [--quiet] [--fail-on-breach]`

export async function main(argv: readonly string[]): Promise<number> {
  let values
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      options: {
        'runs-dir': { type: 'string' },
        'window-hours': { type: 'string' },
        'out-md': { type: 'string' },
        'out-json': { type: 'string' },
        json: { type: 'boolean' },
        quiet: { type: 'boolean' },
        'fail-on-breach': { type: 'boolean' },
        help: { type: 'boolean' },
      },
    }))
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`)
    return EXIT_USAGE
  }
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const windowHours = values['window-hours'] === undefined ? 168 : Number(values['window-hours'])
  if (!Number.isFinite(windowHours) || windowHours <= 0) {
    process.stderr.write(`--window-hours must be a positive number\n${USAGE}\n`)
    return EXIT_USAGE
  }
  const runsDir = resolve(values['runs-dir'] ?? join(homedir(), 'runs'))
  const outMd = resolve(values['out-md'] ?? join(homedir(), 'runs', 'agent-friction-census.md'))
  const outJson = resolve(values['out-json'] ?? join(homedir(), 'runs', CENSUS_JSON))
  const census = buildCensus({
    runsDir,
    windowHours,
    now: Date.now(),
    previous: previousSnapshot(outJson),
    coachingProse: coachingProseSummary(REPO_ROOT),
  })
  const md = renderCensusMarkdown(census)
  const json = `${JSON.stringify(census, null, 2)}\n`
  for (const out of [outMd, outJson]) mkdirSync(dirname(out), { recursive: true, mode: 0o700 })
  writeFileAtomic(outMd, md, 0o600)
  writeFileAtomic(outJson, json, 0o600)
  if (!values.quiet) process.stdout.write(values.json ? json : md)
  return values['fail-on-breach'] && census.breachedClusters.length > 0 ? EXIT_BREACH : 0
}

if (import.meta.main) {
  // No top-level await: sync-north-star imports this module into require()-loaded script graphs.
  void main(process.argv.slice(2)).then(code => {
    process.exitCode = code
  })
}
