#!/usr/bin/env node
/**
 * fleet-saturation-backfill (Perpetual Fleet Engine Pillar A2, `$0`, deterministic): keeps disjoint non-kernel
 * Bitter-Lesson wordlist burndown slices queued on coord-backlog whenever Lane-0 Recall and Lane-1 Soundness leave
 * idle remote headroom. One pass:
 *
 *   1. yield `claude_quota_tier`         usage-quota tier (scripts/lib/pool-disk-quota.mjs readUsageQuota) != full
 *   2. yield `red_lock`                  `main-red.lock` present (resolveFleetPaths, the drainer's own path)
 *   3. yield `merge_train_backpressure`  queued + in_flight train tickets > --max-train-depth
 *   4. yield `fleet_saturated`           no online remote node in `pool-scheduler.mjs status --json` has
 *                                        effectiveFreeRatio * 100 >= --min-headroom-pct
 *   5. seed   min(maxActive - activeBl, admissibleNodes * 2) one-file slices from `scripts/bl-heuristic-baseline.json`
 *      `files.wordlistSets` (count >= 2, descending), skipping kernel / proof-kernel / kernel-manifest files, files
 *      leased by an open/claimed backlog row or a live DAG job, and ids already on the backlog (any status).
 *
 * Steps 1-3 read local state only, so a yielding pass never probes the pool. Rows land as `bl-wordlist-*` on the
 * drainer-approved `qa` track through the atomic `mutateBacklog` + `addItem` store primitive; every generated brief
 * must pass scripts/check-worker-brief.mjs first (fail closed: nothing written, exit 1). A seeding pass touches
 * `<state>/drainer-wake.stamp` (signalDrainerWake) so the drainer wakes at once.
 *
 *   node scripts/fleet-saturation-backfill.mts [--dry-run] [--json] [--max-active <n>] [--max-train-depth <n>]
 *     [--min-headroom-pct <n>] [--state-dir <path>] [--repo-dir <path>]
 *
 * `--repo-dir` names the checkout whose baseline, kernel manifest and `scripts/pool-scheduler.mjs` are read.
 * Exit: 0 ok (yields included), 1 unreadable state / pool status / brief lint failure, 2 usage.
 */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveFleetPaths } from './fleet-snapshot.mts'
import {
  addItem,
  generatedBrief,
  mutateBacklog,
  readBacklog,
  validateInput,
} from './lib/coord-backlog.mts'
import type { BacklogInput, BacklogItem } from './lib/coord-backlog.mts'
import { signalDrainerWake } from './lib/drainer-wake.mts'
import { readDagRunMeta } from './lib/kovo-dispatch-dag-inbox.mts'
import { readQueue } from './lib/merge-train-queue.mjs'
import { ownerAlive } from './lib/boot-safe-lock.mts'

const { readUsageQuota } = (await import(
  new URL('./lib/pool-disk-quota.mjs', import.meta.url).href
)) as { readUsageQuota(o: { env: NodeJS.ProcessEnv }): { tier: string } }
const { leaseGlobsOverlap } = (await import(
  new URL('./lib/kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap(a: string, b: string): boolean }
const { loadKernelManifest } = (await import(
  new URL('./lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { loadKernelManifest(root: string): Set<string> }
const { lintDispatchJobs } = (await import(
  new URL('./check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): { jobs: { status: string; findings?: { id: string; line: number }[] }[] }
}

export const BL_ID_PREFIX = 'bl-wordlist-'
const SOURCE = 'fleet-saturation-backfill'
/** The drainer only dispatches APPROVED_TRACKS rows; `qa` is the approved Claude lane for this work. */
const TRACK = 'qa'
const REF_PREFIX = 'bl-wordlist:'
const BASELINE_REL = 'scripts/bl-heuristic-baseline.json'
const BASELINE_SCHEMA = 'kovo.bl-heuristic-baseline/v1'
const KERNEL_DIRS: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
const MIN_WORDLIST_SETS = 2
const SLICES_PER_NODE = 2
const DAG_BUSY: ReadonlySet<string> = new Set(['pending', 'active'])
const DAG_READ_ONLY_MODES: ReadonlySet<string> = new Set(['research', 'review', 'ops'])
const POOL_STATUS_STDOUT_BYTES = 64 << 20 // kovo-cap: physical:FLEET_BACKFILL_POOL_STATUS_BYTES
const POOL_STATUS_TIMEOUT_MS = 180_000
const EXIT_FAIL = 1
const EXIT_USAGE = 2

export type YieldReason =
  | 'claude_quota_tier'
  | 'red_lock'
  | 'merge_train_backpressure'
  | 'fleet_saturated'
export interface BlCandidate {
  path: string
  count: number
}
export interface FleetHeadroom {
  maxHeadroomPct: number | null
  admissibleNodes: number
}
export interface LocalGates {
  quotaTier: string
  redLock: boolean
  trainDepth: number
}
export interface BackfillInput extends LocalGates {
  fleet: FleetHeadroom
  backlog: readonly BacklogItem[]
  liveLeases: readonly string[]
  candidates: readonly BlCandidate[]
}
export interface BackfillOptions {
  maxActive: number
  maxTrainDepth: number
  minHeadroomPct: number
}
export type BackfillPlan =
  | { action: 'yield'; reason: YieldReason; activeBl: number }
  | { action: 'idle'; reason: 'bl_lane_full' | 'no_candidates'; activeBl: number }
  | { action: 'seed'; reason: 'headroom'; activeBl: number; seeded: BlSlice[] }
/** One planned one-file slice: its deterministic backlog id and the baseline candidate it burns down. */
export interface BlSlice {
  id: string
  candidate: BlCandidate
}

class UsageError extends Error {}

const isActive = (i: BacklogItem) => i.status === 'open' || i.status === 'claimed'

/** Open or claimed `bl-wordlist-*` rows: the live Bitter-Lesson burndown lane. */
export function countActiveBl(backlog: readonly BacklogItem[]): number {
  return backlog.filter(i => isActive(i) && i.id.startsWith(BL_ID_PREFIX)).length
}

/** First local (no-probe) gate that yields, in fixed order; null when quota, main and the train all admit work. */
export function localYield(g: LocalGates, o: BackfillOptions): YieldReason | null {
  if (g.quotaTier !== 'full') return 'claude_quota_tier'
  if (g.redLock) return 'red_lock'
  if (g.trainDepth > o.maxTrainDepth) return 'merge_train_backpressure'
  return null
}

/** Non-kernel `files.wordlistSets` entries (count >= 2) as repo-relative paths, descending count then path. */
export function blCandidates(
  baseline: unknown,
  kernelManifest: ReadonlySet<string>,
): BlCandidate[] {
  const doc = baseline as { schema?: unknown; root?: unknown; files?: { wordlistSets?: unknown } }
  const sets = doc?.files?.wordlistSets
  if (doc?.schema !== BASELINE_SCHEMA || typeof doc.root !== 'string' || !isRecord(sets))
    throw new Error(`${BASELINE_REL}: not a ${BASELINE_SCHEMA} document with files.wordlistSets`)
  const root = doc.root.replace(/\/+$/, '')
  const out: BlCandidate[] = []
  for (const [file, count] of Object.entries(sets)) {
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 0)
      throw new Error(`${BASELINE_REL}: wordlistSets[${JSON.stringify(file)}] is not a count`)
    const path = `${root}/${file}`
    if (count < MIN_WORDLIST_SETS || kernelManifest.has(path)) continue
    if (KERNEL_DIRS.some(d => path.startsWith(d))) continue
    out.push({ path, count })
  }
  return out.sort((a, b) => b.count - a.count || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
}

/** Online remote nodes' best headroom % and how many clear `minHeadroomPct` (fail closed on a malformed status). */
export function fleetHeadroom(status: unknown, minHeadroomPct: number): FleetHeadroom {
  const nodes = (status as { nodes?: unknown })?.nodes
  if (!Array.isArray(nodes)) throw new Error('pool scheduler status has no nodes array')
  const pcts: number[] = []
  for (const node of nodes as unknown[]) {
    if (!isRecord(node) || typeof node.name !== 'string')
      throw new Error('pool scheduler status has a node without a name')
    if (node.local === true || node.online !== true) continue
    const ratio = isRecord(node.headroom) ? node.headroom.effectiveFreeRatio : undefined
    if (typeof ratio !== 'number' || !Number.isFinite(ratio) || ratio < 0 || ratio > 1)
      throw new Error(`pool scheduler returned invalid headroom for ${node.name}`)
    pcts.push(Math.round(ratio * 100))
  }
  return {
    maxHeadroomPct: pcts.length ? Math.max(...pcts) : null,
    admissibleNodes: pcts.filter(p => p >= minHeadroomPct).length,
  }
}

/** Deterministic id per (file, count): a done row whose file kept its count is never re-seeded. */
export function sliceId(c: BlCandidate): string {
  const stem = basename(c.path)
    .replace(/\.[^.]+$/, '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .slice(0, 40)
  const digest = createHash('sha256').update(`${c.path}\0${c.count}`).digest('hex').slice(0, 8)
  return `${BL_ID_PREFIX}${stem}-${digest}`
}

export function sliceInput({ id, candidate: c }: BlSlice): BacklogInput {
  return {
    id,
    source: SOURCE,
    track: TRACK,
    priority: 'p2',
    urgency: 'pull',
    files: [c.path],
    ref: `${REF_PREFIX}${c.path}`,
    summary:
      `Bitter-Lesson burndown: replace the ${c.count} semantic keyword/wordlist sets in \`${c.path}\` with ` +
      'universal structural, AST or wire primitives, without adding any regex. Do NOT edit ' +
      '`scripts/bl-heuristic-baseline.json`: its shrink-only ratchet passes automatically and a dedicated daily ' +
      'greening job lowers the baseline. Keep all unit tests and the typecheck green.',
  }
}

/** The pure pass: local gates, fleet headroom, then up to the slice budget of disjoint unleased candidates. */
export function planBackfill(input: BackfillInput, o: BackfillOptions): BackfillPlan {
  const activeBl = countActiveBl(input.backlog)
  const local = localYield(input, o)
  if (local !== null) return { action: 'yield', reason: local, activeBl }
  if (input.fleet.admissibleNodes === 0)
    return { action: 'yield', reason: 'fleet_saturated', activeBl }
  const budget = Math.min(o.maxActive - activeBl, input.fleet.admissibleNodes * SLICES_PER_NODE)
  if (budget <= 0) return { action: 'idle', reason: 'bl_lane_full', activeBl }
  const seenIds = new Set(input.backlog.map(i => i.id))
  const leased = [...input.backlog.filter(isActive).flatMap(i => i.files), ...input.liveLeases]
  const seeded: BlSlice[] = []
  for (const candidate of input.candidates) {
    if (seeded.length >= budget) break
    const id = sliceId(candidate)
    if (seenIds.has(id) || leased.some(l => leaseGlobsOverlap(l, candidate.path))) continue
    seeded.push({ id, candidate })
    leased.push(candidate.path)
  }
  return seeded.length
    ? { action: 'seed', reason: 'headroom', activeBl, seeded }
    : { action: 'idle', reason: 'no_candidates', activeBl }
}

/** check-worker-brief's dispatcher lint over the exact brief compileDag generates for the row. */
export function lintSlice(item: BacklogItem): string | null {
  const [verdict] = lintDispatchJobs([{ stream: item.id, promptFile: `<${item.id}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => generatedBrief(item),
  }).jobs
  if (verdict?.status === 'pass') return null
  const findings = (verdict?.findings ?? []).map(f => `${f.id}@L${f.line}`)
  return `${verdict?.status ?? 'missing'}: ${findings.join(', ')}`
}

// ---------------------------------------------------------------------------------------------------------------
// I/O
// ---------------------------------------------------------------------------------------------------------------

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** File leases of busy write-mode jobs in live (open, owner alive) DAG runs. */
function readLiveDagLeases(dir: string): string[] {
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  const leases: string[] = []
  for (const name of names) {
    if (name.startsWith('.')) continue // initialized run directories are published by rename
    const path = join(dir, name)
    const read = readDagRunMeta(path)
    if (!read.ok) {
      if (read.why === 'no meta.json' && !existsSync(path)) continue // pruned during the scan
      throw new Error(`${path}: ${read.why}`)
    }
    if (read.meta.closed || !ownerAlive(read.meta.pid, read.meta.owner)) continue
    for (const node of read.meta.nodes)
      if (DAG_BUSY.has(node.status) && !DAG_READ_ONLY_MODES.has(node.mode ?? ''))
        leases.push(...(node.lease ?? []))
  }
  return leases
}

function readPoolStatus(repoDir: string, env: NodeJS.ProcessEnv): unknown {
  const script = join(repoDir, 'scripts', 'pool-scheduler.mjs')
  const stdout = execFileSync(process.execPath, [script, 'status', '--json'], {
    env,
    encoding: 'utf8',
    maxBuffer: POOL_STATUS_STDOUT_BYTES,
    timeout: POOL_STATUS_TIMEOUT_MS,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  return JSON.parse(stdout)
}

interface Options extends BackfillOptions {
  dryRun: boolean
  json: boolean
  stateDir: string | null
  repoDir: string
}

function count(raw: string | undefined, flag: string, min: number): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min) throw new UsageError(`${flag} must be an integer >= ${min}`)
  return n
}

const USAGE = `usage: node scripts/fleet-saturation-backfill.mts [--dry-run] [--json] [--max-active <n> (6)]
  [--max-train-depth <n> (5)] [--min-headroom-pct <n> (25)] [--state-dir <path>] [--repo-dir <path>]
  Seeds disjoint non-kernel bl-wordlist-* coord-backlog slices while remote headroom idles; --dry-run writes nothing.`

function parseOptions(argv: readonly string[]): Options | 'help' {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      'max-active': { type: 'string', default: '6' },
      'max-train-depth': { type: 'string', default: '5' },
      'min-headroom-pct': { type: 'string', default: '25' },
      'state-dir': { type: 'string' },
      'repo-dir': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) return 'help'
  const minHeadroomPct = count(values['min-headroom-pct'], '--min-headroom-pct', 0)
  if (minHeadroomPct > 100) throw new UsageError('--min-headroom-pct must be <= 100')
  return {
    dryRun: values['dry-run'] === true,
    json: values.json === true,
    maxActive: count(values['max-active'], '--max-active', 0),
    maxTrainDepth: count(values['max-train-depth'], '--max-train-depth', 0),
    minHeadroomPct,
    stateDir: values['state-dir'] ?? null,
    repoDir: resolve(values['repo-dir'] ?? join(import.meta.dirname, '..')),
  }
}

interface Summary {
  action: BackfillPlan['action']
  reason: BackfillPlan['reason']
  seeded: { id: string; file: string; count: number }[]
  activeBl: number
  trainDepth: number
  quotaTier: string
  maxHeadroomPct: number | null
  admissibleNodes: number | null
  dryRun: boolean
}

function runPass(o: Options, env: NodeJS.ProcessEnv): Summary {
  const paths = resolveFleetPaths({ stateDir: o.stateDir, env })
  const gates: LocalGates = {
    quotaTier: readUsageQuota({ env: paths.env }).tier,
    redLock: existsSync(paths.redLock),
    trainDepth: readQueue(paths.queue).entries.filter(
      (e: { state?: unknown }) => e.state === 'queued' || e.state === 'in_flight',
    ).length,
  }
  const backlog = readBacklog(paths.backlog)
  const base = { ...gates, dryRun: o.dryRun, seeded: [] }
  const local = localYield(gates, o)
  if (local !== null) {
    const activeBl = countActiveBl(backlog)
    const fleetFields = { maxHeadroomPct: null, admissibleNodes: null }
    return { ...base, ...fleetFields, action: 'yield', reason: local, activeBl }
  }
  const fleet = fleetHeadroom(readPoolStatus(o.repoDir, paths.env), o.minHeadroomPct)
  const baseline: unknown = JSON.parse(readFileSync(join(o.repoDir, BASELINE_REL), 'utf8'))
  const candidates = blCandidates(baseline, loadKernelManifest(o.repoDir)).filter(c =>
    existsSync(join(o.repoDir, c.path)),
  )
  const liveLeases = readLiveDagLeases(paths.dagRuns)
  const input = { ...gates, fleet, liveLeases, candidates }
  const fleetFields = {
    maxHeadroomPct: fleet.maxHeadroomPct,
    admissibleNodes: fleet.admissibleNodes,
  }
  const summarize = (plan: BackfillPlan): Summary => ({
    ...base,
    ...fleetFields,
    action: plan.action,
    reason: plan.reason,
    activeBl: plan.activeBl,
    seeded:
      plan.action === 'seed'
        ? plan.seeded.map(s => ({ id: s.id, file: s.candidate.path, count: s.candidate.count }))
        : [],
  })
  if (o.dryRun) return summarize(planBackfill({ ...input, backlog }, o))
  const now = new Date().toISOString()
  const summary = mutateBacklog(paths.backlog, items => {
    const plan = planBackfill({ ...input, backlog: items }, o)
    if (plan.action !== 'seed') return { items: null, result: summarize(plan) }
    let next = items
    for (const slice of plan.seeded) {
      const row = validateInput(sliceInput(slice), o.repoDir)
      const added = addItem(next, row, now, { preserveTrack: true })
      if (added.action !== 'added')
        throw new Error(`${added.item.id}: expected a new row, store ${added.action} it`)
      const lint = lintSlice(added.item)
      if (lint !== null)
        throw new Error(`${added.item.id}: generated brief fails brief lint (${lint})`)
      next = added.items
    }
    return { items: next, result: summarize(plan) }
  })
  if (summary.seeded.length > 0)
    signalDrainerWake({ stateDir: paths.stateDir, reason: SOURCE, env: paths.env })
  return summary
}

function render(s: Summary): string {
  const head =
    `fleet-saturation-backfill: ${s.action} (${s.reason})${s.dryRun ? ' [dry-run]' : ''} ` +
    `activeBl=${s.activeBl} trainDepth=${s.trainDepth} quotaTier=${s.quotaTier} ` +
    `maxHeadroomPct=${s.maxHeadroomPct ?? '-'} admissibleNodes=${s.admissibleNodes ?? '-'}`
  return [head, ...s.seeded.map(x => `  seeded ${x.id} ${x.file} (wordlistSets ${x.count})`)].join(
    '\n',
  )
}

export function main(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): number {
  let opts: Options | 'help'
  try {
    opts = parseOptions(argv)
  } catch (err) {
    process.stderr.write(`fleet-saturation-backfill: ${(err as Error).message}\n${USAGE}\n`)
    return EXIT_USAGE
  }
  if (opts === 'help') {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  try {
    const summary = runPass(opts, env)
    process.stdout.write(`${opts.json ? JSON.stringify(summary) : render(summary)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`fleet-saturation-backfill: ${(err as Error).message}\n`)
    return EXIT_FAIL
  }
}

if (import.meta.main) process.exitCode = main()
