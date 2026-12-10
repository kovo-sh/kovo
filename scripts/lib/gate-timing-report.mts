#!/usr/bin/env node
/**
 * Merge-gate wall-time telemetry (MERGE-SPEEDUP-5): the `GATE_TIMING` line, the per-phase / per-shard report over
 * recent merge logs, and a selection + balance replay of a landed batch.
 *
 * CLI:
 *   node scripts/lib/gate-timing-report.mts line --rows <phase-rows.tsv> [--total <n>] [--fast-log <log>]...
 *       prints `GATE_TIMING phases=<label:secs,...> selected=<n>/<total> shards=<ms,...>` (worker-gate.sh, per gate)
 *   node scripts/lib/gate-timing-report.mts report [--dir <merge-logs>] [--last 50] [--json]
 *       per-phase p50/p90 over the newest merge logs (+ their `.shard-<k>` logs) and the critical path
 *   node scripts/lib/gate-timing-report.mts replay --base <rev> --tip <rev> [--shards 3] [--root <checkout of tip>]
 *       fast-suite estimate for one batch: before = full suite packed by the checked-in seed; after = the merge
 *       gate's graph selection packed by gate timings (both via the shared LPT packer; estimates, not a gate run)
 */
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { balanceShards, gateTimingsPath, readGateTimings } from './gate-shard-balance.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { listFastTests } from './test-impact.ts'

/** `phase_summary` row: `  <STATUS> <secs>s  <label>`. */
const PHASE_ROW_RE = /^ {2}(PASS|FAIL|SKIPPED|ABORTED|KILLED) +([\d.]+|-)s {2}(.+)$/gm
const GATE_WALL_RE = /^worker-gate: (?:PASS|FAIL) \((\d+)s\)\s*$/gm
const FAST_FILES_RE = /Fast-test summary[^:\n]*: \d+\/(\d+) files passed/g
const FAST_PHASE_PREFIX = 'fast behavioral suites'

export interface GateTimingLine {
  /** `[label, seconds]` per timed gate phase, in report order. */
  readonly phases: ReadonlyArray<readonly [string, number]>
  readonly selected: number
  readonly total: number
  /** Fast-suite wall time per shard (one entry for a single-node gate). */
  readonly shardsMs: readonly number[]
}

const slug = (label: string) =>
  label
    .replace(/[^A-Za-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .toLowerCase()

/** One line, no spaces inside a field: `GATE_TIMING phases=<label:secs,...> selected=<n>/<total> shards=<ms,...>`. */
export function formatGateTiming(t: GateTimingLine): string {
  const phases = t.phases.map(([label, secs]) => `${slug(label)}:${secs.toFixed(1)}`).join(',')
  const shards = t.shardsMs.map(ms => String(Math.round(ms))).join(',')
  return `GATE_TIMING phases=${phases || '-'} selected=${t.selected}/${t.total} shards=${shards || '-'}`
}

/** Timed phases of worker-gate's `status<TAB>secs<TAB>label<TAB>log` rows (untimed `-` rows dropped). */
export function phasesFromRows(tsv: string): Array<[string, number]> {
  const out: Array<[string, number]> = []
  for (const row of tsv.split('\n')) {
    const [status, secs, label] = row.split('\t')
    if (!status || !label || !/^\d+(?:\.\d+)?$/.test(secs ?? '')) continue
    out.push([label, Number(secs)])
  }
  return out
}

/** Fast-test files run, summed over every `Fast-test summary` line (the prebuild split prints two). */
export function fastFilesRun(logs: readonly string[]): number {
  let n = 0
  for (const log of logs) for (const m of log.matchAll(FAST_FILES_RE)) n += Number(m[1])
  return n
}

function lineCmd(rows: string, total: string, fastLogs: readonly string[]): string {
  const phases = phasesFromRows(readFileSync(rows, 'utf8'))
  const selected = fastFilesRun(
    fastLogs.filter(f => existsSync(f)).map(f => readFileSync(f, 'utf8')),
  )
  const fast = phases.find(([label]) => label.startsWith(FAST_PHASE_PREFIX))
  return formatGateTiming({
    phases,
    selected,
    total: /^\d+$/.test(total) ? Number(total) : selected,
    shardsMs: fast ? [fast[1] * 1000] : [],
  })
}

const pct = (xs: readonly number[], p: number) => {
  if (xs.length === 0) return 0
  const s = [...xs].sort((a, b) => a - b)
  return s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))] // nearest-rank
}

export interface GateLogSample {
  readonly log: string
  /** Gate wall seconds (max over shards for a sharded gate). */
  readonly wallS: number
  /** Per phase: max seconds over the gate's shards (the phase's contribution to the critical path). */
  readonly phases: Record<string, number>
  /** Fast-suite seconds per shard (empty when the gate never reached its fast suites). */
  readonly shardFastS: number[]
}

/** Parse one merge log plus its `.shard-<k>` siblings into a timing sample (null when no gate summary ran). */
export function sampleGateLog(
  text: string,
  shardTexts: readonly string[],
  log = '',
): GateLogSample | null {
  const parts = shardTexts.length > 0 ? shardTexts : [text]
  const phases: Record<string, number> = {}
  const shardFastS: number[] = []
  let wallS = 0
  let any = false
  for (const part of parts) {
    for (const m of part.matchAll(GATE_WALL_RE)) wallS = Math.max(wallS, Number(m[1]))
    for (const m of part.matchAll(PHASE_ROW_RE)) {
      if (m[2] === '-') continue
      any = true
      const label = m[3].trim()
      const secs = Number(m[2])
      phases[label] = Math.max(phases[label] ?? 0, secs)
      if (label.startsWith(FAST_PHASE_PREFIX) && m[1] !== 'SKIPPED') shardFastS.push(secs)
    }
  }
  return any ? { log, wallS, phases, shardFastS } : null
}

export interface GateTimingReport {
  readonly gates: number
  readonly wallP50S: number
  readonly wallP90S: number
  readonly phases: Array<{ label: string; n: number; p50S: number; p90S: number; maxS: number }>
  /** Phase with the highest p50 (the critical path of the overlapped gate). */
  readonly criticalPath: string | null
  /** p50 of (slowest shard / fastest shard) fast-suite time over sharded gates (1 = perfectly balanced). */
  readonly shardSkewP50: number
}

export function summarize(samples: readonly GateLogSample[]): GateTimingReport {
  const byPhase = new Map<string, number[]>()
  for (const s of samples)
    for (const [label, secs] of Object.entries(s.phases)) {
      byPhase.set(label, [...(byPhase.get(label) ?? []), secs])
    }
  const phases = [...byPhase.entries()]
    .map(([label, xs]) => ({
      label,
      n: xs.length,
      p50S: pct(xs, 0.5),
      p90S: pct(xs, 0.9),
      maxS: Math.max(...xs),
    }))
    .sort((a, b) => b.p50S - a.p50S || a.label.localeCompare(b.label))
  const skews = samples
    .filter(s => s.shardFastS.length > 1 && Math.min(...s.shardFastS) > 0)
    .map(s => Math.max(...s.shardFastS) / Math.min(...s.shardFastS))
  const walls = samples.map(s => s.wallS).filter(w => w > 0)
  return {
    gates: samples.length,
    wallP50S: pct(walls, 0.5),
    wallP90S: pct(walls, 0.9),
    phases,
    criticalPath: phases[0]?.label ?? null,
    shardSkewP50: Number(pct(skews, 0.5).toFixed(2)),
  }
}

function reportCmd(dir: string, last: number): GateTimingReport {
  if (!existsSync(dir)) return summarize([])
  const names = readdirSync(dir)
  const primaries = names
    .filter(n => n.endsWith('.log'))
    .map(n => ({ n, t: statSync(join(dir, n)).mtimeMs }))
    .sort((a, b) => b.t - a.t)
  const samples: GateLogSample[] = []
  for (const { n } of primaries) {
    if (samples.length >= last) break
    const shards = names
      .filter(s => s.startsWith(`${n}.shard-`))
      .sort()
      .map(s => readFileSync(join(dir, s), 'utf8'))
    const sample = sampleGateLog(readFileSync(join(dir, n), 'utf8'), shards, n)
    if (sample) samples.push(sample)
  }
  return summarize(samples)
}

/** Classifier files of THIS checkout replayed onto historical trees (an old tip carries an older classifier). */
const REPLAY_CLASSIFIER = [
  'scripts/worker-gate.sh',
  'scripts/lib/gate-graph-select.mts',
  'scripts/lib/test-impact.ts',
]

/** `rev`'s tree + this checkout's classifier files as a commit on `parent` (tip on overlaid base: the real diff). */
function overlayCommit(root: string, rev: string, tmp: string, parent: string): string {
  const git = (args: string[], env: NodeJS.ProcessEnv = process.env) =>
    execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', env }).trim()
  const env = { ...process.env, GIT_INDEX_FILE: join(tmp, `index-${rev.replace(/\W/g, '_')}`) }
  git(['read-tree', rev], env)
  for (const file of REPLAY_CLASSIFIER) {
    const blob = git(['hash-object', '-w', join(root, file)])
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},${file}`], env)
  }
  const ident = { GIT_AUTHOR_NAME: 'replay', GIT_AUTHOR_EMAIL: 'replay@kovo.local' }
  const idEnv = {
    ...process.env,
    ...ident,
    GIT_COMMITTER_NAME: 'replay',
    GIT_COMMITTER_EMAIL: 'replay@kovo.local',
  }
  return git(
    ['commit-tree', git(['write-tree'], env), '-p', parent, '-m', 'gate replay overlay'],
    idEnv,
  )
}

/** The merge-gate plan (current `worker-gate.sh --print-plan`) of `tip` vs `base`, in a temp worktree. */
function mergeGatePlan(
  root: string,
  base: string,
  tip: string,
): { plan: Record<string, unknown>; universe: string[] } {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-gate-replay-'))
  const wt = join(tmp, 'wt')
  const baseX = overlayCommit(root, base, tmp, base)
  execFileSync(
    'git',
    [
      '-C',
      root,
      'worktree',
      'add',
      '--quiet',
      '--detach',
      wt,
      overlayCommit(root, tip, tmp, baseX),
    ],
    {
      stdio: 'ignore',
    },
  )
  try {
    linkWorktreeDeps(root, wt)
    const env = {
      ...process.env,
      KOVO_GATE_BASE_REF: baseX,
      KOVO_MERGE_STREAM_BASE: base,
      KOVO_GATE_SLICED: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_FULL: '0',
    }
    const out = execFileSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
      cwd: wt,
      env,
      encoding: 'utf8',
    })
    return {
      plan: JSON.parse(out) as Record<string, unknown>,
      universe: listFastTests(wt).universe,
    }
  } finally {
    execFileSync('git', ['-C', root, 'worktree', 'remove', '--force', wt], { stdio: 'ignore' })
    rmSync(tmp, { recursive: true, force: true })
  }
}

async function replayCmd(root: string, base: string, tip: string, shards: number) {
  const { plan, universe } = mergeGatePlan(root, base, tip)
  const seed = readGateTimings(join(root, 'scripts/fast-test-timings.json'))
  const gateTimings = readGateTimings(gateTimingsPath())
  const timings = gateTimings.size > 0 ? gateTimings : seed
  const scoped = Array.isArray(plan.scopedTestFiles) ? plan.scopedTestFiles.map(String) : []
  const selected =
    plan.fastTestMode === 'full'
      ? universe
      : plan.fastTestMode === 'scoped'
        ? scoped.filter(f => universe.includes(f))
        : []
  // Every lane that runs fast suites shards (remote-sharded-gate.mts) once it has >= one file per shard.
  const k = selected.length >= shards ? shards : 1
  // Before MERGE-SPEEDUP-5: a merge gate's code diff ran the full suite (graph lane did not exist), seed-packed
  // shards ran only for full scope, and every other lane ran its selection on one node.
  const beforeFiles = plan.mode === 'graph' ? universe : selected
  const beforeK = plan.mode === 'full' || plan.mode === 'graph' ? shards : 1
  const before = beforeFiles.length > 0 ? await balanceShards(beforeFiles, beforeK, seed) : []
  const after = selected.length > 0 ? await balanceShards(selected, k, timings) : []
  // Serial per-shard work from the same timing source on both sides, so only selection + balance differ.
  const est = (list: ReadonlyArray<{ files: string[] }>) =>
    list.map(s => s.files.reduce((n, f) => n + (timings.get(f) ?? seed.get(f) ?? 0), 0))
  return {
    base,
    tip,
    lane: String(plan.mode),
    reason: String(plan.reason),
    selected: `${selected.length}/${universe.length}`,
    timingSource:
      gateTimings.size > 0 ? 'gate-test-timings.json' : 'scripts/fast-test-timings.json (seed)',
    beforeShardMs: est(before),
    afterShardMs: est(after),
  }
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv
  const opts = new Map<string, string[]>()
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i]
    if (flag === '--json') {
      opts.set('--json', ['1'])
      continue
    }
    const value = rest[i + 1]
    if (!flag.startsWith('--') || value === undefined) {
      process.stderr.write(`gate-timing-report: bad argument ${flag}\n`)
      return 2
    }
    opts.set(flag, [...(opts.get(flag) ?? []), value])
    i++
  }
  const one = (k: string, d = '') => opts.get(k)?.at(-1) ?? d
  if (cmd === 'line') {
    if (!opts.has('--rows'))
      return (process.stderr.write('gate-timing-report line: --rows required\n'), 2)
    process.stdout.write(
      `${lineCmd(one('--rows'), one('--total'), opts.get('--fast-log') ?? [])}\n`,
    )
    return 0
  }
  if (cmd === 'report') {
    const stateDir = process.env.KOVO_GATE_STATE_DIR || join(homedir(), '.config', 'kovo')
    const r = reportCmd(one('--dir', join(stateDir, 'merge-logs')), Number(one('--last', '50')))
    if (opts.has('--json')) process.stdout.write(`${JSON.stringify(r)}\n`)
    else {
      process.stdout.write(
        `gates=${r.gates} wall p50=${r.wallP50S}s p90=${r.wallP90S}s critical=${r.criticalPath ?? '-'} ` +
          `shard-skew p50=${r.shardSkewP50}\n`,
      )
      for (const p of r.phases) {
        process.stdout.write(
          `  ${p.p50S.toFixed(1).padStart(7)}s p50 ${p.p90S.toFixed(1).padStart(7)}s p90  ${p.label}\n`,
        )
      }
    }
    return 0
  }
  if (cmd === 'replay') {
    if (!opts.has('--base') || !opts.has('--tip'))
      return (process.stderr.write('replay: --base and --tip required\n'), 2)
    const out = await replayCmd(
      resolve(one('--root', '.')),
      one('--base'),
      one('--tip'),
      Number(one('--shards', '3')),
    )
    process.stdout.write(`${JSON.stringify(out)}\n`)
    return 0
  }
  process.stderr.write('usage: gate-timing-report.mts line|report|replay ...\n')
  return 2
}

// realpath: fixture checkouts symlink this file, and import.meta.url is always the resolved path.
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href
) {
  process.exitCode = await main(process.argv.slice(2))
}
