#!/usr/bin/env node
/**
 * Bitter-Lesson factory loop: pain-weighted inversion-cluster ranking, a live Markdown board, and a `$0`-replay
 * gated deletion ledger. All counts come from the one scanner in `scripts/lib/bl-audit-debt.mts`.
 *
 *   --rank [--runs-dir <dir>] [--limit <n>] [--json]
 *       Top ranked clusters: raw counts (regexHits, wordlistSets, liveVetoHits, files, loc) + pain score.
 *       `--json` adds `provenance` (scan-root HEAD `commit` or null off-git, `scannedAt`, Gate-2 `summaryCount`,
 *       `parseErrors`, `aggregationMethod`) so a ranking is reproducible against the exact tree and summaries.
 *   --render-live <path> [--ledger <path>]
 *       Atomically (tmp + rename) writes the live board (gate base vs current, net deleted, waves, top 10).
 *   --record-wave --id <id> --cluster <cluster> --sha <sha> --replay-json <path> [--ledger <path>]
 *       Requires a `check-kis-flips.mts --json` report with 0 regressions, 0 clean-twin FPs, a `complete`
 *       outcome, >= 1 replayed snapshot and >= 1 evaluated clean-twin snapshot (non-vacuity); records the
 *       cluster/total regex+wordlist delta vs the gate base (`scripts/lib/bl-base-scan.mts`: the merge base with
 *       `KOVO_GATE_BASE_REF`, else `origin/main`; HEAD~1 on main) plus the base identity (sha256 digest of its counts,
 *       commit, prior wave id) so overlapping waves against one base are never double-counted.
 *
 * Veto hits are literal-associated pressure: a Gate-2 reject code counts toward every cluster that declares the
 * code's quoted literal (plus direct `src/server/...` path references), not a proven causal attribution.
 *
 * Shared: [--root src/server] [--now <iso>] [--max-age-days <n>].
 * Defaults: `--runs-dir $HOME/runs` (absent -> 0 live vetoes),
 * `--ledger $KOVO_STATE_DIR/bl-factory-ledger.json` (state root defaults to `~/.config/kovo`).
 * Exit: 0 ok, 1 rejected wave, 2 usage / IO / corrupt input / no base tree to compare with.
 */
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { parseArgs } from 'node:util'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import {
  BL_ROOT_CLUSTER,
  BL_VETO_AGGREGATION_METHOD,
  blClusterCounts,
  buildBlHeuristicTotals,
  collectGate2Vetoes,
  defaultBlRunsDir,
  rankBlClusters,
  readBlSources,
  scanBlSources,
} from './lib/bl-audit-debt.mts'
import type {
  BlGate2Vetoes,
  BlHeuristicCounts,
  BlHeuristicTotals,
  BlRankedCluster,
} from './lib/bl-audit-debt.mts'
import { loadBlBase } from './lib/bl-base-scan.mts'
import type { KisReplayOutcome } from './lib/kis-replay-core.mts'

const USAGE =
  'Usage: node scripts/bitter-lesson-factory.mts (--rank [--runs-dir d] [--limit n] [--json] | ' +
  '--render-live <path> [--ledger p] | --record-wave --id <id> --cluster <c> --sha <sha> --replay-json <p> [--ledger p])'
const BL_FACTORY_LEDGER_SCHEMA = 'kovo.bl-factory-ledger/v1'
const BOARD_TOP = 10

/** The base totals a wave's delta was measured against: overlapping waves on one digest share a single drop. */
interface BlWaveBaseline {
  /** `sha256:<hex>` of the base totals (waves recorded before they were scanned: of the old totals file). */
  digest: string
  /** The base commit (older waves: the last commit touching the totals file, `null` when uncommitted). */
  commit: string | null
  /** Id of the wave recorded immediately before this one (`null` for the first wave). */
  priorWaveId: string | null
}
interface BlWave {
  id: string
  cluster: string
  sha: string
  recordedAt: string
  replay: {
    replayed: number
    regressions: number
    cleanTwinFPs: number
    cleanTwinSnapshotsEvaluated: number
  }
  delta: { cluster: BlHeuristicCounts; total: BlHeuristicCounts }
  /** Absent only on waves recorded before baseline identity existed (each counted on its own). */
  baseline?: BlWaveBaseline
}
interface BlFactoryLedger {
  schema: string
  waves: BlWave[]
}

const fail = (message: string, exitCode: 1 | 2) => Object.assign(new Error(message), { exitCode })
const isRecord = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
const isDelta = (v: unknown): v is BlHeuristicCounts =>
  isRecord(v) && Number.isSafeInteger(v.regexHits) && Number.isSafeInteger(v.wordlistSets)
const isNullableString = (v: unknown) => v === null || typeof v === 'string'
const isWaveBaseline = (v: unknown): v is BlWaveBaseline =>
  isRecord(v) &&
  typeof v.digest === 'string' &&
  isNullableString(v.commit) &&
  isNullableString(v.priorWaveId)

function readJson(path: string, what: string): unknown {
  if (!existsSync(path)) throw fail(`${what} ${path} does not exist`, 2)
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`${what} ${path} is corrupt (${(err as Error).message})`, 2)
  }
}

function loadLedger(path: string): BlFactoryLedger {
  if (!existsSync(path)) return { schema: BL_FACTORY_LEDGER_SCHEMA, waves: [] }
  const raw = readJson(path, 'factory ledger')
  if (!isRecord(raw) || raw.schema !== BL_FACTORY_LEDGER_SCHEMA || !Array.isArray(raw.waves))
    throw fail(
      `factory ledger ${path}: expected { schema: ${BL_FACTORY_LEDGER_SCHEMA}, waves: [] }`,
      2,
    )
  for (const w of raw.waves) {
    const ok =
      isRecord(w) &&
      ['id', 'cluster', 'sha', 'recordedAt'].every(k => typeof w[k] === 'string') &&
      isRecord(w.replay) &&
      isRecord(w.delta) &&
      isDelta(w.delta.cluster) &&
      isDelta(w.delta.total) &&
      (w.baseline === undefined || isWaveBaseline(w.baseline))
    if (!ok) throw fail(`factory ledger ${path}: malformed wave ${JSON.stringify(w)}`, 2)
  }
  return { schema: BL_FACTORY_LEDGER_SCHEMA, waves: raw.waves as BlWave[] }
}

/** Same-directory tmp + rename publish of a text document. */
function atomicWriteTextSync(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = join(dirname(path), `.bl-factory-${randomUUID()}.tmp`)
  const fd = openSync(tmp, 'wx')
  try {
    try {
      writeFileSync(fd, text)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

interface Ctx {
  root: string
  rootLabel: string
  nowIso: string
  runsDir: string | null
  maxAgeDays: number | undefined
}

/** The gate base's totals and the current tree's, from one scanner; no base tree is a usage / IO failure (exit 2). */
function baseAndCurrent(ctx: Ctx): {
  readonly base: BlHeuristicTotals
  readonly baseCommit: string
  readonly current: BlHeuristicTotals
} {
  const { rootLabel } = ctx
  const sources = readBlSources(ctx.root)
  const scanned = scanBlSources(sources)
  const loaded = loadBlBase({
    ...{ cwd: process.cwd(), rootLabel, sources, scanned },
    env: process.env,
  })
  if (loaded.kind === 'no_base') throw fail(loaded.reason, 2)
  return {
    base: buildBlHeuristicTotals(rootLabel, loaded.base.files),
    baseCommit: loaded.base.commit,
    current: buildBlHeuristicTotals(rootLabel, scanned),
  }
}

/** Key-order-independent digest of the counts waves are measured against. */
function totalsDigest(t: BlHeuristicTotals): string {
  const rows = (['regexHits', 'wordlistSets'] as const).flatMap(m =>
    Object.entries(t.files[m]).map(([file, n]) => `${m} ${file} ${n}`),
  )
  return `sha256:${createHash('sha256').update(rows.sort().join('\n')).digest('hex')}`
}

/**
 * Net heuristic deletion across recorded waves. Every wave's `delta.total` is cumulative vs its baseline, so waves
 * sharing a baseline digest overlap (288 -> 268 and 288 -> 258 delete 30, not 50): take the deepest drop per digest,
 * then sum across distinct baselines. Pre-identity waves have no digest and each count on their own.
 */
function netDeletedByWaves(
  waves: readonly Pick<BlWave, 'id' | 'delta' | 'baseline'>[],
): BlHeuristicCounts {
  const byBaseline = new Map<string, BlHeuristicCounts>()
  for (const w of waves) {
    const key = w.baseline ? `digest:${w.baseline.digest}` : `wave:${w.id}`
    const prev = byBaseline.get(key) ?? { regexHits: 0, wordlistSets: 0 }
    byBaseline.set(key, {
      regexHits: Math.max(prev.regexHits, -w.delta.total.regexHits),
      wordlistSets: Math.max(prev.wordlistSets, -w.delta.total.wordlistSets),
    })
  }
  let regexHits = 0
  let wordlistSets = 0
  for (const d of byBaseline.values()) {
    regexHits += d.regexHits
    wordlistSets += d.wordlistSets
  }
  return { regexHits, wordlistSets }
}
function rank(ctx: Ctx) {
  const vetoes = collectGate2Vetoes(ctx.runsDir, {
    nowMs: Date.parse(ctx.nowIso),
    maxAgeDays: ctx.maxAgeDays,
  })
  return { vetoes, clusters: rankBlClusters({ root: ctx.root, vetoes }) }
}

/** Scan provenance for `--rank --json`: which tree and which Gate-2 summaries produced the ranking. */
function rankProvenance(ctx: Ctx, vetoes: BlGate2Vetoes) {
  const r = spawnSync('git', ['-C', ctx.root, 'rev-parse', 'HEAD'], {
    ...{ encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
  })
  const head = r.status === 0 ? r.stdout.trim() : ''
  return {
    commit: /^[0-9a-f]{40,64}$/.test(head) ? head : null,
    scannedAt: ctx.nowIso,
    summaryCount: vetoes.summaryFiles,
    parseErrors: vetoes.errors.length,
    aggregationMethod: BL_VETO_AGGREGATION_METHOD,
  }
}

function renderRankText(clusters: BlRankedCluster[], vetoErrors: string[]): string {
  const lines = ['rank\tpain\tcluster\tregexHits\twordlistSets\tliveVetoHits\tfiles\tloc']
  clusters.forEach((c, i) =>
    lines.push(
      [
        i + 1,
        c.painScore.toFixed(1),
        c.cluster,
        c.regexHits,
        c.wordlistSets,
        c.liveVetoHits,
        c.files,
        c.loc,
      ].join('\t'),
    ),
  )
  for (const e of vetoErrors) lines.push(`veto-scan-error: ${e}`)
  return `${lines.join('\n')}\n`
}

/** `completed` when the wave sha is on HEAD of the scan checkout, `active` when not (yet), `unknown` off-git. */
function waveStatus(cwd: string, sha: string): 'completed' | 'active' | 'unknown' {
  const r = spawnSync('git', ['-C', cwd, 'merge-base', '--is-ancestor', sha, 'HEAD'], {
    stdio: 'ignore',
  })
  return r.status === 0 ? 'completed' : r.status === 1 ? 'active' : 'unknown'
}

const fmt = (n: number) => (n > 0 ? `+${n}` : `${n}`)
const cell = (s: string) => s.replace(/\|/g, '\\|')

function renderBoard(ctx: Ctx, ledgerPath: string): string {
  const { base, current } = baseAndCurrent(ctx)
  const ledger = loadLedger(ledgerPath)
  const { vetoes, clusters } = rank(ctx)
  const deleted = netDeletedByWaves(ledger.waves)
  const b = base.total
  const c = current.total
  const out = [
    '# Bitter-Lesson factory: live board',
    '',
    `_Generated ${ctx.nowIso} · scan root \`${ctx.rootLabel}\` · Gate-2 summaries: ${vetoes.summaryFiles}` +
      ` (${vetoes.runsDir ?? 'no runs dir'}) · literal-associated veto hits: ${vetoes.totalHits}_`,
    '',
    '## Heuristic debt',
    '',
    '| Metric | Base | Current | Δ vs base | Net deleted by recorded waves |',
    '| --- | ---: | ---: | ---: | ---: |',
    `| regexHits | ${b.regexHits} | ${c.regexHits} | ${fmt(c.regexHits - b.regexHits)} | ${deleted.regexHits} |`,
    `| wordlistSets | ${b.wordlistSets} | ${c.wordlistSets} | ${fmt(c.wordlistSets - b.wordlistSets)} | ${deleted.wordlistSets} |`,
    '',
  ]
  const cwd = process.cwd()
  const withStatus = ledger.waves.map(w => ({ w, status: waveStatus(cwd, w.sha) }))
  for (const [title, keep] of [
    ['Active waves (recorded, not yet on HEAD)', (s: string) => s !== 'completed'],
    ['Completed waves (on HEAD)', (s: string) => s === 'completed'],
  ] as const) {
    const rows = withStatus.filter(x => keep(x.status))
    out.push(`## ${title}`, '')
    if (rows.length === 0) {
      out.push('_None._', '')
      continue
    }
    out.push(
      '| Wave | Cluster | SHA | Recorded | Δ regex (cluster / total) | Δ wordlists (cluster / total) | Replayed | Status |',
      '| --- | --- | --- | --- | ---: | ---: | ---: | --- |',
    )
    for (const { w, status } of rows) {
      const d = w.delta
      out.push(
        `| ${cell(w.id)} | \`${cell(w.cluster)}\` | \`${w.sha.slice(0, 12)}\` | ${w.recordedAt} | ` +
          `${fmt(d.cluster.regexHits)} / ${fmt(d.total.regexHits)} | ${fmt(d.cluster.wordlistSets)} / ` +
          `${fmt(d.total.wordlistSets)} | ${w.replay.replayed} | ${status} |`,
      )
    }
    out.push('')
  }
  out.push(
    `## Top ${BOARD_TOP} ranked inversion clusters`,
    '',
    '_pain = (regexHits + wordlistSets) × (1 + log2(1 + liveVetoHits)); veto hits are literal-associated pressure ' +
      '(a reject code counts toward every cluster declaring its literal), not causal attribution_',
    '',
    '| # | Cluster | Pain | regexHits | wordlistSets | Literal-associated vetoes | Files | LOC | Top veto codes |',
    '| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |',
  )
  clusters
    .slice(0, BOARD_TOP)
    .forEach((k, i) =>
      out.push(
        `| ${i + 1} | \`${cell(k.cluster)}\` | ${k.painScore.toFixed(1)} | ${k.regexHits} | ${k.wordlistSets} | ` +
          `${k.liveVetoHits} | ${k.files} | ${k.loc} | ${k.vetoCodes.map(v => `${cell(v.code)}×${v.hits}`).join(', ') || '-'} |`,
      ),
    )
  if (vetoes.errors.length > 0)
    out.push('', '## Veto scan errors', '', ...vetoes.errors.map(e => `- ${cell(e)}`))
  return `${out.join('\n')}\n`
}

/**
 * Fail-closed `$0` replay gate: complete, >= 1 replayed snapshot, >= 1 evaluated clean-twin snapshot (a twin-free
 * replay proves nothing about FPs), 0 regressions, 0 clean-twin FPs.
 */
function validateReplay(path: string): BlWave['replay'] {
  const raw = readJson(path, 'replay report')
  if (!isRecord(raw) || !isRecord(raw.totals))
    throw fail(
      `replay report ${path}: expected check-kis-flips.mts --json output ({ outcome, gaps, totals })`,
      2,
    )
  const { regressions, cleanTwinFPs, replayed } = raw.totals
  if (
    !isCount(regressions) ||
    !isCount(cleanTwinFPs) ||
    !isCount(replayed) ||
    typeof raw.outcome !== 'string' ||
    !Array.isArray(raw.gaps)
  )
    throw fail(
      `replay report ${path}: totals.regressions / cleanTwinFPs / replayed, outcome or gaps missing`,
      2,
    )
  const evaluated = raw.totals.cleanTwinSnapshotsEvaluated
  const why: string[] = []
  if (!isCount(evaluated))
    why.push('cleanTwinSnapshotsEvaluated missing (clean-twin non-vacuity unproven)')
  else if (evaluated === 0)
    why.push('cleanTwinSnapshotsEvaluated=0 (no clean-twin snapshots evaluated)')
  if (regressions !== 0) why.push(`regressions=${regressions}`)
  if (cleanTwinFPs !== 0) why.push(`cleanTwinFPs=${cleanTwinFPs}`)
  // Fail closed: any outcome but `complete`, a name this factory does not know included, certifies nothing.
  if (raw.outcome !== ('complete' satisfies KisReplayOutcome['kind']))
    why.push(`replay outcome=${[raw.outcome, ...raw.gaps].join(' ')}`)
  if (replayed === 0) why.push('replayed=0 (no kernel-input snapshots replayed)')
  if (why.length > 0) throw fail(`wave rejected: $0 replay is not clean (${why.join(', ')})`, 1)
  return { replayed, regressions, cleanTwinFPs, cleanTwinSnapshotsEvaluated: evaluated as number }
}

function recordWave(
  ctx: Ctx,
  o: { id?: string; cluster?: string; sha?: string; replayJson?: string; ledger: string },
) {
  if (!o.id || !o.cluster || !o.sha || !o.replayJson)
    throw fail('--record-wave requires --id, --cluster, --sha and --replay-json', 2)
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(o.id)) throw fail(`--id: invalid wave id '${o.id}'`, 2)
  if (!/^[0-9a-f]{7,64}$/i.test(o.sha))
    throw fail(`--sha: expected a commit sha, got '${o.sha}'`, 2)
  const cluster = o.cluster.replace(/\/+$/, '')
  if (cluster !== BL_ROOT_CLUSTER && !/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(cluster))
    throw fail(`--cluster: invalid cluster '${o.cluster}'`, 2)
  const replay = validateReplay(resolve(o.replayJson))
  const ledger = loadLedger(o.ledger)
  if (ledger.waves.some(w => w.id === o.id))
    throw fail(`wave '${o.id}' is already recorded in ${o.ledger}`, 1)
  const { base, baseCommit, current } = baseAndCurrent(ctx)
  const was = blClusterCounts(base.files, cluster)
  const now = blClusterCounts(current.files, cluster)
  const delta = {
    cluster: {
      regexHits: now.regexHits - was.regexHits,
      wordlistSets: now.wordlistSets - was.wordlistSets,
    },
    total: {
      regexHits: current.total.regexHits - base.total.regexHits,
      wordlistSets: current.total.wordlistSets - base.total.wordlistSets,
    },
  }
  const grew = (d: BlHeuristicCounts) => d.regexHits > 0 || d.wordlistSets > 0
  if (grew(delta.cluster) || grew(delta.total))
    throw fail(`wave rejected: heuristics grew vs base (${JSON.stringify(delta)})`, 1)
  if (delta.cluster.regexHits + delta.cluster.wordlistSets === 0)
    throw fail(
      `wave rejected: no heuristic deleted in cluster '${cluster}' vs base ${baseCommit.slice(0, 12)}`,
      1,
    )
  const wave: BlWave = {
    ...{ id: o.id, cluster, sha: o.sha, recordedAt: ctx.nowIso, replay, delta },
    baseline: {
      digest: totalsDigest(base),
      commit: baseCommit,
      priorWaveId: ledger.waves.at(-1)?.id ?? null,
    },
  }
  ledger.waves.push(wave)
  mkdirSync(dirname(o.ledger), { recursive: true })
  atomicWriteJsonSync(o.ledger, ledger)
  return { recorded: wave, ledger: o.ledger }
}

function runCli(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      rank: { type: 'boolean', default: false },
      'render-live': { type: 'string' },
      'record-wave': { type: 'boolean', default: false },
      'runs-dir': { type: 'string' },
      limit: { type: 'string', default: '10' },
      json: { type: 'boolean', default: false },
      ledger: { type: 'string', default: join(resolveKovoStateDir(), 'bl-factory-ledger.json') },
      id: { type: 'string' },
      cluster: { type: 'string' },
      sha: { type: 'string' },
      'replay-json': { type: 'string' },
      root: { type: 'string', default: 'src/server' },
      now: { type: 'string' },
      'max-age-days': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const modes = [values.rank, values['render-live'] !== undefined, values['record-wave']].filter(
    Boolean,
  )
  if (modes.length !== 1) throw fail('pick exactly one of --rank, --render-live, --record-wave', 2)
  const nowIso = values.now ?? new Date().toISOString()
  if (Number.isNaN(Date.parse(nowIso))) throw fail(`--now: invalid timestamp '${nowIso}'`, 2)
  const positiveInt = (v: string | undefined, flag: string) => {
    if (v === undefined) return undefined
    if (!/^[1-9]\d*$/.test(v)) throw fail(`${flag}: expected a positive integer, got '${v}'`, 2)
    return Number(v)
  }
  const root = resolve(values.root)
  if (!existsSync(root)) throw fail(`scan root ${root} does not exist`, 2)
  const ctx: Ctx = {
    root,
    rootLabel: relative(process.cwd(), root).split(sep).join('/') || '.',
    nowIso,
    runsDir:
      values['runs-dir'] !== undefined ? resolve(values['runs-dir']) : defaultBlRunsDir(homedir()),
    maxAgeDays: positiveInt(values['max-age-days'], '--max-age-days'),
  }
  const ledgerPath = resolve(values.ledger)

  if (values.rank) {
    const limit = positiveInt(values.limit, '--limit')!
    const { vetoes, clusters } = rank(ctx)
    const top = clusters.slice(0, limit)
    if (values.json) {
      const veto = { ...vetoes, attribution: 'literal_associated_pressure' as const }
      const provenance = rankProvenance(ctx, vetoes)
      process.stdout.write(
        `${JSON.stringify({ root: ctx.rootLabel, provenance, veto, clusters: top })}\n`,
      )
    } else process.stdout.write(renderRankText(top, vetoes.errors))
    return 0
  }
  if (values['render-live'] !== undefined) {
    const out = resolve(values['render-live'])
    atomicWriteTextSync(out, renderBoard(ctx, ledgerPath))
    process.stdout.write(`${JSON.stringify({ rendered: out })}\n`)
    return 0
  }
  const result = recordWave(ctx, {
    ...{ id: values.id, cluster: values.cluster, sha: values.sha },
    ...{ replayJson: values['replay-json'], ledger: ledgerPath },
  })
  process.stdout.write(`${JSON.stringify(result)}\n`)
  return 0
}

export function main(argv: readonly string[]): number {
  try {
    return runCli(argv)
  } catch (err) {
    const code = (err as { exitCode?: number }).exitCode
    process.stderr.write(`bitter-lesson-factory: ${(err as Error).message}\n${USAGE}\n`)
    return typeof code === 'number' ? code : 2
  }
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
